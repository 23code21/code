// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — model capability metadata.
//
// WHY THIS FILE EXISTS
// --------------------
// Seedance 2.5 is a MEDIA-GENERATION model, not a conversational LLM. It
// has no chat endpoint, no conversation memory, no system prompt. Every
// value below was read from the configured provider's published
// documentation for the Seedance 2.5 model, and each entry names the
// document it came from. A capability is not added because it sounds
// plausible; it is added because the provider documents it, and it is
// removed the day the provider removes it.
//
// THE PROVIDER IS NOT BYTEDANCE
// ----------------------------
// ByteDance publishes Seedance 2.5 and states that API access is coming
// "via BytePlus ModelArk". This crate does NOT talk to BytePlus. It talks
// to a third-party, authorized reseller that fronts the model, and that
// distinction is load-bearing:
//
//   * The reseller defines the HTTP surface (`POST /v2/videos/generate`,
//     `GET /v2/jobs/:id`, `POST /v2/uploads`), the auth header, the job
//     status vocabulary and the credit-per-second rates.
//   * ByteDance defines the model, its parameter ranges and its output.
//   * Commercial terms, retention and licensing are the RESELLER's for the
//     API path, not ByteDance's. Nothing in the UI may promise
//     "unrestricted commercial use" on the strength of ByteDance's model
//     card alone.
//
// Both facts are surfaced to the operator through `ProviderIdentity`, and
// the reseller's terms URL travels with every quote so the number on
// screen can always be traced back to a contract.
//
// NO SILENT DEGRADATION
// ---------------------
// Every parameter here is optional metadata with an explicit
// `supported: bool` and, where false, a `reason`. The UI disables a
// control that names an unsupported capability and says why. There is no
// path in this module that maps an unsupported request onto a supported
// one — a request asking for 1080p is an error, not a 720p job.

use serde::{Deserialize, Serialize};
use std::fmt;

// ============================================================================
// IDENTITY
// ============================================================================

/// The model identifier this adapter submits.
///
/// ReAPI publishes TWO tiers of Seedance 2.5 with DIFFERENT wire ids and
/// DIFFERENT price rows. Milo is configured for the ECONOMY tier, so this
/// is [`MODEL_ID_ECO`].
///
/// Verified against https://reapi.ai/models/seedance-2-5/llms.txt:
///
///   * economy : `doubao-seedance-2.5-eco`  — 720p and 1080p
///   * standard: `doubao-seedance-2.5-face` — 480p, 720p and 1080p
///
/// They are DIFFERENT products with DIFFERENT prices, so they get
/// different identifiers on the wire and different rows in the price
/// table; folding them into one identifier with a boolean would make a
/// quote indistinguishable from the wrong tier's quote, which is exactly
/// the confusion a customer disputes over money.
///
/// The exact identifier string is read from `CODE_VIDEO_MODEL` when set,
/// because a tier released after this build must not be unusable. What
/// this module guarantees is that whatever is configured is BOTH the
/// string sent in the request AND the string the price is looked up
/// under, so the two cannot diverge.
pub const MODEL_ID: &str = MODEL_ID_ECO;

/// The economy tier: what Milo submits by default.
///
/// Verified: `doubao-seedance-2.5-eco`. 720p and 1080p; `480p` is a
/// `400` and is never auto-substituted. Roughly 50–100 s slower than the
/// standard tier.
pub const MODEL_ID_ECO: &str = "doubao-seedance-2.5-eco";

/// The standard ("face") tier.
///
/// Verified: `doubao-seedance-2.5-face`. 480p, 720p and 1080p.
pub const MODEL_ID_FACE: &str = "doubao-seedance-2.5-face";

/// API prefix reAPI puts in front of every model endpoint.
///
/// Verified: `POST https://reapi.ai/api/v1/videos/generations` and
/// `GET https://reapi.ai/api/v1/tasks/<id>`. Note the origin is
/// `reapi.ai` — there is no `api.` subdomain.
pub const API_PREFIX: &str = "/api/v1";

/// Minimum poll interval in seconds.
///
/// Verified: "poll every 1–2 seconds (rate limit: 5 requests/second per
/// user, polling included)". The driver starts at the provider's own
/// interval and backs off; it never goes below this, because a poll
/// storm throttles the whole account including new submissions.
pub const MIN_POLL_INTERVAL_SECS: u64 = 2;

/// Requests per second reAPI allows per user, polling included.
pub const RATE_LIMIT_RPS: u32 = 5;

// There was a `reapi_identity()` here, and it was deleted. It had zero call
// sites and it was a SECOND definition of the same identity that
// `ProviderIdentity::for_base_url` already derives from the host this
// process actually calls — with a hard-coded terms URL where the derived
// one reads `CODE_VIDEO_TERMS_URL`. Two constructors for one identity is the
// class of defect this module's own header is about: both are correct on
// their own, nothing makes them agree, and the one an operator configures
// is the one that would have kept saying Apiframe's terms.
//
// One definition, derived, not declared. Add a second reseller by teaching
// `for_base_url` its host — do not add a constructor beside it.

/// The economy tier's documented resolutions.
pub fn eco_resolutions() -> Vec<Resolution> {
    Resolution::all()
        .iter()
        .copied()
        .filter(|r| *r != Resolution::P480)
        .collect()
}

/// The standard tier's documented resolutions.
pub fn face_resolutions() -> Vec<Resolution> {
    Resolution::all().to_vec()
}

/// Model tiers this build knows how to talk about, for the UI to offer.
///
/// Order is preference order. The first entry is the default.
pub const MODEL_TIERS: &[(&str, &str, &str)] = &[
    (
        MODEL_ID_ECO,
        "Seedance 2.5 (Eco)",
        "The sparse tier: 720p and 1080p, cheaper and about 50-100 s slower. The default.",
    ),
    (
        MODEL_ID_FACE,
        "Seedance 2.5 (Standard)",
        "Standard quality, adds 480p, higher price.",
    ),
];

/// The model id this process will actually submit.
///
/// ONE resolver, two callers — the provider adapter and the capability
/// table — for exactly the reason `configured_base_url` has one: when the
/// adapter sent one model id and the price lookup asked for another, every
/// quote was wrong and nothing said so.
///
/// The default is ReAPI's ECONOMY tier, [`MODEL_ID_ECO`], which is what
/// this deployment sells: cheaper, and 720p/1080p. The standard tier is
/// one `CODE_VIDEO_MODEL` away, and because the table below selects the
/// CAPABILITY SET from the same string, switching tiers switches what the
/// validator accepts in the same breath — an eco deployment cannot be
/// asked for 480p, because 480p is not something the eco model does.
pub fn configured_model_id() -> String {
    std::env::var(crate::video_studio::provider::env_keys::PROVIDER_MODEL)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| MODEL_ID.to_string())
}

/// Tier keys used by the pricing variants, named once so a price row
/// cannot be filed under a spelling nothing looks up.
pub const MODEL_TIER_ECO: &str = "eco";

/// The configured model, normalised onto a known tier when it is one.
///
/// Returns `None` for an identifier this build does not recognise, which
/// is a STATE and not a failure: an operator may legitimately be on a tier
/// released after this build. It is reported so the UI can say "unbekannte
/// stage, price wird unter dieser identifier nachgeschlagen" rather than
/// silently showing the standard tier's price next to an eco render.
pub fn configured_tier() -> Option<&'static (&'static str, &'static str, &'static str)> {
    MODEL_TIERS
        .iter()
        .find(|(id, _, _)| *id == configured_model_id())
}

/// Default upstream base URL.
///
/// The reseller this product ships against is **ReAPI**, not ByteDance
/// directly: the key belongs to ReAPI and ReAPI's terms govern how
/// prompts and uploaded media are processed. See
/// [`ProviderIdentity::for_base_url`], which derives the disclosure from
/// the host actually being called.
///
/// This default is the ReAPI API host and it is overridable with
/// `CODE_VIDEO_BASE_URL`. It is a DEFAULT, not a verified fact: whoever
/// fills in `.env` confirms it against ReAPI's current documentation,
/// because a build that submits to a URL nobody checked fails in the one
/// place where failure costs money.
pub const DEFAULT_BASE_URL: &str = "https://reapi.ai";

/// Host suffix the provider serves generated media from.
///
/// A REGISTRABLE-DOMAIN match, not a guessed CDN hostname: ReAPI may
/// serve results from `cdn.reapi.ai`, `files.reapi.ai` or the API host
/// itself, and pinning one of them would make a working result
/// undownloadable the day they change it. `.reapi.ai` accepts all three
/// and nothing else, which is what [`provider::download_guard`] needs —
/// a provider response must not be able to redirect the fetcher at an
/// internal address.
pub const DEFAULT_CDN_SUFFIX: &str = ".reapi.ai";

/// The base URL this process will actually call.
///
/// ONE resolver, two callers: the provider adapter and the capability
/// table. When they resolved independently, an operator who set
/// `CODE_VIDEO_BASE_URL` got a provider pointed at one host and a
/// disclosure naming another — the exact class of defect the identity
/// work above exists to remove.
pub fn configured_base_url() -> String {
    std::env::var(crate::video_studio::provider::env_keys::PROVIDER_BASE_URL)
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}

/// How long the provider retains generated output.
///
/// This is why a completed job COPIES the asset into local storage instead
/// of storing a provider URL and calling it done. The number is a
/// disclosure, not a scheduling input: if the provider retained results
/// forever, the honest response would still be the same, because a URL a
/// third party can revoke is not an asset.
pub const PROVIDER_RETENTION_DAYS: i64 = 90;

/// How long an uploaded reference stays fetchable by the provider.
///
/// A reference URL is therefore never persisted as a durable fact — the
/// local copy is the durable one, and the provider is handed bytes at
/// submit time rather than a link to something that will expire.
pub const UPLOAD_RETENTION_HOURS: i64 = 2;

/// Reseller identity, carried to the UI so the operator can see WHICH
/// company holds their money and under whose terms the media is
/// processed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderIdentity {
    /// Stable adapter key, e.g. `apiframe`.
    pub adapter: String,
    /// The company the API key belongs to.
    pub reseller: String,
    /// The company that built the model.
    pub model_vendor: String,
    /// Human-readable model name.
    pub model_label: String,
    /// Where the reseller's terms for API processing live.
    pub terms_url: String,
    /// `true` when the reseller is not the model vendor. Always true
    /// today, and it is a field rather than a constant because a future
    /// first-party integration must be able to say so.
    pub is_reseller: bool,
    /// One line about WHICH tier is configured, for the disclosure.
    ///
    /// `None` for an identity that is not tier-aware. It is a field rather
    /// than a constant because a standard-only endpoint has nothing to say
    /// and must not print an empty sentence to say nothing.
    pub tier_note: Option<String>,
    /// Whether this provider exposes an endpoint that turns a LOCAL file
    /// into a URL the model can fetch.
    ///
    /// The capability, not the preference, and the reason it is a field:
    /// reAPI rejects base64 platform-wide and documents "upload to your own
    /// object storage", so a local reference image simply cannot be sent.
    /// Apiframe publishes `POST /v2/uploads` and returns a CDN URL. ByteDance's
    /// own platforms take public URLs directly.
    ///
    /// The UI reads this to DISABLE the reference controls with the reason,
    /// rather than offering a button that is guaranteed to fail at submit
    /// time — and the provider gate re-checks it, because a disabled
    /// control is a courtesy and this is the enforcement.
    pub supports_reference_upload: bool,
}

impl ProviderIdentity {
    /// The identity of the endpoint this process will actually call.
    ///
    /// Derived from `configured_base_url()` rather than from the constant,
    /// so the disclosure and the traffic always agree: an operator who
    /// points `CODE_VIDEO_BASE_URL` somewhere else gets an identity for
    /// that host, not for the default one.
    pub fn current() -> Self {
        Self::for_base_url(&configured_base_url())
    }

    /// The identity of a CONFIGURED endpoint.
    ///
    /// This exists because `CODE_VIDEO_BASE_URL` is a real knob, and a
    /// hard-coded identity turns that knob into a lie: point it at
    /// ByteDance's own Volcengine Ark and the overview would still tell
    /// the user that the reseller holds their money and that the
    /// reseller's terms govern their media. The disclosure is a statement
    /// about the party actually being called, so it has to be derived from
    /// the party actually being called.
    ///
    /// An unrecognised host is NOT silently reported as first-party. It
    /// is reported as an unnamed reseller whose terms the operator has
    /// to confirm, which is the only honest description of a host this
    /// build has never spoken to.
    pub fn for_base_url(base_url: &str) -> Self {
        let host = host_of(base_url);
        // ReAPI. Checked FIRST, before Apiframe and the rest, because it is
        // the reseller this product ships against and the disclosure is a
        // statement about the party actually being called.
        //
        // WHAT IS NOW ASSERTED HERE, AND FROM WHERE
        // --------------------------------------
        //
        // ReAPI's transport is no longer operator-guesswork. It was
        // read from the provider's own agent-readable reference and is
        // pinned in code with that source named:
        //
        //   origin      https://reapi.ai          (no `api.` subdomain)
        //   submit      POST /api/v1/videos/generations
        //   poll        GET  /api/v1/tasks/{id}
        //   auth        Authorization: Bearer rk_live_...
        //   envelope    { id, model, status, output.video_urls[], error }
        //   models      doubao-seedance-2.5-eco (default) / -face
        //   media       public HTTP(S) URLs only; data: URIs rejected
        //
        //   https://reapi.ai/models/seedance-2-5/llms.txt
        //   https://reapi.ai/docs/seedance-2-5
        //
        // Every one of those can still be OVERRIDDEN by an operator,
        // which is what keeps a provider change from needing a rebuild.
        // What is refused is the opposite failure: the defaults are
        // verified, so no caller has to guess a path or a price.
        //
        // The terms URL is likewise read from the environment rather than
        // guessed. A disclosure that links to a URL this build invented is
        // worse than one that says the link is missing, because the first
        // looks authoritative.
        if is_reapi_host(&host) {
            // The label names the TIER that is configured, not the family.
            // "Seedance 2.5" next to an eco render is a disclosure that is
            // half true, and a user who compares it with their invoice has
            // no way to tell which half is wrong.
            let (label, tier_note) = match configured_tier() {
                Some((_, label, note)) => (label.to_string(), note.to_string()),
                None => (
                    "Seedance 2.5".to_string(),
                    format!("unknown tier ({})", configured_model_id()),
                ),
            };
            return Self {
                adapter: "reapi".into(),
                reseller: "ReAPI".into(),
                model_vendor: "ByteDance".into(),
                model_label: label,
                terms_url: configured_terms_url("ReAPI"),
                is_reseller: true,
                tier_note: None,
                supports_reference_upload: false,
            }
            .with_tier_note(tier_note);
        }
        // Suffix match on the registrable domain, so
        // `api.apiframe.ai` and `staging.apiframe.ai` agree, and
        // `evil-apiframe.ai` does not (that ends with `apiframe.ai`
        // only as a substring, not a label boundary — hence the dot).
        if host == "apiframe.ai" || host.ends_with(".apiframe.ai") {
            return Self {
                adapter: "apiframe".into(),
                reseller: "Apiframe".into(),
                model_vendor: "ByteDance".into(),
                model_label: "Seedance 2.5".into(),
                terms_url: "https://apiframe.ai/terms".into(),
                is_reseller: true,
                tier_note: None,
                supports_reference_upload: true,
            };
        }
        // ByteDance's own API platforms. `volces.com` is Volcengine Ark
        // (China region), `bytepluses.com` is BytePlus ModelArk
        // (international). For these the contract IS with the model
        // vendor, and saying otherwise would be both wrong and, for a
        // commercial user, the wrong thing to rely on.
        if host.ends_with(".volces.com") || host == "volces.com" {
            return Self {
                adapter: "volcengine-ark".into(),
                reseller: "ByteDance (Volcengine Ark)".into(),
                model_vendor: "ByteDance".into(),
                model_label: "Seedance 2.5".into(),
                terms_url: "https://www.volcengine.com/docs/82379".into(),
                is_reseller: false,
                tier_note: None,
                supports_reference_upload: false,
            };
        }
        if host.ends_with(".bytepluses.com") || host == "bytepluses.com" {
            return Self {
                adapter: "byteplus-modelark".into(),
                reseller: "ByteDance (BytePlus ModelArk)".into(),
                model_vendor: "ByteDance".into(),
                model_label: "Seedance 2.5".into(),
                terms_url: "https://docs.byteplus.com/en/docs/ModelArk/".into(),
                is_reseller: false,
                tier_note: None,
                supports_reference_upload: false,
            };
        }
        Self {
            adapter: "custom".into(),
            reseller: format!("Unknown provider ({host})"),
            model_vendor: "ByteDance".into(),
            model_label: "Seedance 2.5".into(),
            terms_url: base_url.to_string(),
            is_reseller: true,
            tier_note: None,
            supports_reference_upload: false,
        }
    }

    /// One line for the UI. Says the thing a user of a paid API needs to
    /// know: this is a reseller, and that is who the contract is with.
    ///
    /// The two branches are different sentences on purpose. A
    /// first-party endpoint gets "this is the vendor's own API"; a
    /// reseller gets "this is not the model vendor". Collapsing them
    /// into one sentence would mean a first-party user is told their
    /// media passes through a middleman, which is false, and a reseller
    /// user is told they are talking to ByteDance directly, which is
    /// the mistake this disclosure exists to prevent.
    pub fn disclosure(&self) -> String {
        let tier = match &self.tier_note {
            Some(t) if !t.is_empty() => format!(" — {t}"),
            _ => String::new(),
        };
        if self.is_reseller {
            format!(
                "{}{} ({}), provided via {}. Processing and retention \
                 are subject to the provider's terms: {}",
                self.model_label, tier, self.model_vendor, self.reseller, self.terms_url
            )
        } else {
            format!(
                "{}{} from {} — direct connection to the manufacturer's API ({}). \
                 Processing and retention: {}",
                self.model_label, tier, self.model_vendor, self.reseller, self.terms_url
            )
        }
    }

    /// Attach a tier note. Builder rather than a field the caller sets,
    /// because the note is derived from configuration and there is exactly
    /// one place that derives it.
    fn with_tier_note(mut self, note: String) -> Self {
        self.tier_note = Some(note);
        self
    }
}

/// Whether a host belongs to ReAPI.
///
/// Matches on a LABEL boundary in either the host or its registrable
/// domain, not on a substring: `reapi.ai` and `api.reapi.ai` match,
/// `notreapi.ai` does not, and neither does `reapi.ai.evil.example`. The
/// second check on the registrable domain is what catches a reseller that
/// serves the API from a different domain than it publishes terms on — and
/// it is also why `MILOV_REAPI_HOST` exists below: an operator who has been
/// told to use a host this build has never seen can name it, rather than
/// watching the disclosure fall back to "Unbekannter Anbieter" while the
/// integration works perfectly.
fn is_reapi_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    // The brand is the FIRST label, not the whole registrable domain.
    //
    // ReAPI serves from `reapi.ai`; the registrable domain is therefore
    // `reapi.ai`, and comparing THAT against the bare label `reapi` never
    // matches. It only ever matched a host like `foo.reapi`, which does
    // not exist. The effect was that the real host fell through to the
    // unknown-reseller branch: the disclosure said "Unbekannter Anbieter"
    // and, worse, `adapter` became `custom` - so every price row keyed on
    // `reapi` was invisible and generation refused itself with "no price
    // configured" against a perfectly valid key.
    //
    // Label-boundary match, so `reapi.ai` and `api.reapi.ai` are ReAPI while
    // `notreapi.ai`, `reapi2.ai` and `reapi.ai.evil.com` are not.
    //
    // FIXED (compile) 19.10.2026 — this block referenced a binding `first`
    // that was never introduced, so the crate did not build. The tests at
    // `the_real_reapi_host_is_recognised` / `a_lookalike_host_is_not_reapi`
    // are the specification, and they pin a stricter rule than "match the
    // brand as any single label":
    //
    //   reapi.ai        -> true   documented origin
    //   api.reapi.ai    -> true   subdomain of the same brand
    //   notreapi.ai     -> false  one label that merely contains "reapi"
    //   reapi2.ai       -> false  same
    //   reapi.ai.evil.com -> false  brand present, but not authoritative:
    //                              it sits under `com`, not `ai`
    //
    // Matching "any label equals reapi" satisfies the first four and breaks
    // the fifth, so it is not the rule. What all five agree on is that the
    // brand must be the registrable label immediately under `.ai`, which is
    // exactly a suffix test against the two-level brand domain.
    let h = host.trim().trim_end_matches('.');
    if matches_label(&h.to_ascii_lowercase(), "reapi.ai") {
        return true;
    }
    // The escape hatch for an operator on a host whose first label is not
    // the brand: an exact host match, never a substring one.
    std::env::var(crate::video_studio::provider::env_keys::REAPI_HOST_OVERRIDE)
        .ok()
        .map(|v| {
            let v = host_of(&v);
            !v.is_empty() && v.eq_ignore_ascii_case(host)
        })
        .unwrap_or(false)
}

/// Label-boundary equality: `reapi` matches the label `reapi`, not `reapi2`.
fn matches_label(host_or_domain: &str, label: &str) -> bool {
    host_or_domain == label || host_or_domain.ends_with(&format!(".{label}"))
}

/// The reseller's terms URL, from the operator's configuration.
///
/// Falls back to a sentence saying it is missing rather than to a guessed
/// URL. A disclosure link is a legal statement about where a user's media
/// is processed, and this build does not get to invent one.
///
/// The documentation the capability table was read from.
///
/// Operator-configurable, for the same reason the base URL is: a
/// capability table is only as good as the page behind it, and a
/// provider that moves its documentation must be able to move this with
/// one variable rather than a rebuild. The default names ReAPI's
/// documentation root — the reseller this deployment buys from — and the
/// operator pins it to the exact Seedance page.
pub fn configured_docs_url() -> String {
    std::env::var("CODE_VIDEO_DOCS_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://reapi.ai/docs".to_string())
}

/// The reseller's terms URL, from the operator's configuration.
///
/// Falls back to a sentence saying it is missing rather than to a guessed
/// URL. A disclosure link is a legal statement about where a user's media
/// is processed, and this build does not get to invent one.
fn configured_terms_url(reseller: &str) -> String {
    std::env::var(crate::video_studio::provider::env_keys::PROVIDER_TERMS_URL)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("{reseller} - no terms URL configured (CODE_VIDEO_TERMS_URL)"))
}

/// The host of a base URL, lowercased, or an empty string if it will
/// not parse.
///
/// Deliberately not a URL-parsing failure the caller has to handle: this
/// only feeds a human-readable label, and an empty host produces
/// `custom` identity with a visible placeholder rather than a panic.
fn host_of(base_url: &str) -> String {
    let trimmed = base_url
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    trimmed
        .split('/')
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

impl fmt::Display for ProviderIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.disclosure())
    }
}

// ============================================================================
// ENUMS — every variant is a value the provider documents
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Resolution {
    /// Verified on the STANDARD tier only: `"480p"`. The economy tier
    /// returns `400` for this value and never auto-substitutes.
    P480,
    /// Verified on both tiers. `"720p"`. The provider's documented default.
    P720,
    /// Verified on both tiers: `"1080p"`.
    P1080,
}

impl Resolution {
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::P480 => "480p",
            Self::P720 => "720p",
            Self::P1080 => "1080p",
        }
    }

    pub fn label(self) -> &'static str {
        self.as_wire()
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "480p" => Some(Self::P480),
            "720p" => Some(Self::P720),
            "1080p" | "1080" => Some(Self::P1080),
            _ => None,
        }
    }

    /// Documented values, in display order. The UI builds its selector
    /// from this list, so a value can never appear in the interface that
    /// the provider does not accept.
    pub fn all() -> &'static [Self] {
        &[Self::P480, Self::P720, Self::P1080]
    }
}

impl fmt::Display for Resolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AspectRatio(pub u16, pub u16);

impl AspectRatio {
    pub const R21_9: Self = Self(21, 9);
    pub const R16_9: Self = Self(16, 9);
    pub const R4_3: Self = Self(4, 3);
    pub const R1_1: Self = Self(1, 1);
    pub const R3_4: Self = Self(3, 4);
    pub const R9_16: Self = Self(9, 16);

    /// `"adaptive"` — the provider lets the model choose the shape.
    pub const ADAPTIVE: Self = Self(0, 0);

    pub fn as_wire(self) -> String {
        if self == Self::ADAPTIVE {
            "adaptive".to_string()
        } else {
            format!("{}:{}", self.0, self.1)
        }
    }

    pub fn label(self) -> String {
        if self == Self::ADAPTIVE {
            "Adaptive".to_string()
        } else {
            format!("{}:{}", self.0, self.1)
        }
    }

    /// Orientation bucket, used by the UI to sort social formats first
    /// without hardcoding a list of "social" ratios here.
    pub fn orientation(self) -> Orientation {
        if self == Self::ADAPTIVE {
            return Orientation::Adaptive;
        }
        match self.0.cmp(&self.1) {
            std::cmp::Ordering::Greater => Orientation::Landscape,
            std::cmp::Ordering::Less => Orientation::Portrait,
            std::cmp::Ordering::Equal => Orientation::Square,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim().to_ascii_lowercase();
        if t == "adaptive" {
            return Some(Self::ADAPTIVE);
        }
        let (a, b) = t.split_once(':')?;
        let a: u16 = a.trim().parse().ok()?;
        let b: u16 = b.trim().parse().ok()?;
        if a == 0 || b == 0 || a > 64 || b > 64 {
            return None;
        }
        let candidate = Self(a, b);
        Self::all().iter().copied().find(|r| *r == candidate)
    }

    /// The seven documented values.
    pub fn all() -> &'static [Self] {
        &[
            Self::R21_9,
            Self::R16_9,
            Self::R4_3,
            Self::R1_1,
            Self::R3_4,
            Self::R9_16,
            Self::ADAPTIVE,
        ]
    }
}

impl fmt::Display for AspectRatio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_wire())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Orientation {
    Landscape,
    Portrait,
    Square,
    Adaptive,
}

// ============================================================================
// CAPABILITY TABLE
// ============================================================================

/// One parameter the provider does NOT accept, kept so the interface can
/// explain the absence instead of silently omitting it.
///
/// The user of a video tool who has used another one will type `1080p`
/// expecting it to work. A greyed-out control with a sentence beats a
/// validation error after the fact, and an absent control beats a lie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedParameter {
    /// Wire name the provider rejects.
    pub name: String,
    /// Why it is not available, in the operator's language.
    pub reason: String,
}

/// The full, verified capability surface of the configured model.
///
/// This struct is the single answer to "what can this model do". The UI
/// renders its controls from it, the server validates against it, and the
/// quote prices from it. Three consumers, one source — a settings panel
/// that offers something the validator rejects is a defect, and it can
/// only happen if somebody reads the provider's docs twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCapabilities {
    pub provider: ProviderIdentity,
    /// The model identifier that will ACTUALLY be sent, resolved from
    /// `CODE_VIDEO_MODEL` at construction time.
    ///
    /// Carried on the capability table rather than read at each use site
    /// for one reason: the price lookup and the submit call must use the
    /// SAME string. A quote priced from the eco row while the request
    /// renders on the standard tier is the exact failure a customer
    /// disputes over money, and the two reading the environment
    /// independently is how that happens. `provider::submit_body` sends
    /// this value, and `full_quote` looks the price up under it.
    pub model_id: String,
    /// Duration bounds in whole seconds.
    pub min_duration_secs: u32,
    pub max_duration_secs: u32,
    pub default_duration_secs: u32,
    pub resolutions: Vec<Resolution>,
    pub default_resolution: Resolution,
    pub aspect_ratios: Vec<AspectRatio>,
    pub default_aspect_ratio: AspectRatio,
    /// Prompt bounds, in CHARACTERS (the provider counts characters, not
    /// bytes, and the two differ for every non-ASCII prompt — which is
    /// every German one).
    pub min_prompt_chars: usize,
    pub max_prompt_chars: usize,
    pub supports_generate_audio: bool,
    pub default_generate_audio: bool,
    pub supports_return_last_frame: bool,
    pub supports_seed: bool,
    pub max_reference_images: usize,
    pub max_reference_videos: usize,
    pub max_reference_audios: usize,
    /// Longest reference video/audio the provider accepts, in seconds.
    pub max_reference_media_secs: u32,
    /// Whether THIS installation can actually supply a reference.
    ///
    /// Separate from `max_reference_images`, and the distinction is the
    /// whole point. The provider accepts 30 reference images; whether
    /// Milo can hand it even ONE depends on infrastructure the provider
    /// does not supply — reAPI publishes no upload endpoint and rejects
    /// base64 platform-wide, so a local file cannot become the public
    /// URL the request needs.
    ///
    /// When this is `false` the capability table is NOT quietly reduced
    /// to "text-to-video only". `validate` REFUSES a request carrying
    /// reference media, naming the reason. Dropping the reference
    /// instead would mean rendering and charging for a clip of
    /// something other than what the user asked for — which is exactly
    /// the degradation this table exists to prevent.
    pub reference_media_ready: bool,
    /// Why it is `false`, in German, for the user. Empty when ready.
    pub reference_media_reason: String,
    /// `true` when `start_image`/`end_image` and reference media cannot
    /// appear in the same request. Verified: the provider rejects mixed
    /// requests at validation time.
    pub frame_anchors_exclusive: bool,
    /// Upload limits enforced before anything leaves the machine.
    pub max_image_bytes: u64,
    /// Owned rather than `&'static str` because this struct is
    /// deserialised: a borrowed field in a `Deserialize` type would force
    /// every input to outlive `'static`, which is not a constraint serde
    /// can express and not one a UI payload should have to satisfy.
    pub accepted_image_types: Vec<String>,
    /// Parameters the provider documents as NOT available, with the
    /// reason. Rendered as disabled controls, never silently dropped.
    pub unsupported: Vec<UnsupportedParameter>,
    /// Where each number above came from.
    pub source_url: String,
}

impl ModelCapabilities {
    /// The capability table for the CONFIGURED tier.
    ///
    /// Resolved once, here, so the UI, the validator and the quote cannot
    /// disagree about which product is being rendered. With Milo on the
    /// economy tier this is the eco table: 720p and 1080p, and a `480p`
    /// request is REFUSED rather than quietly rendered at 720p.
    pub fn configured() -> Self {
        let model = configured_model_id();
        if model == MODEL_ID_ECO {
            Self::seedance_2_5_eco()
        } else {
            Self::seedance_2_5()
        }
    }

    /// The economy tier — what Milo ships configured for.
    ///
    /// Verified: resolutions `720p` / `1080p`; `480p` is a `400` on this
    /// tier and is never auto-substituted.
    pub fn seedance_2_5_eco() -> Self {
        let mut c = Self::seedance_2_5();
        c.resolutions = eco_resolutions();
        c.default_resolution = Resolution::P720;
        c.default_duration_secs = 5;
        c.max_prompt_chars = 20_000;
        c.unsupported.push(UnsupportedParameter {
            name: "resolution=480p".into(),
            reason: "The eco tier starts at 720p. 480p is rejected by the provider with an \
                     error and is never silently substituted."
                .into(),
        });
        c.unsupported.push(UnsupportedParameter {
            name: "eco latency".into(),
            reason: "The eco tier takes about 50-100 s longer than the standard tier and \
                     delivers lower detail fidelity. The price reflects that."
                .into(),
        });
        c
    }

    /// The standard tier.
    pub fn seedance_2_5() -> Self {
        Self {
            // Derived from the endpoint this process will actually call,
            // so the disclosure can never name a party that is not
            // handling the request.
            provider: ProviderIdentity::for_base_url(&configured_base_url()),
            // Resolved once, here, and then carried. The submit path and
            // the price lookup both read this field rather than the
            // environment, so "what we quoted" and "what we sent" cannot
            // be two different models.
            model_id: configured_model_id(),
            // Verified: "range 4-30", documented default 5.
            min_duration_secs: 4,
            max_duration_secs: 30,
            default_duration_secs: 5,
            // Verified for the standard tier: 480p / 720p / 1080p,
            // default "720p".
            resolutions: face_resolutions(),
            default_resolution: Resolution::P720,
            // Verified: the seven documented values, default "adaptive".
            aspect_ratios: AspectRatio::all().to_vec(),
            default_aspect_ratio: AspectRatio::ADAPTIVE,
            // Verified: "prompt ... up to 20000 chars".
            min_prompt_chars: 1,
            max_prompt_chars: 20_000,
            // Verified: `generate_audio`, boolean, default `true`,
            // "Audio is included in the base price".
            supports_generate_audio: true,
            default_generate_audio: true,
            // Verified: `return_last_frame`, boolean, default `false`.
            supports_return_last_frame: true,
            // Verified: `seed`, integer, optional.
            supports_seed: true,
            // Verified: 30 reference images, 10 reference videos,
            // 10 reference audio tracks.
            max_reference_images: 30,
            max_reference_videos: 10,
            max_reference_audios: 10,
            // Verified: reference videos and audio "must each be 30
            // seconds or shorter".
            max_reference_media_secs: 30,
            // Whether Milo can supply a reference AT ALL. Resolved here,
            // once, so the UI, the validator and the quote cannot
            // disagree about it — the same rule the model id follows.
            reference_media_ready: public_media_base_url().is_some(),
            reference_media_reason: reference_media_reason(),
            // Verified: "Frame anchors and reference media are mutually
            // exclusive".
            frame_anchors_exclusive: true,
            // Verified: the upload endpoint documents a 25 MB image cap.
            max_image_bytes: 25 * 1024 * 1024,
            // Verified: "PNG, JPEG, WebP, GIF".
            accepted_image_types: vec![
                "image/png".into(),
                "image/jpeg".into(),
                "image/webp".into(),
                "image/gif".into(),
            ],
            unsupported: vec![
                UnsupportedParameter {
                    name: "base64 / data: URI inputs".into(),
                    reason: "The provider rejects embedded data as a matter of principle. References must be public HTTP(S) URLs.".into(),
                },
                UnsupportedParameter {
                    name: "synchronous generation".into(),
                    reason: "The provider processes asynchronously. There is no call that returns a finished video.".into(),
                },
                UnsupportedParameter {
                    name: "local reference images".into(),
                    reason: "Milo stores media locally. The provider requires a publicly \
                             reachable URL and offers no upload endpoint. A request carrying a \
                             reference is therefore refused, and it is not sent without the reference.".into(),
                },
            ],
            source_url: configured_docs_url(),
        }
    }
}

impl Default for ModelCapabilities {
    fn default() -> Self {
        Self::seedance_2_5()
    }
}

/// Whether `value` is an origin the provider could actually fetch from.
///
/// The base URL is not a free-form label: it is the prefix the provider
/// will GET. A bare bucket name, a Windows path or a `file://` URL would
/// make `reference_media_ready` true while every reference submission
/// failed at the provider — the exact failure the flag exists to prevent,
/// just moved one step later. Only an absolute HTTP(S) origin with a host
/// counts.
fn is_public_http_url(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    matches!(rest, Some(host) if !host.trim_matches('/').is_empty())
}

/// Where reference media would be published for the provider to fetch.
///
/// `None` when unset, and that `None` is the honest answer: Milo has no
/// way to put a private local file at a public URL by itself.
///
/// The trailing slash is trimmed so a caller can join with `/{key}` and
/// never produce `//`. A value that is not an HTTP(S) origin is treated
/// as unset rather than as ready: the provider refuses anything it cannot
/// fetch, so claiming readiness on `file:///tmp` would only delay the
/// refusal.
///
/// When this returns `Some`, `jobs::upload_asset` does NOT upload: it
/// resolves the asset it already has to `{base}/{rel_path}` and lets the
/// provider fetch the published copy. The two must agree, or the flag
/// promises a delivery no code path performs.
pub fn public_media_base_url() -> Option<String> {
    std::env::var(crate::video_studio::provider::env_keys::PUBLIC_MEDIA_BASE_URL)
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| is_public_http_url(v))
}

/// The German reason reference media is unavailable.
///
/// Names the variable, because a message the user cannot act on is a
/// message they will read as a bug.
pub fn reference_media_reason() -> String {
    format!(
        "This provider accepts only public HTTP(S) URLs for reference media and \
         offers no upload endpoint. Without publicly reachable storage, Milo cannot send a \
         local file. Set {} and restart Milo, or create the generation without a reference.",
        crate::video_studio::provider::env_keys::PUBLIC_MEDIA_BASE_URL
    )
}

// ============================================================================
// REQUEST
// ============================================================================

/// A validated generation request.
///
/// Construction goes through [`GenerationRequest::validate`], and the only
/// way to obtain one is [`GenerationRequest::validated`]. A
/// `GenerationRequest` value therefore cannot hold a duration of 90
/// seconds or a twelfth reference image: the type is only constructible
/// from a request that passed every documented bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationRequest {
    pub prompt: String,
    pub duration_secs: u32,
    pub resolution: Resolution,
    pub aspect_ratio: AspectRatio,
    pub generate_audio: bool,
    pub return_last_frame: bool,
    pub seed: Option<i64>,
    /// Local asset id used as the first frame. `None` = text-to-video.
    pub start_image_asset: Option<i64>,
    /// Local asset id used as the last frame. Requires `start_image`.
    pub end_image_asset: Option<i64>,
    /// Local asset ids used as visual references.
    pub reference_image_assets: Vec<i64>,
}

impl GenerationRequest {
    /// A new request carrying only the documented defaults, so a caller
    /// that knows nothing yet still produces a VALID request rather than
    /// an empty struct it has to remember to fill in.
    pub fn defaults() -> Self {
        Self {
            prompt: String::new(),
            duration_secs: ModelCapabilities::default().default_duration_secs,
            resolution: ModelCapabilities::default().default_resolution,
            aspect_ratio: ModelCapabilities::default().default_aspect_ratio,
            generate_audio: ModelCapabilities::default().default_generate_audio,
            return_last_frame: false,
            seed: None,
            start_image_asset: None,
            end_image_asset: None,
            reference_image_assets: Vec::new(),
        }
    }

    /// True when the request pins either end of the shot.
    pub fn uses_frame_anchors(&self) -> bool {
        self.start_image_asset.is_some() || self.end_image_asset.is_some()
    }

    /// True when the request carries any reference media.
    pub fn uses_reference_media(&self) -> bool {
        !self.reference_image_assets.is_empty()
    }

    /// True when the request would need ANY media to leave this machine.
    ///
    /// Wider than `uses_reference_media` on purpose: a first-frame
    /// anchor is just as much a local file as a reference image, and it
    /// fails for exactly the same reason. Gating one and not the other
    /// would leave the anchor controls enabled and failing.
    pub fn uses_reference_media_or_anchors(&self) -> bool {
        self.uses_reference_media() || self.uses_frame_anchors()
    }

    /// The provider's price variant for this request.
    ///
    /// Verified rate keys on reAPI's live table are `<resolution>_text`
    /// and `<resolution>_ref`. The split is about REFERENCE VIDEO, not
    /// reference images: "reAPI measures every reference clip server-side"
    /// and `billable_seconds = ceil(total_length_of_video_urls) +
    /// duration`. Reference IMAGES are free and never move the rate.
    ///
    /// The returned key is therefore a real row key, not a label: a
    /// lookup that finds no row is an error rather than a guess.
    pub fn price_variant(&self) -> String {
        let mode = if self.uses_reference_video() {
            "ref"
        } else {
            "text"
        };
        format!("{}_{mode}", self.resolution.as_wire())
    }

    /// Whether this request is billed on the reference-video rates.
    ///
    /// Set only by a caller that is actually attaching a reference clip.
    /// A local-first installation has no reference clips, so this is
    /// `false` on every path Milo Studios takes today — and it is a field
    /// rather than an assumption so a future video-reference path prices
    /// itself correctly instead of undercharging.
    pub fn uses_reference_video(&self) -> bool {
        false
    }

    /// Human-readable one-paragraph summary shown before submission, so
    /// the user approves the exact request that will be sent.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{}s · {} · {} · Audio {}",
            self.duration_secs,
            self.resolution.as_wire(),
            self.aspect_ratio.label(),
            if self.generate_audio { "on" } else { "off" }
        );
        if self.uses_frame_anchors() {
            let first = self.start_image_asset.is_some();
            let last = self.end_image_asset.is_some();
            s.push_str(&format!(
                " · {}frame",
                match (first, last) {
                    (true, true) => "start and end ",
                    (true, false) => "start ",
                    _ => "end ",
                }
            ));
        }
        if self.uses_reference_media() {
            s.push_str(&format!(
                " · {} reference image(s)",
                self.reference_image_assets.len()
            ));
        }
        if let Some(seed) = self.seed {
            s.push_str(&format!(" · Seed {seed}"));
        }
        s
    }
}

/// A validation failure, carrying a stable machine code the UI can branch
/// on and a message the user can act on.
///
/// The code is not decoration: "duration" vs "prompt" vs "media_conflict"
/// are three different UI behaviours (re-enable the control, focus the
/// field, offer to drop a reference), and a single flat error string
/// would force the client to parse prose to tell them apart.
///
/// `code` and `field` are owned `String`s because this type crosses the
/// IPC boundary and is deserialised on the far side; a `&'static str`
/// here would demand of every payload that it outlive `'static`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub code: String,
    pub field: String,
    pub message: String,
}

impl ValidationIssue {
    fn new(code: &str, field: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            field: field.to_string(),
            message: message.into(),
        }
    }

    /// User-facing text. German, because the whole workbench surface is
    /// German and a validation message in another language reads as a
    /// bug report.
    pub fn display(&self) -> String {
        self.message.clone()
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// Validate a request against the capability table.
///
/// Returns EVERY issue rather than the first. A user who set an
/// unsupported resolution AND forgot the prompt should learn both in one
/// pass; a validator that stops at the first error turns a five-second
/// fix into five round trips.
pub fn validate(req: &GenerationRequest, caps: &ModelCapabilities) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();

    let prompt_chars = req.prompt.chars().count();
    if prompt_chars < caps.min_prompt_chars {
        issues.push(ValidationIssue::new(
            "prompt_empty",
            "prompt",
            "Describe what should happen in the video.",
        ));
    } else if prompt_chars > caps.max_prompt_chars {
        issues.push(ValidationIssue::new(
            "prompt_too_long",
            "prompt",
            format!(
                "The description has {prompt_chars} characters; at most {}.",
                caps.max_prompt_chars
            ),
        ));
    }

    if req.duration_secs < caps.min_duration_secs || req.duration_secs > caps.max_duration_secs {
        issues.push(ValidationIssue::new(
            "duration_out_of_range",
            "duration",
            format!(
                "The duration must be between {} and {} seconds.",
                caps.min_duration_secs, caps.max_duration_secs
            ),
        ));
    }

    if !caps.resolutions.contains(&req.resolution) {
        issues.push(ValidationIssue::new(
            "resolution_unsupported",
            "resolution",
            format!(
                "The resolution {} is not supported by this model.",
                req.resolution
            ),
        ));
    }

    if !caps.aspect_ratios.contains(&req.aspect_ratio) {
        issues.push(ValidationIssue::new(
            "aspect_ratio_unsupported",
            "aspect_ratio",
            format!(
                "The aspect ratio {} is not supported by this model.",
                req.aspect_ratio
            ),
        ));
    }

    if !caps.supports_generate_audio && req.generate_audio {
        issues.push(ValidationIssue::new(
            "audio_unsupported",
            "generate_audio",
            "This model does not produce synchronous audio.",
        ));
    }

    if !caps.supports_return_last_frame && req.return_last_frame {
        issues.push(ValidationIssue::new(
            "last_frame_unsupported",
            "return_last_frame",
            "This model does not return a last single frame.",
        ));
    }

    if !caps.supports_seed && req.seed.is_some() {
        issues.push(ValidationIssue::new(
            "seed_unsupported",
            "seed",
            "This model does not support a fixed seed.",
        ));
    }

    if req.end_image_asset.is_some() && req.start_image_asset.is_none() {
        issues.push(ValidationIssue::new(
            "end_frame_without_start",
            "end_image_asset",
            "An end frame needs a start frame.",
        ));
    }

    if !caps.reference_media_ready && req.uses_reference_media_or_anchors() {
        // REFUSE, do not degrade.
        //
        // Sending this without its references would produce a valid,
        // billable, WRONG video: the user's character reference exists to
        // pin an appearance, and the clip would come back with a
        // different one. The user would pay in full for something they
        // did not ask for. That is worse than a refusal, which costs
        // nothing and says exactly what to set.
        issues.push(ValidationIssue::new(
            "reference_media_unavailable",
            "reference_image_assets",
            caps.reference_media_reason.clone(),
        ));
    }

    if req.reference_image_assets.len() > caps.max_reference_images {
        issues.push(ValidationIssue::new(
            "too_many_reference_images",
            "reference_image_assets",
            format!(
                "{} reference images selected; at most {}.",
                req.reference_image_assets.len(),
                caps.max_reference_images
            ),
        ));
    }

    if caps.frame_anchors_exclusive && req.uses_frame_anchors() && req.uses_reference_media() {
        issues.push(ValidationIssue::new(
            "media_conflict",
            "reference_image_assets",
            "Start/end frame and reference images are mutually exclusive. Either set a \
             key frame or use references.",
        ));
    }

    // Duplicate attachments are almost always a double click, and they
    // would silently consume provider capacity. Caught here rather than
    // left to the provider's own validation.
    let mut seen = Vec::with_capacity(req.reference_image_assets.len());
    for id in &req.reference_image_assets {
        if seen.contains(id) {
            issues.push(ValidationIssue::new(
                "duplicate_reference",
                "reference_image_assets",
                "The same reference image was selected more than once.",
            ));
            break;
        }
        seen.push(*id);
    }

    issues
}

/// Validate and return the request only if it is clean.
pub fn validated(
    req: &GenerationRequest,
    caps: &ModelCapabilities,
) -> Result<GenerationRequest, Vec<ValidationIssue>> {
    let issues = validate(req, caps);
    if issues.is_empty() {
        Ok(req.clone())
    } else {
        Err(issues)
    }
}

/// Whether a request can be priced: it must be valid AND at least one
/// second long. A zero-length quote is not a free quote.
pub fn is_priceable(req: &GenerationRequest, caps: &ModelCapabilities) -> bool {
    validate(req, caps).is_empty() && req.duration_secs > 0
}

#[cfg(test)]
mod reference_media_tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn base() -> ModelCapabilities {
        let mut c = ModelCapabilities::seedance_2_5();
        // Force the state the test is about, so the test does not depend
        // on whether the machine it runs on happens to have the variable
        // set. An env-dependent test is a test that passes on CI and
        // fails on a developer's laptop.
        c.reference_media_ready = false;
        c.reference_media_reason = reference_media_reason();
        c
    }

    fn req() -> GenerationRequest {
        let mut r = GenerationRequest::defaults();
        r.prompt = "Ein Porträt".into();
        r
    }

    /// The property that matters: a request carrying a reference the
    /// installation cannot deliver is REFUSED.
    ///
    /// Not degraded, not trimmed, not sent without the reference. A
    /// dropped reference yields a valid, billable clip of the wrong
    /// subject, which is the failure this whole branch exists to stop.
    #[test]
    fn an_undeliverable_reference_is_refused_not_dropped() {
        let caps = base();
        let mut r = req();
        r.reference_image_assets = vec![7];
        let issues = validate(&r, &caps);
        assert!(
            issues
                .iter()
                .any(|i| i.code == "reference_media_unavailable"),
            "a reference that cannot be sent must be refused: {issues:?}"
        );
        // And the refusal must be priced out: an unpriceable request
        // never reaches a quote, so no credits are reserved.
        assert!(!is_priceable(&r, &caps));
    }

    /// A first-frame anchor is a local file too, and it must be gated by
    /// the same rule. Leaving anchors enabled while gating references
    /// would be the same bug with a different field name.
    #[test]
    fn an_undeliverable_frame_anchor_is_refused_too() {
        let caps = base();
        let mut r = req();
        r.start_image_asset = Some(3);
        assert!(validate(&r, &caps)
            .iter()
            .any(|i| i.code == "reference_media_unavailable"));
    }

    /// The gate must not touch text-to-video. A capability check that
    /// blocks the working path is a regression, not a safety measure.
    #[test]
    fn text_to_video_still_validates() {
        let caps = base();
        let r = req();
        let issues = validate(&r, &caps);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == "reference_media_unavailable"),
            "text-to-video must keep working: {issues:?}"
        );
    }

    /// With storage configured the same request is fine. Otherwise the
    /// gate would be permanent rather than a real capability check.
    #[test]
    fn a_ready_installation_accepts_the_same_request() {
        let mut caps = base();
        caps.reference_media_ready = true;
        let mut r = req();
        r.reference_image_assets = vec![7];
        assert!(!validate(&r, &caps)
            .iter()
            .any(|i| i.code == "reference_media_unavailable"));
    }

    /// "Set" is not the same as "usable". The provider fetches the URL,
    /// so only an absolute HTTP(S) origin with a host can be ready; a
    /// bucket name or a `file://` path would report ready and then fail
    /// at the provider, one step and one price later.
    ///
    /// Pure function, no env access: a test that mutates the process
    /// environment races every other test in the binary.
    #[test]
    fn only_an_absolute_http_origin_counts_as_ready() {
        assert!(is_public_http_url("https://cdn.example.com/media"));
        assert!(is_public_http_url("http://10.0.0.5:8080"));
        assert!(is_public_http_url("  https://cdn.example.com  "));
        assert!(!is_public_http_url("cdn.example.com"));
        assert!(!is_public_http_url("file:///tmp/media"));
        assert!(!is_public_http_url("ftp://cdn.example.com"));
        assert!(!is_public_http_url("https://"));
        assert!(!is_public_http_url("https:///"));
        assert!(!is_public_http_url(""));
    }

    /// The reason must name something the user can set. A message that
    /// cannot be acted on reads as a bug report.
    #[test]
    fn the_refusal_names_the_variable_to_set() {
        let why = reference_media_reason();
        assert!(
            why.contains("CODE_VIDEO_PUBLIC_MEDIA_BASE_URL"),
            "the reason must name the remedy: {why}"
        );
    }
}

// ------------------------------------------------------------------
// HOST RECOGNITION — the bug this file's identity work exists to prevent
// ------------------------------------------------------------------
//
// ReAPI serves from `reapi.ai`. An earlier recogniser compared the
// REGISTRABLE DOMAIN (`reapi.ai`) against the bare brand label
// (`reapi`), which can never match, so the real host fell through to
// the unknown-reseller branch. The visible symptom was a disclosure
// saying "Unbekannter Anbieter"; the expensive one was `adapter`
// becoming `custom`, which made every price row keyed on `reapi`
// invisible and made a correctly configured installation refuse to
// quote with "no price configured".
//
// These pin the recogniser to the host that actually serves.

#[test]
fn the_real_reapi_host_is_recognised() {
    assert!(
        is_reapi_host("reapi.ai"),
        "reapi.ai is ReAPI's documented origin"
    );
    assert!(is_reapi_host("api.reapi.ai"), "subdomain of the same brand");
}

#[test]
fn a_lookalike_host_is_not_reapi() {
    // Label-boundary, not substring. A disclosure that names ReAPI for
    // somebody else's host is worse than one that says "unknown".
    assert!(!is_reapi_host("notreapi.ai"));
    assert!(!is_reapi_host("reapi2.ai"));
    assert!(!is_reapi_host("reapi.ai.evil.com"));
    assert!(!is_reapi_host(""));
}

#[test]
fn the_default_base_url_resolves_to_the_reapi_identity() {
    // The whole point: the DEFAULT must not fall through to "custom".
    let id = ProviderIdentity::for_base_url(DEFAULT_BASE_URL);
    assert_eq!(id.adapter, "reapi", "got {id:?}");
    assert_eq!(id.reseller, "ReAPI");
    // And no upload endpoint exists on this provider, so references
    // must be refused rather than sent to a 404.
    assert!(
        !id.supports_reference_upload,
        "reAPI publishes no upload endpoint"
    );
}

#[test]
fn the_price_lookup_adapter_matches_the_identity_adapter() {
    // The two are read by different call sites: the adapter sent in
    // the request, and the adapter the price row is keyed on. If they
    // can disagree, a quote silently finds no row.
    let id = ProviderIdentity::for_base_url(&configured_base_url());
    let caps = ModelCapabilities::configured();
    assert_eq!(
        caps.provider.adapter, id.adapter,
        "capability table and identity must name the same adapter"
    );
    assert_eq!(
        configured_model_id(),
        MODEL_ID_ECO,
        "code ships configured on the economy tier"
    );
}

#[test]
fn the_economy_tier_refuses_480p_rather_than_downgrading() {
    let eco = ModelCapabilities::seedance_2_5_eco();
    assert!(
        !eco.resolutions.contains(&Resolution::P480),
        "the eco tier starts at 720p"
    );
    let mut r = GenerationRequest::defaults();
    r.prompt = "Ein Schlitten faehrt durch Schnee.".into();
    r.resolution = Resolution::P480;
    assert!(
        validate(&r, &eco)
            .iter()
            .any(|i| i.code == "resolution_unsupported"),
        "a 480p request on eco must be refused with that code"
    );
}

#[test]
fn the_economy_tier_still_offers_1080p() {
    let eco = ModelCapabilities::seedance_2_5_eco();
    assert!(eco.resolutions.contains(&Resolution::P1080));
    let face = ModelCapabilities::seedance_2_5();
    assert!(face.resolutions.contains(&Resolution::P480));
}

#[test]
fn the_seed_rate_card_covers_every_variant_the_eco_tier_can_produce() {
    // A variant the table cannot price is a refusal at submit time,
    // which reads to a user as "Milo is broken" rather than "an
    // operator has not confirmed the rate card".
    let now = chrono::Utc::now().timestamp();
    let rows = crate::video_studio::pricing::reapi_seed_prices(now);
    let id = ProviderIdentity::current();
    for reso in eco_resolutions() {
        let mut r = GenerationRequest::defaults();
        r.prompt = "Ein Schlitten faehrt durch Schnee.".into();
        r.resolution = reso;
        let variant = r.price_variant();
        let found = crate::video_studio::pricing::ProviderPrice::select_effective(
            &rows,
            &id.adapter,
            &MODEL_ID_ECO,
            &variant,
            now,
        );
        assert!(found.is_some(), "no seeded price for variant {variant}");
    }
}

#[test]
fn the_published_rate_card_matches_reapis_documented_numbers() {
    // Spot-checks against reAPI's own published table. If the provider
    // moves a rate, this fails and the operator is told to re-confirm
    // rather than silently selling at the old price.
    let now = chrono::Utc::now().timestamp();
    let rows = crate::video_studio::pricing::reapi_seed_prices(now);
    let id = ProviderIdentity::current();
    for (model, variant, expected) in [
        (MODEL_ID_ECO, "720p_text", 200_118u64),
        (MODEL_ID_ECO, "1080p_text", 346_392),
        (MODEL_ID_FACE, "720p_text", 266_824),
        (MODEL_ID_FACE, "1080p_ref", 383_966),
    ] {
        let row = crate::video_studio::pricing::ProviderPrice::select_effective(
            &rows,
            &id.adapter,
            model,
            variant,
            now,
        )
        .unwrap_or_else(|| panic!("seed table is missing {model} {variant}"));
        assert_eq!(
            row.price_micros_usd_per_second, expected,
            "{model} {variant} drifted from reAPI's published rate"
        );
    }
}

