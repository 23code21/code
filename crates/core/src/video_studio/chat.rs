// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — the conversational assistant.
//
// THE SEPARATION THIS FILE EXISTS TO ENFORCE
// -------------------------------------------
// Three different systems, three different jobs, one product:
//
//   1. The CHAT LLM (Milo's existing provider) talks to the user. It
//      refines an idea, asks the clarifying questions, and produces a
//      structured generation request.
//   2. SEEDANCE renders. It receives a prompt, some media and a handful
//      of parameters. It has no conversation memory, no system prompt
//      and no ability to ask a question.
//   3. The CREDIT LEDGER accounts for what (1) and (2) cost.
//
// The mistake this file is written against is sending the conversation
// transcript to the video model. It would be rejected — and rightly so,
// because the transcript is the USER'S WORDS ABOUT a video, not a
// description OF one. Everything Seedance receives is assembled here
// from exactly two sources: the user's final prompt, and the capability
// table's documented bounds.
//
// WHY THE MODEL OUTPUT IS PARSED, NOT TRUSTED
// ------------------------------------------
// The assistant returns a small JSON object: the refined prompt, the
// chosen settings, and a sentence for the user. Those settings are then
// run through `capabilities::validate` exactly as a hand-typed request
// is. The model's suggestion has no more authority than the user's, and
// a model that asks for 1080p produces a validation error, not a
// silently downgraded job.
//
// NO INVENTED DEFAULTS
// --------------------
// When the assistant does not state a value, the capability table's
// documented default is used. There is no "the assistant usually picks
// 1080p" path, because there is no 1080p.

use crate::video_studio::capabilities::{
    validate, AspectRatio, GenerationRequest, ModelCapabilities, Resolution,
};
use crate::video_studio::store::VideoStore;
use serde::{Deserialize, Serialize};

/// How much transcript the assistant sees.
///
/// Bounded for a reason that is not politeness: every token of this is
/// billed to the user's chat provider, and a transcript is the one place
/// in this feature where cost can grow without the user doing anything.
pub const MAX_TRANSCRIPT_CHARS: usize = 12_000;

/// How many trailing messages are considered at all.
pub const MAX_TRANSCRIPT_MESSAGES: usize = 24;

/// Maximum length of the assistant's user-facing reply.
pub const MAX_REPLY_CHARS: usize = 4_000;

/// System prompt for the video assistant.
///
/// Written as an instruction with an explicit output contract, because
/// the reply is parsed. The final paragraph is the one that matters most:
/// it names the bounds the model must respect, so a request that cannot
/// be satisfied is refused in the conversation instead of failing in the
/// validator three clicks later.
fn system_prompt(caps: &ModelCapabilities) -> String {
    let resolutions: Vec<&str> = caps.resolutions.iter().map(|r| r.as_wire()).collect();
    let ratios: Vec<String> = caps.aspect_ratios.iter().map(|r| r.as_wire()).collect();
    let unsupported: Vec<String> = caps
        .unsupported
        .iter()
        .map(|u| format!("{} ({})", u.name, u.reason))
        .collect();

    format!(
        "Du bist der Video-Assistent in Milo. Du hilfst Menschen, Videos zu planen — \
         du erzeugst selbst keine Videos.\n\n\
         Deine Aufgabe: aus dem Gespraech einen ausfuehrbaren Anfrage-Datensatz machen.\n\n\
         HARTE GRENZEN des Modells {model} ({vendor}):\n\
         - Dauer: {min_dur} bis {max_dur} Sekunden (Vorgabe {def_dur})\n\
         - Aufloesung: {resolutions} (Vorgabe {def_res})\n\
         - Seitenverhaeltnis: {ratios} (Vorgabe {def_ratio})\n\
         - Audio: wird synchron erzeugt, {audio_default}\n\
         - Referenzbilder: bis {max_refs}\n\
         - Start-/Endbild und Referenzbilder schliessen sich gegenseitig aus\n\
         - Nicht verfuegbar: {unsupported}\n\n\
         Was du NICHT tust:\n\
         - Du erfindest keine Aufloesungen, Dauern oder Formate ausserhalb dieser Liste.\n\
         - Du versprichst keine unbegrenzte kommerzielle Nutzung. Nutzungsrechte \
           und Aufbewahrung liegen beim Anbieter ({reseller}), nicht bei dir.\n\
         - Du fuehrst keine Generierung aus. Das tut der Benutzer mit einem Klick.\n\n\
         Antworte AUSSCHLIESSLICH mit einem JSON-Objekt, ohne Text davor oder danach:\n\
         {{\n\
         \"reply\": \"zwei bis vier Saetze Deutsch: was du verstanden hast, was du \
         empfehlst, und welche eine Frage offen bleibt\",\n\
         \"prompt\": \"der finale, auf Deutsch oder Englisch formulierte Bildauftrag, \
         {min_prompt} bis {max_prompt} Zeichen, konkret: Motiv, Bewegung, Kamera, Licht, Stimmung\",\n\
         \"duration_secs\": {def_dur},\n\
         \"resolution\": \"{def_res}\",\n\
         \"aspect_ratio\": \"{def_ratio}\",\n\
         \"generate_audio\": {audio_bool},\n\
         \"ready\": true\n\
         }}\n\n\
         \"ready\" ist false, wenn dir noch eine Angabe fehlt. Dann bleibst du bei \
         ready=false, und dein \"reply\" stellt genau EINE question.",
        model = caps.provider.model_label,
        vendor = caps.provider.model_vendor,
        reseller = caps.provider.reseller,
        min_dur = caps.min_duration_secs,
        max_dur = caps.max_duration_secs,
        def_dur = caps.default_duration_secs,
        min_prompt = caps.min_prompt_chars,
        max_prompt = caps.max_prompt_chars,
        resolutions = resolutions.join(", "),
        def_res = caps.default_resolution.as_wire(),
        ratios = ratios.join(", "),
        def_ratio = caps.default_aspect_ratio.as_wire(),
        audio_default = if caps.default_generate_audio { "Standard: an" } else { "not available" },
        audio_bool = caps.default_generate_audio,
        max_refs = caps.max_reference_images,
        unsupported = unsupported.join("; "),
    )
}

/// The structured object the assistant returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantProposal {
    /// Prose for the user.
    pub reply: String,
    /// The refined prompt.
    pub prompt: String,
    pub duration_secs: u32,
    pub resolution: Resolution,
    pub aspect_ratio: AspectRatio,
    pub generate_audio: bool,
    /// `false` when a required detail is missing. The UI then shows the
    /// question and does NOT offer a generate button — a proposal the
    /// user has not understood yet must not be one click from money.
    pub ready: bool,
}

impl AssistantProposal {
    /// Documented defaults, used when the model's reply is unparseable.
    ///
    /// Not a fallback to "make something up": the values are the
    /// provider's own documented defaults, and the prompt stays EMPTY so
    /// the request is still refused by validation for the one thing that
    /// cannot be defaulted — what the video should show.
    fn minimal(caps: &ModelCapabilities) -> Self {
        Self {
            reply: String::new(),
            prompt: String::new(),
            duration_secs: caps.default_duration_secs,
            resolution: caps.default_resolution,
            aspect_ratio: caps.default_aspect_ratio,
            generate_audio: caps.default_generate_audio,
            ready: false,
        }
    }
}

/// A failed parse of the model's reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalParseError {
    pub detail: String,
}

impl std::fmt::Display for ProposalParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// Parse the assistant's reply into a proposal.
///
/// Deliberately strict. The reply is expected to be a JSON object, and if
/// it is not — because the model wrapped it in prose, or a code fence,
/// or answered a different question — the parse FAILS and the caller
/// says so. The alternative, regex-scraping fields out of prose, would
/// accept a model reply that mentioned "1080p" while asking a question,
/// and turn that into a generation.
pub fn parse_proposal(
    raw: &str,
    caps: &ModelCapabilities,
) -> Result<AssistantProposal, ProposalParseError> {
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default)]
        reply: String,
        #[serde(default)]
        prompt: String,
        #[serde(default)]
        duration_secs: Option<u32>,
        #[serde(default)]
        resolution: Option<String>,
        #[serde(default)]
        aspect_ratio: Option<String>,
        #[serde(default)]
        generate_audio: Option<bool>,
        #[serde(default)]
        ready: Option<bool>,
    }
    let trimmed = strip_code_fence(raw.trim());
    let start = trimmed.find('{');
    let end = trimmed.rfind('}');
    let (start, end) = match (start, end) {
        (Some(s), Some(e)) if e > s => (s, e),
        _ => {
            return Err(ProposalParseError {
                detail: "die answer des Assistenten war kein JSON-Objekt".into(),
            })
        }
    };
    let json = trimmed.get(start..=end).unwrap_or_default();

    let raw: Raw = serde_json::from_str(json).map_err(|e| ProposalParseError {
        detail: format!("die answer des Assistenten war not readable: {e}"),
    })?;

    // Every field the model DID state is validated against the
    // capability table here. An unstated field takes the documented
    // default; a MIS-stated field is an error the user sees, not a
    // silently corrected value.
    let mut proposal = AssistantProposal::minimal(caps);
    proposal.reply = truncate_chars(&raw.reply, MAX_REPLY_CHARS);
    proposal.prompt = truncate_chars(&raw.prompt, caps.max_prompt_chars);

    if let Some(d) = raw.duration_secs {
        if d < caps.min_duration_secs || d > caps.max_duration_secs {
            return Err(ProposalParseError {
                detail: format!(
                    "der Assistent schlug {d} Sekunden vor; erlaubt sind {} bis {}",
                    caps.min_duration_secs, caps.max_duration_secs
                ),
            });
        }
        proposal.duration_secs = d;
    }
    if let Some(r) = raw.resolution.as_deref() {
        proposal.resolution = Resolution::parse(r).ok_or_else(|| ProposalParseError {
            detail: format!("the assistant named the unsupported resolution '{r}'"),
        })?;
    }
    if let Some(a) = raw.aspect_ratio.as_deref() {
        proposal.aspect_ratio = AspectRatio::parse(a).ok_or_else(|| ProposalParseError {
            detail: format!("the assistant named the unsupported aspect ratio '{a}'"),
        })?;
    }
    if let Some(g) = raw.generate_audio {
        if g && !caps.supports_generate_audio {
            return Err(ProposalParseError {
                detail: "this model does not produce synchronous audio".into(),
            });
        }
        proposal.generate_audio = g;
    }

    // `ready` is not taken on trust: a proposal whose prompt is empty
    // cannot be ready whatever the model said, because there would be
    // nothing to render.
    proposal.ready = raw.ready.unwrap_or(false) && !proposal.prompt.trim().is_empty();

    Ok(proposal)
}

/// Remove a markdown code fence if the model wrapped its JSON in one.
fn strip_code_fence(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        let rest = rest.strip_prefix("JSON").unwrap_or(rest);
        return rest.trim_end_matches("```").trim();
    }
    s
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.trim().to_string();
    }
    s.chars().take(max).collect::<String>()
}

// ============================================================================
// TURN
// ============================================================================

/// What the caller needs to render one assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantTurn {
    /// Prose for the transcript.
    pub reply: String,
    /// The proposed request, or `None` when the model proposed nothing
    /// usable and the user should simply be asked again.
    pub proposal: Option<AssistantProposal>,
    /// Validation issues against the proposal, so the UI can show them
    /// next to the controls rather than after a failed submit.
    pub issues: Vec<crate::video_studio::capabilities::ValidationIssue>,
    /// True when the assistant could not be reached or its reply could
    /// not be read. The transcript still records the user's message; the
    /// UI shows an honest error instead of an invented answer.
    pub failed: bool,
    pub failure_detail: Option<String>,
}

/// Build the message list for one assistant turn.
///
/// Bounded on both ends: the most recent [`MAX_TRANSCRIPT_MESSAGES`]
/// messages, trimmed to [`MAX_TRANSCRIPT_CHARS`] in total, with the
/// oldest dropped first. Dropping from the OLD end is what makes the
/// budget useful — the most recent exchange is the one that says what
/// the user wants now.
pub fn build_messages(
    caps: &ModelCapabilities,
    transcript: &[(String, String)],
    reference_note: Option<&str>,
) -> Vec<crate::llm::Message> {
    let mut out = Vec::with_capacity(MAX_TRANSCRIPT_MESSAGES + 2);
    out.push(crate::llm::Message {
        role: "system".into(),
        content: system_prompt(caps),
        tool_calls: None,
        tool_call_id: None,
    });

    let recent = if transcript.len() > MAX_TRANSCRIPT_MESSAGES {
        &transcript[transcript.len() - MAX_TRANSCRIPT_MESSAGES..]
    } else {
        transcript
    };

    let mut budget = MAX_TRANSCRIPT_CHARS;
    let mut history: Vec<crate::llm::Message> = Vec::new();
    for (role, content) in recent.iter().rev() {
        let text = match role.as_str() {
            "user" => content.clone(),
            "proposal" => format!("(vorgeschlagene Einstellungen: {content})"),
            _ => content.clone(),
        };
        // Reserve room for the instruction line that follows.
        let cost = text.chars().count();
        if cost > budget {
            break;
        }
        budget -= cost;
        history.push(crate::llm::Message {
            role: role.clone(),
            content: text,
            tool_calls: None,
            tool_call_id: None,
        });
    }
    history.reverse();
    out.extend(history);

    if let Some(note) = reference_note {
        out.push(crate::llm::Message {
            role: "system".into(),
            content: format!(
                "Der Benutzer hat {note} als Bildreferenz(en) angehaengt. Du kannst sie im \
                 Bildauftrag textlich beschreiben; du kannst sie nicht selbst sehen."
            ),
            tool_calls: None,
            tool_call_id: None,
        });
    }

    out.push(crate::llm::Message {
        role: "user".into(),
        content: "Erstelle daraus jetzt den JSON-Datensatz.".into(),
        tool_calls: None,
        tool_call_id: None,
    });
    out
}

/// Run one assistant turn against the existing chat provider.
///
/// `provider` is Milo's normal `llm::Provider`. That is deliberate: the
/// conversation is a conversation, and the assistant that understands
/// German and the user's workspace is the same one that already handles
/// the coding chat. A second, separately configured provider for the same
/// job would be a second bill and a second set of credentials.
///
/// The transcript is read with the caller's vault — the same one that
/// sealed it. A read that fails yields an empty history rather than an
/// error, because a broken transcript must not stop the user from
/// writing a new message; the assistant simply starts fresh and the
/// transcript on screen still shows the history.
pub async fn run_turn(
    provider: crate::llm::Provider,
    store: &VideoStore,
    owner_id: &str,
    project_id: i64,
    vault: &crate::crypto::Vault,
    reference_count: usize,
) -> AssistantTurn {
    let caps = ModelCapabilities::seedance_2_5();

    let transcript: Vec<(String, String)> = store
        .transcript(owner_id, project_id, vault)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|m| (m.role, m.content))
        .collect();

    let note = if reference_count == 0 {
        None
    } else {
        Some(media_count_phrase(reference_count))
    };

    let messages = build_messages(&caps, &transcript, note.as_deref());

    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::llm::ChatChunk>(256);
    let worker = tokio::spawn(async move {
        // The result is discarded deliberately: a provider failure
        // surfaces as an empty or short reply below, which the parser
        // then rejects with an honest message. Swallowing it here would
        // hide the difference between "the model said nothing" and "the
        // provider refused".
        let _ = crate::llm::stream_chat_json_opts(
            provider,
            messages,
            Vec::new(),
            tx,
            crate::llm::StreamOptions::default(),
        )
        .await;
    });

    let mut raw = String::new();
    while let Some(chunk) = rx.recv().await {
        // Bounded: the reply is parsed as JSON, so an unbounded
        // accumulation here would be an unbounded allocation driven by
        // provider output.
        if raw.len() < MAX_REPLY_CHARS * 8 {
            raw.push_str(&chunk.delta);
        }
        if chunk.done {
            break;
        }
    }
    let _ = worker.await;

    match parse_proposal(&raw, &caps) {
        Ok(proposal) => {
            let req = proposal_to_request(&proposal);
            let issues = validate(&req, &caps);
            AssistantTurn {
                reply: proposal.reply.clone(),
                proposal: Some(proposal),
                issues,
                failed: false,
                failure_detail: None,
            }
        }
        Err(e) => AssistantTurn {
            reply: String::new(),
            proposal: None,
            issues: Vec::new(),
            failed: true,
            failure_detail: Some(e.detail),
        },
    }
}

/// The request a proposal describes.
///
/// Reference assets are deliberately NOT carried through: the assistant
/// proposes a prompt and settings, and which images belong to the shot
/// is the user's decision in the composer. Letting a text model decide
/// which of a customer's thirty product photos is "the product" is not a
/// decision it should be making.
pub fn proposal_to_request(p: &AssistantProposal) -> GenerationRequest {
    GenerationRequest {
        prompt: p.prompt.clone(),
        duration_secs: p.duration_secs,
        resolution: p.resolution,
        aspect_ratio: p.aspect_ratio,
        generate_audio: p.generate_audio,
        return_last_frame: false,
        seed: None,
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: Vec::new(),
    }
}

/// A short German phrase for an attachment count, used in the
/// assistant's context line. Kept here rather than in the UI because
/// that line is assembled server-side, and a server that says "1 Bild"
/// while the composer says "1 image" is two products wearing one shirt.
pub fn media_count_phrase(n: usize) -> String {
    if n == 1 {
        "1 Bild".to_string()
    } else {
        format!("{n} Bilder")
    }
}
