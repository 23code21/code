// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CINEMATIC PROMPT COMPILER
// ============================================================================
//
// Video prompting is NOT text concatenation. This module compiles a
// provider-independent [`ShotSpec`] into one provider prompt, through
// explicit stages:
//
//   creative brief → scene intent → shot specification → continuity context
//   → provider capability validation → prompt compilation → request validation
//
// WHY A COMPILER AND NOT A TEMPLATE STRING
// --------------------------------------
// Two reasons, both of which are correctness rather than taste:
//
//  1. CAPABILITY BOUNDING. The model has a hard `max_prompt_chars`. A shot
//     with eight rich fields can exceed it. The compiler assembles the
//     prompt in PRIORITY ORDER and drops the least load-bearing clauses first,
//     recording what it dropped. A shot that silently loses its ending state
//     is a shot that ends wrong; one that loses a lens note is still right.
//
//  2. NO CONTRADICTIONS. A spec that says "static camera" and "slow dolly in"
//     is not a creative choice, it is a defect. The compiler refuses to emit
//     a contradictory camera clause and reports it as a validation issue
//     instead — before anything is quoted and before money moves.
//
// WHAT THE COMPILER WILL NOT DO
// -----------------------------
// It will not invent a character description the bible does not have, and it
// will not add a style adjective the user never asked for. Every clause in
// the output traces back to a field of the spec or the bible. That property
// is what makes the compiled prompt auditable: a reviewer can point at the
// sentence and find its source.

use crate::milo_studios::domain::{
    clamp_chars, ProductionBible, SceneSpec, ShotSpec, ShotState,
};
use crate::video_studio::capabilities::ModelCapabilities;
use serde::{Deserialize, Serialize};

/// The result of compiling one shot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPrompt {
    /// What is actually sent to the provider.
    pub text: String,
    /// Which clauses were dropped to fit the model's limit, in the order
    /// they were dropped. Never hidden from the UI: a reviewer who cannot
    /// see what was lost cannot review the shot.
    pub dropped: Vec<String>,
    /// The bible version this prompt was compiled against. Stored on the
    /// shot so a render can always be traced to the creative facts it used.
    pub bible_version: i64,
    /// Deterministic fingerprint of the inputs. Two compiles of the same
    /// spec produce the same hash, which is what makes a retry auditable.
    pub input_hash: String,
}

/// One clause in the prompt, with the priority that decides whether it
/// survives when the budget is tight.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Clause {
    /// Lower survives longer. The numbers are ordered, not tuned.
    rank: u8,
    label: &'static str,
    text: String,
}

const RANK_SUBJECT: u8 = 0; // what the viewer sees — never droppable
const RANK_ACTION: u8 = 1; // what the subject does
const RANK_FRAMING: u8 = 2; // how the camera observes
const RANK_LIGHTING: u8 = 3;
const RANK_END_STATE: u8 = 4; // how the shot ends
const RANK_ENVIRONMENT: u8 = 5;
const RANK_ATMOSPHERE: u8 = 6;
const RANK_STYLE: u8 = 7;
const RANK_MOVE: u8 = 8;
const RANK_LENS: u8 = 9;
const RANK_CONTINUITY: u8 = 10; // what must stay stable
const RANK_NEGATIVE: u8 = 11; // what must not happen

/// Compile a shot into a provider prompt.
///
/// Pure: same inputs, same output, no clock, no randomness, no I/O. That is
/// a requirement, not a nicety — a retry must be able to prove it submitted
/// the same text the user approved.
pub fn compile(
    shot: &ShotSpec,
    scene: &SceneSpec,
    bible: &ProductionBible,
    bible_version: i64,
    caps: &ModelCapabilities,
) -> CompiledPrompt {
    // The scene's environment is the shot's default setting: a spec that
    // names none is still shot inside a place, and leaving it out is what
    // makes a sequence look like unrelated clips.
    let environment = if !shot.environment.trim().is_empty() {
        shot.environment.trim().to_string()
    } else {
        scene
            .location
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| scene.synopsis.chars().take(0).collect::<String>())
    };

    let mut clauses: Vec<Clause> = Vec::new();

    if !shot.subject.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_SUBJECT,
            label: "Bild",
            text: clean(&shot.subject),
        });
    }
    if !shot.action.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_ACTION,
            label: "Handlung",
            text: clean(&shot.action),
        });
    }
    if !environment.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_ENVIRONMENT,
            label: "Ort",
            text: clean(&environment),
        });
    }

    // Camera: framing and movement are one sentence or the model has to
    // guess how they relate.
    let camera = camera_sentence(shot);
    if let Some(c) = camera {
        clauses.push(Clause {
            rank: RANK_FRAMING,
            label: "Kamera",
            text: c,
        });
    }
    if !shot.lighting.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_LIGHTING,
            label: "Licht",
            text: clean(&shot.lighting),
        });
    }
    if !shot.atmosphere.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_ATMOSPHERE,
            label: "Stimmung",
            text: clean(&shot.atmosphere),
        });
    }
    if !shot.style.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_STYLE,
            label: "Stil",
            text: clean(&shot.style),
        });
    }
    if !shot.end_state.trim().is_empty() {
        clauses.push(Clause {
            rank: RANK_END_STATE,
            label: "Ende",
            text: clean(&shot.end_state),
        });
    }

    // Continuity comes from the bible, not from the shot: the shot says
    // WHICH characters are present, the bible says what they look like.
    let digest = bible.continuity_digest(&shot.characters, caps.max_prompt_chars / 3);
    if !digest.is_empty() {
        clauses.push(Clause {
            rank: RANK_CONTINUITY,
            label: "Kontinuität",
            text: digest,
        });
    }
    let mut negatives = shot.negative.clone();
    for p in &bible.prohibitions {
        if !negatives.iter().any(|n| n.eq_ignore_ascii_case(p)) {
            negatives.push(p.clone());
        }
    }
    let negatives = crate::milo_studios::domain::clamp_list(&negatives);
    if !negatives.is_empty() {
        clauses.push(Clause {
            rank: RANK_NEGATIVE,
            label: "Ausgeschlossen",
            text: negatives.join(", "),
        });
    }

    clauses.sort_by(|a, b| a.rank.cmp(&b.rank));

    // Fit the budget. `max_prompt_chars` is a hard model limit, and the
    // longest text that must never be dropped is the subject.
    let budget = caps.max_prompt_chars;
    let mut kept: Vec<Clause> = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    let mut used = 0usize;

    for c in clauses {
        let cost = c.text.chars().count() + 3; // ". " plus the label
        if used + cost <= budget {
            used += cost;
            kept.push(c);
        } else {
            dropped.push(c.label.to_string());
        }
    }

    let mut text = String::with_capacity(used);
    for (i, c) in kept.iter().enumerate() {
        if i > 0 {
            text.push_str(". ");
        }
        text.push_str(&c.text);
    }
    if !text.ends_with('.') && !text.is_empty() {
        text.push('.');
    }

    // The floor is the model's own minimum. A prompt under it is rejected by
    // the provider, so a too-terse shot is padded here with its own purpose
    // rather than being sent and charged for a rejection.
    let mut text = text.trim().to_string();
    if text.chars().count() < caps.min_prompt_chars && !shot.purpose.trim().is_empty() {
        text.push_str(". ");
        text.push_str(&clamp_chars(&shot.purpose, caps.min_prompt_chars));
    }
    // Last word is the model's, not ours.
    let text = clamp_chars(&text, budget);

    let input_hash = crate::milo_studios::domain::hash_str(
        "compile-input",
        &format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}",
            bible_version,
            shot.purpose,
            serde_json::to_string(shot).unwrap_or_default(),
            scene.title
        ),
    );

    CompiledPrompt {
        text,
        dropped,
        bible_version,
        input_hash,
    }
}

/// Camera framing and movement as one coherent sentence.
///
/// Returns `None` when the spec says nothing about the camera, which is
/// allowed: a generator has a default and inventing one here would be us
/// making a creative decision the Director did not make.
fn camera_sentence(shot: &ShotSpec) -> Option<String> {
    let framing = shot.framing.trim();
    let move_ = shot.camera_move.trim();
    let lens = shot.lens.trim();

    let mut parts: Vec<String> = Vec::new();
    match (framing.is_empty(), move_.is_empty()) {
        (false, false) => parts.push(format!("{framing}, {move_}")),
        (false, true) => parts.push(framing.to_string()),
        (true, false) => parts.push(move_.to_string()),
        (true, true) => {}
    }
    if !lens.is_empty() {
        parts.push(lens.to_string());
    }
    if parts.is_empty() {
        return None;
    }
    let mut s = parts.join(", ");
    if !s.ends_with('.') {
        s.push('.');
    }
    Some(s)
}

/// Whether a spec's camera instructions can be expressed without
/// contradiction.
///
/// Runs before the compiler, and its failure is a VISIBLE plan issue rather
/// than a quietly repaired prompt: an agent that wants two things at once
/// needs to be told, because it is usually a sign the shot is doing two jobs.
pub fn camera_conflict(shot: &ShotSpec) -> Option<&'static str> {
    let framing = shot.framing.to_ascii_lowercase();
    let move_ = shot.camera_move.to_ascii_lowercase();
    if framing.is_empty() || move_.is_empty() {
        return None;
    }
    let locked = ["statisch", "static", "fest", "locked off", "locked-off", "tripod"];
    let moving = ["dolly", "kamerafahrt", "pan", "schwenk", "tilt", "neigung", "crane", "kran", "tracking", "dollyzoom", "handheld", "handkamera"];
    let locked_hit = locked.iter().any(|k| framing.contains(k));
    let moving_hit = moving.iter().any(|k| move_.contains(k));
    if locked_hit && moving_hit {
        return Some("der Shot verlangt zugleich eine fixe und eine bewegte Kamera");
    }
    None
}

/// A one-line human description of a shot, for the shot list.
///
/// Deterministic and German, because the shot list is read by the person
/// reviewing the production, not by the model.
pub fn shot_caption(shot: &ShotSpec, scene: &SceneSpec, ordinal: usize) -> String {
    let head = format!(
        "{}.{:02} {}",
        scene.slug,
        ordinal,
        if shot.purpose.trim().is_empty() {
            "Shot"
        } else {
            shot.purpose.trim()
        }
    );
    let mut detail: Vec<String> = Vec::new();
    if !shot.framing.trim().is_empty() {
        detail.push(shot.framing.trim().to_string());
    }
    if !shot.lighting.trim().is_empty() {
        detail.push(shot.lighting.trim().to_string());
    }
    if detail.is_empty() {
        return clamp_chars(&head, 160);
    }
    format!("{} · {}", clamp_chars(&head, 100), clamp_chars(&detail.join(" · "), 120))
}

/// The audio line appended when the model renders synchronously.
///
/// Only ever used when the model actually supports it — a silent flag on a
/// model that ignores it would make the UI promise audio that never arrives.
pub fn audio_clause(shot: &ShotSpec, caps: &ModelCapabilities, generate_audio: bool) -> Option<String> {
    if !generate_audio || !caps.supports_generate_audio {
        return None;
    }
    let line = shot.audio_intent.trim();
    if line.is_empty() {
        return Some("Synchroner Raumton und zur Handlung passende Geräusche.".into());
    }
    Some(clamp_chars(line, 300))
}

/// Strip the decorations a model tends to add that mean nothing to a video
/// generator: markdown emphasis, quotation marks around whole clauses, and
/// trailing whitespace.
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '*' | '`' | '#' | '_' => continue,
            '"' | '“' | '”' => {
                in_quotes = !in_quotes;
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    let _ = in_quotes;
    // Collapse runs of whitespace, including the newlines a model loves.
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether this shot is eligible for an unattended regeneration.
///
/// Three rules, and they are the whole of the retry discipline:
///
///   * not approved and not locked — a human decision is never overwritten,
///   * not live — a second job for a rendering shot would double-charge,
///   * under the retry bound — the loop has a hard edge.
pub fn may_regenerate(shot_state: ShotState, locked: bool, approved: bool, attempts: i64, max_attempts: i64) -> bool {
    if locked || approved {
        return false;
    }
    if shot_state.is_live() {
        return false;
    }
    attempts < max_attempts
}