// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CINEMATIC PROMPT COMPILER
// ============================================================================
//
// Video prompting is NOT text concatenation. This module compiles a
// provider-independent [`ShotSpec`] into the one string a video model reads,
// through explicit stages:
//
//   shot specification → continuity context from the bible → capability
//   validation → priority-ordered assembly → prompt compilation
//
// WHY A COMPILER AND NOT A TEMPLATE STRING
// ----------------------------------------
// Three reasons, all of them correctness rather than taste:
//
//  1. CAPABILITY BOUNDING. The model has a hard `max_prompt_chars`. A shot
//     with rich fields can exceed it. The compiler assembles the prompt in
//     PRIORITY ORDER and drops the least load-bearing clauses first, recording
//     what it dropped. A shot that silently loses its ending state ends wrong;
//     one that loses a lens note is still right. The drop list is returned so
//     the UI can say what was lost instead of hiding it.
//
//  2. NO CONTRADICTIONS. A spec that says "statische Kamera" and "langsamer
//     Dolly" is not a creative choice, it is a defect. The compiler refuses to
//     emit a contradictory camera clause and reports it as a validation issue
//     instead — before anything is quoted and before money moves.
//
//  3. PROVENANCE. Every clause in the output traces back to a field of the
//     spec or to a fact in the production bible. The compiler will not invent
//     a character description the bible does not have, and it will not add a
//     style adjective nobody asked for. That property is what makes the
//     compiled prompt auditable: a reviewer can point at a sentence and find
//     its source.
//
// WHAT THIS MODULE DOES NOT DO
// ----------------------------
// It does not submit, price, or validate against the provider's HTTP API.
// Those live in `video_studio`. This module only decides WHAT TEXT IS SENT,
// and it is the only place in Milo where provider phrasing lives.
//
// DETERMINISM
// -----------
// `compile` is pure: same spec, same bible, same config, same caps -> same
// text, byte for byte. No clock, no randomness, no I/O. A retry must be able
// to prove it submitted exactly the text the user approved.

use serde::{Deserialize, Serialize};

use crate::milo_studio::domain::{
    clip_chars, normalise, CharacterSheet, LocationSheet, ProductionBible, ProductionConfig,
    ShotSpec,
};
use crate::video_studio::ModelCapabilities;

// ============================================================================
// RESULT TYPES
// ============================================================================

/// The result of compiling one shot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPrompt {
    /// What is actually sent to the provider.
    pub text: String,
    /// Length of `text` in characters, not bytes. The provider counts
    /// characters, and for German text the two differ.
    pub chars: usize,
    /// Which clauses were dropped to fit the model's limit, in the order they
    /// were dropped. Never hidden from the UI: a reviewer who cannot see what
    /// was lost cannot review the shot.
    pub dropped_sections: Vec<String>,
    /// The bible version this prompt was compiled against. `0` means the
    /// caller had no bible; it is never a claim about a version.
    pub bible_version: u32,
}

impl CompiledPrompt {
    /// Whether compilation had to leave something out.
    pub fn is_truncated(&self) -> bool {
        !self.dropped_sections.is_empty()
    }
}

/// Why a shot could not be compiled into a sendable prompt.
///
/// A compile failure is a REFUSAL, not a degraded prompt: the engine records
/// it on the shot and does not spend money on a request the provider would
/// reject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileError {
    /// German, user-facing. The engine shows this verbatim.
    pub message: String,
}

impl CompileError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CompileError {}

// ============================================================================
// SHOT ARITHMETIC
// ============================================================================

/// How many shots of `shot_duration_secs` are needed to cover
/// `target_duration_secs`, capped at `max_shots`.
///
/// This is the ONE piece of shot-count arithmetic in the product. The planner,
/// the storyboard agent, the plan preview and the engine all call it, so the
/// number a user is quoted and the number of shots actually generated cannot
/// disagree.
///
/// Total function: a zero duration, a zero shot length or a zero cap yields
/// `0` rather than a division by zero or a panic. A zero cap means "no shots
/// are permitted", which is exactly what it sounds like.
pub fn shots_for_duration(
    target_duration_secs: u32,
    shot_duration_secs: u32,
    max_shots: u32,
) -> u32 {
    if target_duration_secs == 0 || shot_duration_secs == 0 || max_shots == 0 {
        return 0;
    }
    // Round UP: a 10 s scene at 8 s per shot needs two shots, and a 10 s scene
    // at 5 s needs two. Rounding down would silently shorten the film.
    target_duration_secs
        .div_ceil(shot_duration_secs)
        .min(max_shots)
}

// ============================================================================
// COMPILATION
// ============================================================================

/// Compile a shot into a provider prompt.
///
/// `bible` is the continuity contract. When it is `None` the compiler emits
/// only what the shot itself states — it never invents a character sheet to
/// fill the gap. That is what makes the settings preview honest: it shows the
/// prompt that WOULD be sent, not a richer one the engine would not produce.
pub fn compile(
    spec: &ShotSpec,
    bible: Option<&ProductionBible>,
    config: &ProductionConfig,
    caps: &ModelCapabilities,
) -> Result<CompiledPrompt, CompileError> {
    compile_with(spec, bible, config, caps, &[])
}

/// Recompile a shot after quality control named concrete defects.
///
/// The findings are the ONLY thing this function adds, and they come from the
/// review stage. They are phrased as corrections, not as exclusions, because a
/// finding like "the hands are distorted" is an instruction, not an object to
/// forbid. They rank directly behind the action: a correction that gets
/// dropped is a retry that pays for the same defect twice.
pub fn revise(
    spec: &ShotSpec,
    bible: Option<&ProductionBible>,
    config: &ProductionConfig,
    caps: &ModelCapabilities,
    findings: &[String],
) -> Result<CompiledPrompt, CompileError> {
    compile_with(spec, bible, config, caps, findings)
}

fn compile_with(
    spec: &ShotSpec,
    bible: Option<&ProductionBible>,
    config: &ProductionConfig,
    caps: &ModelCapabilities,
    findings: &[String],
) -> Result<CompiledPrompt, CompileError> {
    if !spec.is_compilable() {
        return Err(CompileError::new(format!(
            "{}: Motiv und Handlung fehlen. Ohne beide Felder kann kein Video-Modell \
             etwas erzeugen, das zu diesem Shot gehört.",
            spec.shot_key
        )));
    }

    let mut clauses: Vec<Clause> = Vec::new();

    if !spec.subject.trim().is_empty() {
        clauses.push(Clause::new(RANK_SUBJECT, "frame", &spec.subject));
    }
    if !spec.action.trim().is_empty() {
        clauses.push(Clause::new(RANK_ACTION, "Handlung", &spec.action));
    }

    let corrections = corrections_from(findings);
    if let Some(text) = corrections {
        clauses.push(Clause::new(RANK_CORRECTION, "Korrektur", &text));
    }

    if let Some(text) = camera_sentence(spec) {
        clauses.push(Clause::new(RANK_CAMERA, "Kamera", &text));
    }

    // The shot's own lighting wins over the bible's principle. The bible
    // describes the film's visual law; the shot describes this moment within
    // it, and a shot that wants a practical lamp should get one.
    if !spec.lighting.trim().is_empty() {
        clauses.push(Clause::new(RANK_LIGHTING, "Licht", &spec.lighting));
    } else if let Some(b) = bible {
        if let Some(first) = b.lighting_principles.first() {
            clauses.push(Clause::new(RANK_LIGHTING, "Licht", first));
        }
    }

    if !spec.end_state.trim().is_empty() {
        clauses.push(Clause::new(RANK_END_STATE, "End", &spec.end_state));
    }

    if let Some(text) = location_clause(spec, bible) {
        clauses.push(Clause::new(RANK_LOCATION, "Ort", &text));
    }

    if let Some(text) = continuity_clause(spec, bible) {
        clauses.push(Clause::new(RANK_CONTINUITY, "Kontinuität", &text));
    }

    if let Some(text) = negative_clause(spec, bible) {
        clauses.push(Clause::new(RANK_NEGATIVE, "Ausgeschlossen", &text));
    }

    if !spec.atmosphere.trim().is_empty() {
        clauses.push(Clause::new(RANK_ATMOSPHERE, "Stimmung", &spec.atmosphere));
    }

    // Style: the shot's own, else the bible's, else the production config's.
    // All three are user decisions; the compiler picks, it does not invent.
    let style = first_non_empty(&[
        spec.style.as_str(),
        bible.map(|b| b.visual_style.as_str()).unwrap_or(""),
        config.style.as_str(),
    ]);
    if !style.is_empty() {
        clauses.push(Clause::new(RANK_STYLE, "Stil", style));
    }

    if let Some(text) = audio_clause(spec, config, caps) {
        clauses.push(Clause::new(RANK_AUDIO, "Ton", &text));
    }

    // Defensive: a shot whose every field is whitespace could only reach here
    // when `is_compilable` lied. It cannot, but a compiler that returns an
    // empty prompt is a paid rejection, so the check is cheap.
    if clauses.is_empty() {
        return Err(CompileError::new(format!(
            "{}: the shot contains nothing describable.",
            spec.shot_key
        )));
    }

    clauses.sort_by_key(|c| c.rank);
    let (text, dropped_sections) = fit_to_budget(clauses, caps.max_prompt_chars);

    // A prompt below the model's documented minimum is rejected by the
    // provider before it renders. Pad with the shot's own purpose — never
    // with invented description — and if even that cannot reach the floor,
    // refuse rather than submit a request that is certain to fail.
    let mut text = text;
    if text.chars().count() < caps.min_prompt_chars {
        let purpose = clean(&spec.purpose);
        if !purpose.is_empty() {
            if !text.is_empty() {
                text.push_str(". ");
            }
            text.push_str(&purpose);
        }
        text = clip_chars(&text, caps.max_prompt_chars);
    }
    if text.chars().count() < caps.min_prompt_chars {
        return Err(CompileError::new(format!(
            "{}: the text is {} characters shorter than the {} the model asked for.",
            spec.shot_key,
            text.chars().count(),
            caps.min_prompt_chars
        )));
    }

    Ok(CompiledPrompt {
        chars: text.chars().count(),
        text,
        dropped_sections,
        bible_version: bible.map(|b| b.version).unwrap_or(0),
    })
}

// ============================================================================
// CLAUSES
// ============================================================================

/// One clause in the prompt, with the priority that decides whether it
/// survives when the budget is tight.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Clause {
    /// Lower survives longer. The numbers are ordered, not tuned.
    rank: u8,
    /// Named in `dropped_sections` when the clause does not fit.
    label: &'static str,
    text: String,
}

impl Clause {
    fn new(rank: u8, label: &'static str, text: &str) -> Self {
        Self {
            rank,
            label,
            text: clean(text),
        }
    }

    fn cost(&self) -> usize {
        // The separator (". ") that will precede this clause when it is not
        // first. Slight over-counting is safe; under-counting is not.
        self.text.chars().count() + 2
    }
}

const RANK_SUBJECT: u8 = 0; // what the viewer sees — never droppable
const RANK_ACTION: u8 = 1; // what the subject does — never droppable
const RANK_CORRECTION: u8 = 2; // what the last attempt got wrong
const RANK_CAMERA: u8 = 3; // how the camera observes
const RANK_LIGHTING: u8 = 4;
const RANK_END_STATE: u8 = 5; // how the shot ends
const RANK_LOCATION: u8 = 6;
const RANK_CONTINUITY: u8 = 7; // what must stay stable
const RANK_NEGATIVE: u8 = 8; // what must not happen
const RANK_ATMOSPHERE: u8 = 9;
const RANK_STYLE: u8 = 10;
const RANK_AUDIO: u8 = 11;

/// Join by priority, dropping the lowest-ranked clauses until the text fits
/// `budget` characters.
///
/// Returns the text and the labels of every dropped clause. The first three
/// ranks (subject, action and correction) are never dropped; if they alone
/// exceed the budget, the tail is cut and the cut is recorded as `"Text"`,
/// because an untruncated prompt that the provider rejects costs the user
/// money and a truncated one that says so is reviewable.
fn fit_to_budget(mut clauses: Vec<Clause>, budget: usize) -> (String, Vec<String>) {
    clauses.sort_by_key(|c| c.rank);

    let mut dropped: Vec<String> = Vec::new();
    let mut total: usize = clauses.iter().map(Clause::cost).sum();

    // Drop from the least load-bearing end. `RANK_CORRECTION` is the last
    // rank that may never be dropped: the `revise` contract says a
    // correction that gets dropped is a retry that pays for the same defect
    // twice.
    while total > budget {
        let victim = clauses
            .iter()
            .enumerate()
            .rev()
            .find(|(_, c)| c.rank > RANK_CORRECTION)
            .map(|(i, _)| i);
        match victim {
            Some(i) => {
                let c = clauses.remove(i);
                total = total.saturating_sub(c.cost());
                dropped.push(c.label.to_string());
            }
            None => break,
        }
    }

    let mut text = clauses
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(". ");

    if text.chars().count() > budget {
        // The terminator added below is part of the string the provider
        // measures, so one character of the budget has to be reserved for
        // it. Clipping to `budget` first and appending '.' afterwards
        // produced prompts one character over the model's limit.
        text = clip_chars(&text, budget.saturating_sub(1));
        dropped.push("Text".to_string());
    }
    text = text.trim_end_matches([' ', '.']).to_string();
    if !text.is_empty() {
        text.push('.');
    }
    (text, dropped)
}

// ============================================================================
// FIELD COMPOSITION
// ============================================================================

/// Camera as ONE sentence: size, framing, movement and lens.
///
/// Splitting them across sentences invites the model to treat them as
/// independent facts and pick a movement that contradicts the framing. The
/// sentence is also where the contradiction check runs.
fn camera_sentence(spec: &ShotSpec) -> Option<String> {
    if camera_conflict(spec).is_some() {
        return None;
    }

    let mut parts: Vec<String> = Vec::new();
    for raw in [
        &spec.shot_size,
        &spec.framing,
        &spec.camera_move,
        &spec.lens,
    ] {
        let v = clean(raw);
        if !v.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(&v)) {
            parts.push(v);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// Whether a spec's camera instructions contradict each other.
///
/// Public because the plan preview reports it as a VISIBLE issue and the
/// engine refuses to spend on a shot that carries one. A spec that wants a
/// locked-off frame and a dolly move is usually a shot doing two jobs; the
/// fix belongs with the director, not with a silently rewritten prompt.
pub fn camera_conflict(spec: &ShotSpec) -> Option<&'static str> {
    let framing = spec.framing.to_lowercase();
    let move_ = spec.camera_move.to_lowercase();
    if framing.is_empty() || move_.is_empty() {
        return None;
    }
    let locked = [
        "statisch",
        "static",
        "fest",
        "locked off",
        "locked-off",
        "tripod",
        "stativ",
    ];
    let moving = [
        "dolly",
        "kamerafahrt",
        "fahrt",
        "pan",
        "schwenk",
        "tilt",
        "neigung",
        "crane",
        "kran",
        "tracking",
        "handheld",
        "handkamera",
        "zoom",
    ];
    let locked_hit = locked.iter().any(|k| framing.contains(k));
    let moving_hit = moving.iter().any(|k| move_.contains(k));
    if locked_hit && moving_hit {
        return Some("the shot demands a fixed and a moving camera at the same time");
    }
    None
}

/// Where the shot happens, enriched with the location sheet's own contract.
fn location_clause(spec: &ShotSpec, bible: Option<&ProductionBible>) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let name = first_non_empty(&[spec.location.as_str(), spec.environment.as_str()]);
    if !name.is_empty() {
        out.push(clean(name));
    }

    if let Some(b) = bible {
        // The spec's location name is what the script says; the sheet is what
        // the place IS. They are matched forgivingly because a script writes
        // "Küche" where the bible has "Küche, Erdgeschoss".
        let needle = first_non_empty(&[spec.location.as_str(), spec.environment.as_str()]);
        if let Some(sheet) = b.location(needle) {
            out.push(location_detail(sheet));
        }
    }

    let text = out
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

fn location_detail(sheet: &LocationSheet) -> String {
    let mut parts: Vec<String> = Vec::new();
    let description = clean(&sheet.description);
    if !description.is_empty() {
        parts.push(description);
    }
    let lighting = clean(&sheet.lighting);
    if !lighting.is_empty() {
        parts.push(format!("Licht: {lighting}"));
    }
    let palette: Vec<String> = sheet
        .palette
        .iter()
        .map(|p| clean(p))
        .filter(|p| !p.is_empty())
        .collect();
    if !palette.is_empty() {
        parts.push(format!("Colour palette: {}", palette.join(", ")));
    }
    parts.join(", ")
}

/// The continuity clause: characters named by the shot, described by the
/// bible, plus the facts the shot itself insists must not drift.
///
/// The compiler NEVER invents a description. A named character with no sheet
/// contributes their name and nothing else, which is visible to a reviewer as
/// a gap in the bible rather than as confident drift on screen.
fn continuity_clause(spec: &ShotSpec, bible: Option<&ProductionBible>) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();

    if let Some(b) = bible {
        for name in &spec.characters {
            let name = clean(name);
            if name.is_empty() {
                continue;
            }
            match b.character(&name) {
                Some(sheet) => parts.push(character_digest(sheet)),
                None => parts.push(name),
            }
        }
    } else {
        for name in &spec.characters {
            let name = clean(name);
            if !name.is_empty() {
                parts.push(name);
            }
        }
    }

    for fact in &spec.continuity {
        let fact = clean(fact);
        if !fact.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(&fact)) {
            parts.push(fact);
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(format!("Kontinuität: {}", parts.join("; ")))
    }
}

fn character_digest(sheet: &CharacterSheet) -> String {
    let mut bits: Vec<String> = Vec::new();
    let name = clean(&sheet.name);
    bits.push(name);
    let description = clean(&sheet.description);
    if !description.is_empty() {
        bits.push(description);
    }
    let wardrobe = clean(&sheet.wardrobe);
    if !wardrobe.is_empty() {
        bits.push(format!("Garderobe: {wardrobe}"));
    }
    let props = clean(&sheet.props);
    if !props.is_empty() {
        bits.push(format!("Requisiten: {props}"));
    }
    for note in &sheet.continuity_notes {
        let note = clean(note);
        if !note.is_empty() {
            bits.push(note);
        }
    }
    bits.join(", ")
}

/// What must not appear: the shot's own exclusions plus the bible's
/// prohibitions, de-duplicated. The bible's prohibitions are a production-wide
/// law, so they apply even when the shot forgot to repeat them.
fn negative_clause(spec: &ShotSpec, bible: Option<&ProductionBible>) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let v = clean(raw);
        if !v.is_empty() && !out.iter().any(|e| e.eq_ignore_ascii_case(&v)) {
            out.push(v);
        }
    };
    for n in &spec.negative {
        push(n);
    }
    if let Some(b) = bible {
        for p in &b.prohibitions {
            push(p);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(format!("Do not show: {}", out.join(", ")))
    }
}

/// Sound direction for the shot, when the model actually renders audio.
///
/// Only emitted when the capability table says audio is supported AND the
/// production asked for it. A silent flag on a model that ignores it would
/// make the window promise audio that never arrives.
fn audio_clause(
    spec: &ShotSpec,
    config: &ProductionConfig,
    caps: &ModelCapabilities,
) -> Option<String> {
    if !config.generate_audio || !caps.supports_generate_audio {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(dialogue) = spec.dialogue.as_deref() {
        let dialogue = clean(dialogue);
        if !dialogue.is_empty() {
            parts.push(format!(
                "Dialog auf {}: \"{}\"",
                display_language(&config.language),
                dialogue
            ));
        }
    }
    let intent = clean(&spec.audio_intent);
    if !intent.is_empty() {
        parts.push(intent);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(". "))
    }
}

/// What revision should say, given the review's findings.
///
/// Findings are delimited by `|||` in the advisory text the review agent
/// returns; the engine splits them before calling. Each one becomes a
/// correction phrased as an instruction, because "hands are distorted" is not
/// a thing to forbid, it is a thing to fix.
fn corrections_from(findings: &[String]) -> Option<String> {
    let cleaned: Vec<String> = findings
        .iter()
        .map(|f| clean(f))
        .filter(|f| !f.is_empty())
        .take(6)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(format!(
            "Korrigiere gegenüber dem letzten attempt: {}",
            cleaned.join("; ")
        ))
    }
}

// ============================================================================
// TEXT HELPERS
// ============================================================================

/// Strip the decorations a model adds that mean nothing to a video generator:
/// markdown emphasis, quotation marks around whole clauses, and runs of
/// whitespace including newlines.
fn clean(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '*' | '`' | '#' => continue,
            '"' | '\u{201c}' | '\u{201d}' => continue,
            _ => out.push(c),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_non_empty<'a>(candidates: &[&'a str]) -> &'a str {
    for c in candidates {
        if !c.trim().is_empty() {
            return c.trim();
        }
    }
    ""
}

/// The language as a human writes it, not as a key.
fn display_language(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Deutsch"
    } else {
        trimmed
    }
}

/// Whether two character names refer to the same person under the bible's
/// forgiving match. Kept public so a caller can explain a lookup failure in
/// the same terms the compiler uses.
pub fn same_character(a: &str, b: &str) -> bool {
    normalise(a) == normalise(b)
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::milo_studio::domain::{CharacterSheet, ProductionConfig};
    use crate::video_studio::ModelCapabilities;

    fn caps() -> ModelCapabilities {
        ModelCapabilities::seedance_2_5()
    }

    fn spec() -> ShotSpec {
        let mut s = ShotSpec::skeleton("S01", 1);
        s.subject = "A woman in a raincoat at the window".into();
        s.action = "She slowly raises her hand".into();
        s.framing = "Halbnah".into();
        s.camera_move = "langsamer Push-in".into();
        s.lens = "50 mm".into();
        s.lighting = "soft window light from the left".into();
        s.duration_secs = 5;
        s
    }

    #[test]
    fn shot_arithmetic_rounds_up_and_caps() {
        assert_eq!(shots_for_duration(10, 8, 12), 2);
        assert_eq!(shots_for_duration(8, 8, 12), 1);
        assert_eq!(shots_for_duration(60, 5, 7), 7);
        assert_eq!(shots_for_duration(0, 5, 7), 0);
        assert_eq!(shots_for_duration(60, 0, 7), 0);
        assert_eq!(shots_for_duration(60, 5, 0), 0);
    }

    #[test]
    fn compile_is_deterministic() {
        let s = spec();
        let cfg = ProductionConfig::default();
        let a = compile(&s, None, &cfg, &caps()).unwrap();
        let b = compile(&s, None, &cfg, &caps()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn missing_subject_is_a_refusal() {
        let mut s = spec();
        s.subject.clear();
        let err = compile(&s, None, &ProductionConfig::default(), &caps()).unwrap_err();
        assert!(err.message.contains("Motiv"));
    }

    #[test]
    fn camera_conflict_blocks_the_clause() {
        let mut s = spec();
        s.framing = "statisch".into();
        s.camera_move = "Dolly".into();
        assert!(camera_conflict(&s).is_some());
        let out = compile(&s, None, &ProductionConfig::default(), &caps()).unwrap();
        assert!(!out.text.contains("Dolly"));
    }

    #[test]
    fn bible_character_reaches_the_prompt() {
        let mut bible = ProductionBible::new(3, "Test", "16:9");
        bible.characters.push(CharacterSheet {
            key: "C01".into(),
            name: "Lena".into(),
            description: "kurze dunkle Haare".into(),
            wardrobe: "grauer Regenmantel".into(),
            props: String::new(),
            continuity_notes: vec!["Scar above the left eyebrow".into()],
        });
        let mut s = spec();
        s.characters = vec!["Lena".into()];
        let out = compile(&s, Some(&bible), &ProductionConfig::default(), &caps()).unwrap();
        assert!(out.text.contains("Lena"));
        assert!(out.text.contains("Regenmantel"));
        assert_eq!(out.bible_version, 3);
    }

    #[test]
    fn overlong_prompt_drops_the_lowest_priority_clause() {
        let mut s = spec();
        s.style = "x".repeat(500);
        s.atmosphere = "y".repeat(500);
        let mut c = caps();
        c.max_prompt_chars = 120;
        let out = compile(&s, None, &ProductionConfig::default(), &c).unwrap();
        assert!(out.chars <= 120);
        assert!(out.is_truncated());
        //
        // The LOWEST priority clauses are the ones that go: the style and
        // the atmosphere are the two this test made enormous, and they are
        // the two the dropper takes first. The dropped list NAMES what was
        // lost - it is never hidden from the UI - so it is the thing to
        // assert on.
        assert!(
            out.dropped_sections.iter().any(|d| d == "Stil"),
            "the style was dropped: {:?}",
            out.dropped_sections
        );
        assert!(
            out.dropped_sections.iter().any(|d| d == "Stimmung"),
            "the atmosphere was dropped: {:?}",
            out.dropped_sections
        );
        //
        // And the clause that must NEVER be dropped - the subject - is
        // still there and is not in the dropped list.
        assert!(
            out.text.contains("A woman in a raincoat at the window"),
            "the subject survives a tight budget: {}",
            out.text
        );
        assert!(
            !out.dropped_sections.iter().any(|d| d == "frame"),
            "the subject was dropped: {:?}",
            out.dropped_sections
        );
    }

    #[test]
    fn truncation_never_exceeds_the_model_limit() {
        // A subject is never dropped. When it alone overflows the model's
        // limit, the compiler truncates; the truncation marker and the
        // sentence-final period are both part of the prompt, so the result
        // has to fit the limit exactly, not `limit + 1`.
        let mut s = spec();
        s.subject = "Regenmantel ".repeat(40);
        let mut c = caps();
        c.max_prompt_chars = 64;
        let out = compile(&s, None, &ProductionConfig::default(), &c).unwrap();
        assert!(out.chars <= 64, "chars: {}", out.chars);
        assert!(out.is_truncated());
        // A zero budget has to yield nothing, not an ellipsis.
        assert_eq!(clip_chars("abcdef", 0), "");
    }

    #[test]
    fn fit_to_budget_never_drops_the_correction() {
        // The `revise` contract: a correction that gets dropped is a retry
        // that pays for the same defect twice. Only ranks above
        // `RANK_CORRECTION` may be dropped.
        let clauses = vec![
            Clause::new(RANK_SUBJECT, "frame", "subject"),
            Clause::new(RANK_ACTION, "Handlung", "action"),
            Clause::new(RANK_CORRECTION, "Korrektur", "fix the hands"),
            Clause::new(RANK_AUDIO, "Ton", &"z".repeat(200)),
        ];
        // Subject 9 + action 8 + correction 15 = 32 cost units, so budget
        // 31 forces a drop. The audio clause alone is 202, and dropping it
        // is enough to make the rest fit exactly once the correction is
        // exempt. Without the exemption the correction is dropped too.
        let (text, dropped) = fit_to_budget(clauses, 31);
        assert!(
            !dropped.iter().any(|d| d == "Korrektur"),
            "the correction must survive: {dropped:?}"
        );
        assert!(text.contains("fix the hands"), "text: {text}");
        assert!(dropped.iter().any(|d| d == "Ton"), "dropped: {dropped:?}");
    }

    #[test]
    fn revision_states_the_correction() {
        let s = spec();
        let out = revise(
            &s,
            None,
            &ProductionConfig::default(),
            &caps(),
            &["hands are distorted".to_string()],
        )
        .unwrap();
        assert!(out.text.contains("hands are distorted"));
    }
}
