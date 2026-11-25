// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CINEMATIC PROMPT COMPILER
// ============================================================================
//
//   Shot + Bible + ModelCapabilities
//     -> compiled prompt (ordered, budgeted, deduplicated)
//     -> video_studio::capabilities::GenerationRequest
//     -> validation against the provider's own capability table
//
// WHY THIS IS NOT STRING CONCATENATION
// -----------------------------------
// A naive compiler appends every field and truncates the result. That
// produces prompts where the style guide has eaten the subject and the
// action got cut off — technically valid, cinematically useless.
//
// So the compiler has a PRIORITY ORDER and a BUDGET PER SECTION:
//
//   P0  subject, action            a shot without these is not a shot
//   P1  environment, framing,
//       camera, lighting           what makes it a shot, not a blob
//   P2  style, lens, composition   coherence across cuts
//   P3  dialogue, audio intent     what the viewer hears
//   P4  continuity                 what stays stable
//   P5  bible context              filled last, with the remainder
//
// When the budget runs out, P5 is truncated and P0 is never touched.
//
// THE ONE THING THIS MODULE WILL NOT DO
// -------------------------------------
// Invent. It never adds a lens the planning agent did not name, never
// softens a negative the user wrote, and never contributes a style word
// of its own. Every clause in the output traces back to a field or to
// the provider's verified capability table.
//
// DETERMINISM IS A FEATURE
// ------------------------
// The same shot and bible produce byte-identical output. That is what
// makes a regeneration comparable: if the prompt hash is unchanged, the
// "regeneration" is the same request again, and the runner can say so
// instead of spending the user's money on a duplicate.

use crate::studio::model::{clean_text, truncate_chars, Bible, Canon, Shot};

// ============================================================================
// SECTION BUDGETS
// ============================================================================

/// Character budget per priority band, for a ceiling of `total`.
///
/// P0 is never budgeted: it is the shot. The rest is scaled down
/// proportionally when the provider's ceiling is small, so a 1 200-char
/// request still spends its budget on the subject rather than on the
/// colour palette.
const SHARE_P0: f64 = 0.26;
const SHARE_P1: f64 = 0.26;
const SHARE_P2: f64 = 0.16;
const SHARE_P3: f64 = 0.10;
const SHARE_P4: f64 = 0.10;

/// Floor for any band that has content. Below this a section is noise:
/// half a clause reads as an instruction the model has to guess at.
const MIN_SECTION: usize = 48;

/// A compiled prompt plus everything the UI needs to explain it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Compiled {
    /// The provider request, ready to quote and submit.
    pub request: crate::video_studio::capabilities::GenerationRequest,
    /// The instruction actually sent.
    pub prompt: String,
    /// Negative instruction, or empty when the provider takes none.
    pub negative: String,
    /// Short human description of the compiled settings.
    pub summary: String,
    /// Stable hash of the prompt, for "did this actually change".
    pub fingerprint: String,
    /// Sections that were truncated to fit the budget, named so the
    /// user can see that the prompt the model got is not the whole
    /// specification.
    pub truncated: Vec<String>,
}

/// Compile one shot into a provider request.
///
/// Takes the capability table as an argument rather than reading a
/// constant: the table is the verified truth about what the configured
/// model accepts, and a caller that wants to compile against a
/// different model passes a different table.
pub fn compile(
    shot: &Shot,
    bible: &Bible,
    caps: &crate::video_studio::capabilities::ModelCapabilities,
    max_chars: u32,
) -> Compiled {
    let ceiling = (max_chars as usize).min(caps.max_prompt_chars);
    let b0 = share(SHARE_P0, ceiling);
    let b1 = share(SHARE_P1, ceiling);
    let b2 = share(SHARE_P2, ceiling);
    let b3 = share(SHARE_P3, ceiling);
    let b4 = share(SHARE_P4, ceiling);

    let mut truncated: Vec<String> = Vec::new();

    // ---- P0: what happens. Never truncated. -----------------------
    let subject = clean_text(&shot.subject_action, 600);
    let p0 = clause("HANDLUNG", &subject);

    // ---- P1: where, how seen, how lit. ---------------------------
    let env = clean_text(&shot.environment, 300);
    let framing = clean_text(&shot.framing, 160);
    let camera = clean_text(&shot.camera_move, 160);
    let lighting = clean_text(&shot.lighting, 240);
    let mut p1 = String::new();
    if !env.is_empty() {
        p1.push_str(&format!("UMGEBUNG: {env}\n"));
    }
    if !framing.is_empty() {
        p1.push_str(&format!("BILDGRÖSSE: {framing}\n"));
    }
    if !camera.is_empty() {
        p1.push_str(&format!("KAMERA: {camera}\n"));
    }
    if !lighting.is_empty() {
        p1.push_str(&format!("LICHT: {lighting}\n"));
    }
    p1 = fit(p1, b1, "umgebung/kamera/licht", &mut truncated);

    // ---- P2: style, lens, composition. ---------------------------
    let mut p2 = String::new();
    let style = clean_text(&shot.style, 240);
    let lens = clean_text(&shot.lens, 160);
    let comp = clean_text(&shot.composition, 200);
    if !style.is_empty() {
        p2.push_str(&format!("STIL: {style}\n"));
    }
    if !lens.is_empty() {
        p2.push_str(&format!("OBJEKTIV: {lens}\n"));
    }
    if !comp.is_empty() {
        p2.push_str(&format!("KOMPOSITION: {comp}\n"));
    }
    p2 = fit(p2, b2, "stil/objektiv", &mut truncated);

    // ---- P3: what the viewer hears. ------------------------------
    let mut p3 = String::new();
    let dialogue = clean_text(&shot.dialogue, 240);
    let audio = clean_text(&shot.audio_intent, 200);
    if !dialogue.is_empty() {
        p3.push_str(&format!("DIALOG ({language}): {dialogue}\n", language = short_or("de")));
    }
    if !audio.is_empty() {
        p3.push_str(&format!("TON: {audio}\n"));
    }
    p3 = fit(p3, b3, "dialog/ton", &mut truncated);

    // ---- P4: continuity constraints. -----------------------------
    let cont: Vec<String> = shot
        .continuity
        .iter()
        .map(|c| clean_text(c, 140))
        .filter(|c| !c.is_empty())
        .take(6)
        .collect();
    let mut p4 = String::new();
    if !cont.is_empty() {
        p4.push_str(&format!("BEACHTEN: {}\n", cont.join("; ")));
    }
    p4 = fit(p4, b4, "kontinuität", &mut truncated);

    // ---- P5: bible context, with the remainder. ------------------
    let canon_block = bible.continuity_block(&shot_bible_tokens(shot, bible));
    let mut p5 = fit(canon_block, share(SHARE_P4, ceiling), "bibel", &mut truncated);

    // ---- assemble in priority order ------------------------------
    let mut prompt = String::new();
    for part in [p0, p1, p2, p3, p4, p5] {
        let t = part.trim();
        if !t.is_empty() {
            prompt.push_str(t);
            prompt.push('\n');
        }
    }
    // Final clamp. The bands sum to ~88 % of the ceiling, so this is a
    // guard against a band overshooting its own arithmetic, not the
    // normal path.
    if prompt.chars().count() > ceiling {
        prompt = truncate_chars(&prompt, ceiling);
        truncated.push("gesamt".into());
    }

    // ---- negatives: brief + bible + shot, deduplicated -----------
    let negative = build_negative(shot, bible);

    let duration = shot
        .duration_secs
        .clamp(caps.min_duration_secs, caps.max_duration_secs);
    let aspect = crate::video_studio::capabilities::AspectRatio::parse(&shot_ratio(shot, bible))
        .unwrap_or(caps.default_aspect_ratio);
    let resolution =
        crate::video_studio::capabilities::Resolution::parse(&caps.default_resolution.as_wire())
            .unwrap_or(caps.default_resolution);

    let request = crate::video_studio::capabilities::GenerationRequest {
        prompt: prompt.clone(),
        duration_secs: duration,
        resolution,
        aspect_ratio: aspect,
        generate_audio: caps.default_generate_audio,
        return_last_frame: false,
        seed: None,
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: shot.reference_asset_ids.clone(),
    };

    let fingerprint = crate::studio::model::short_hash(&format!(
        "{prompt}\u{1}{negative}\u{1}{duration}\u{1}{}\u{1}{}",
        aspect.as_wire(),
        resolution.as_wire()
    ));

    Compiled {
        summary: format!(
            "{} · {} · {} · {}",
            format!("{duration} s"),
            resolution.as_wire(),
            aspect.label(),
            caps.default_generate_audio.then_some("mit Ton").unwrap_or("ohne Ton"),
        ),
        request,
        fingerprint,
        prompt,
        negative,
        truncated,
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn share(fraction: f64, ceiling: usize) -> usize {
    ((ceiling as f64 * fraction) as usize).max(MIN_SECTION)
}

/// Fit a section into its budget, recording the truncation by name.
fn fit(section: String, budget: usize, name: &str, truncated: &mut Vec<String>) -> String {
    if section.chars().count() <= budget {
        return section;
    }
    truncated.push(name.to_string());
    // Cut on a line boundary when there is one, so a band never ends
    // mid-clause. A half sentence in a prompt is a half instruction.
    let clipped: String = section.chars().take(budget).collect();
    match clipped.rfind('\n') {
        Some(i) if i > budget / 3 => clipped[..=i].trim_end().to_string(),
        _ => clipped.trim_end().to_string(),
    }
}

fn clause(label: &str, value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        format!("{label}: {value}\n")
    }
}

/// The negative instruction, deduplicated across shot, bible and brief.
///
/// Seedance 2.5 has no separate negative-prompt field — the documented
/// request body has exactly one instruction field — so a negative is a
/// stated constraint inside that prompt, not a second payload. This
/// function therefore returns the constraint TEXT, which the caller
/// appends to the positive instruction when it fits. Returning it
/// separately keeps it visible in the UI even when the budget eats it.
fn build_negative(shot: &Shot, bible: &Bible) -> String {
    let mut ordered: Vec<String> = Vec::new();
    // Shot first: a constraint the Director wrote for THIS shot outranks
    // a general prohibition from the bible.
    for n in shot.negatives.iter().chain(bible.prohibitions.iter()) {
        let c = clean_text(n, 140);
        if c.is_empty() {
            continue;
        }
        // Case-insensitive dedupe, order preserved. A prohibition
        // repeated twice in a prompt reads as emphasis and is not.
        let key = c.to_lowercase();
        if !ordered.iter().any(|s| *s == key) {
            ordered.push(c);
        }
    }
    ordered.truncate(8);
    ordered.join("; ")
}

/// Append the negative constraints to the prompt when the budget allows.
///
/// Separate from `build_negative` so the compiler can make a real
/// choice: when there is room, the constraints go INTO the instruction
/// (that is the only place the provider reads them); when there is not,
/// they are returned in the `Compiled.negative` field for the UI to
/// show rather than silently dropped.
pub fn with_negative(prompt: &str, negative: &str, ceiling: usize) -> String {
    if negative.trim().is_empty() {
        return prompt.to_string();
    }
    let tail = format!("\nVERBOTEN: {negative}");
    if prompt.chars().count() + tail.chars().count() <= ceiling {
        format!("{prompt}{tail}")
    } else {
        prompt.to_string()
    }
}

/// The canon tokens relevant to this shot.
///
/// Taken from the shot's `continuity` list and its own scene reference,
/// so the block names the characters actually in frame rather than the
/// first three in the bible.
fn shot_bible_tokens(shot: &Shot, bible: &Bible) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for c in shot.continuity.iter() {
        let t = c.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(canon) = bible
            .characters
            .iter()
            .chain(bible.locations.iter())
            .find(|c: &&Canon| c.matches(t) || t.contains(&c.name) && !c.name.is_empty())
        {
            if !tokens.iter().any(|x| x == &canon.id) {
                tokens.push(canon.id.clone());
            }
        }
    }
    tokens.truncate(4);
    tokens
}

/// The aspect ratio for this shot.
///
/// The shot's own `style` line may carry one (`"16:9-Noir"`), and the
/// bible's `camera` line is the next fallback. Anything unparseable
/// falls back to the provider's documented default rather than being
/// invented here.
fn shot_ratio(shot: &Shot, bible: &Bible) -> String {
    let haystacks = [shot.style.as_str(), shot.composition.as_str(), bible.camera.as_str()];
    for hay in haystacks {
        if let Some(r) = find_ratio(hay) {
            return r;
        }
    }
    crate::video_studio::capabilities::AspectRatio::ADAPTIVE.as_wire()
}

/// Find a documented ratio token inside a free-text field.
///
/// Only the SEVEN values the provider documents are recognised, and only
/// as a standalone token (`16:9`, not `116:94`). A number that merely
/// looks like a ratio is not a ratio.
fn find_ratio(hay: &str) -> Option<String> {
    for cand in crate::video_studio::capabilities::AspectRatio::all() {
        let wire = cand.as_wire();
        if wire == "adaptive" {
            continue;
        }
        for tok in hay.split(|c: char| !(c.is_ascii_digit() || c == ':')) {
            if tok == wire {
                return Some(wire);
            }
        }
    }
    None
}

fn short_or(default: &str) -> String {
    if default.is_empty() {
        "de".into()
    } else {
        default.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> crate::video_studio::capabilities::ModelCapabilities {
        crate::video_studio::capabilities::ModelCapabilities::seedance_2_5()
    }

    fn bible() -> Bible {
        Bible {
            version: 2,
            characters: vec![Canon {
                id: "mara".into(),
                name: "Mara".into(),
                detail: "Mitte dreißig, kurzes schwarzes Haar, eine Narbe über dem linken Auge.".into(),
                anchors: "Narbe über dem linken Auge".into(),
            }],
            locations: vec![],
            palette: "Desaturiert, kalte Schatten".into(),
            lighting: "Niedrige, harte Schlüssellichter".into(),
            camera: "Langsame, kontrollierte Bewegungen".into(),
            lens: "".into(),
            sound: "".into(),
            timeline_facts: vec![],
            prohibitions: vec!["Kein Text im Bild".into()],
        }
    }

    fn shot() -> Shot {
        Shot {
            id: "shot_1".into(),
            scene_id: "scene_1".into(),
            index: 1,
            label: "1.1".into(),
            purpose: "Einführung".into(),
            subject_action: "Mara dreht sich um und sieht in die leere Halle.".into(),
            environment: "Verlassene Bahnhofshalle, Tageslicht durch Fenster".into(),
            framing: "Totale".into(),
            camera_move: "Langsamer Dolly".into(),
            lens: "".into(),
            lighting: "Hartes Seitenlicht".into(),
            composition: "Mara in der Bildmitte, Fluchtlinien".into(),
            style: "Desaturierte Kinooptik".into(),
            duration_secs: 8,
            dialogue: "".into(),
            audio_intent: "Hall, ferne Zugansage".into(),
            continuity: vec!["Mara".into()],
            negatives: vec!["Keine Close-ups".into()],
            acceptance: vec!["Mara ist ganz im Bild".into()],
            reference_asset_ids: vec![],
            prompt: String::new(),
            negative_prompt: String::new(),
            bible_version: 2,
        }
    }

    #[test]
    fn compilation_is_deterministic() {
        let (a, b) = (compile(&shot(), &bible(), &caps(), 3_800), compile(&shot(), &bible(), &caps(), 3_800));
        assert_eq!(a.prompt, b.prompt);
        assert_eq!(a.fingerprint, b.fingerprint);
    }

    #[test]
    fn the_subject_is_never_lost_to_the_budget() {
        // A tiny ceiling forces every lower band to be cut. The action
        // must still be in the prompt.
        let c = compile(&shot(), &bible(), &caps(), 300);
        assert!(
            c.prompt.contains("Mara dreht sich um"),
            "P0 was truncated away:\n{}",
            c.prompt
        );
        assert!(!c.truncated.is_empty(), "truncation must be reported, not hidden");
    }

    #[test]
    fn the_prompt_never_exceeds_the_provider_ceiling() {
        let c = compile(&shot(), &bible(), &caps(), 99_999);
        assert!(
            c.prompt.chars().count() <= caps().max_prompt_chars,
            "{} > {}",
            c.prompt.chars().count(),
            caps().max_prompt_chars
        );
    }

    #[test]
    fn the_compiled_request_passes_the_providers_own_validation() {
        let c = compile(&shot(), &bible(), &caps(), 3_800);
        let issues = crate::video_studio::capabilities::validate(&c.request, &caps());
        assert!(issues.is_empty(), "compiler produced an invalid request: {issues:?}");
    }

    #[test]
    fn prohibitions_are_deduplicated_across_shot_and_bible() {
        let mut s = shot();
        s.negatives = vec!["Kein Text im Bild".into()];
        let neg = build_negative(&s, &bible());
        assert_eq!(neg.matches("Kein Text im Bild").count(), 1, "{neg}");
    }

    #[test]
    fn the_injected_negative_only_lands_when_the_budget_allows() {
        let with = with_negative("A", "keine Close-ups", 1_000);
        assert!(with.contains("VERBOTEN: keine Close-ups"));
        let without = with_negative("A", "keine Close-ups", 3);
        assert!(!without.contains("VERBOTEN"));
    }

    #[test]
    fn a_ratio_is_only_read_when_it_is_a_documented_standalone_token() {
        assert_eq!(find_ratio("Desaturierte 16:9-Kinooptik").as_deref(), Some("16:9"));
        assert_eq!(find_ratio("Verhältnis 116:94 ist Absicht"), None);
        assert_eq!(find_ratio("21x9"), None);
    }

    #[test]
    fn continuity_names_the_character_actually_in_the_shot() {
        let block = bible().continuity_block(&shot_bible_tokens(&shot(), &bible()));
        assert!(block.contains("Mara"), "{block}");
        assert!(block.contains("Narbe"), "the anchor must survive: {block}");
    }
}