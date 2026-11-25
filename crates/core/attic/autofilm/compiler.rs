// Milo â€” Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS â€” CINEMATIC PROMPT COMPILER
// ============================================================================
//
// Video prompting is not string concatenation. This module takes a
// normalized, provider-independent [`ShotSpec`] and turns it into the exact
// text a video model receives, then converts that into the
// [`GenerationRequest`] the real generator validates, quotes and submits.
//
// THE SEVEN QUESTIONS, IN ORDER
// -----------------------------
// The compiled prompt answers, in this order, the seven questions a shot has
// to answer before it can be cut into anything:
//
//   1. What the viewer sees.      -> subject + environment
//   2. What the subject does.    -> action
//   3. How the camera observes.  -> shot size + move + composition
//   4. How the scene is lit.      -> lighting + atmosphere
//   5. What mood and style.      -> bible palette / camera language
//   6. What must stay stable.    -> bible continuity block
//   7. What must not happen.     -> negative + bible prohibitions
//
// Plus the eighth, which the directive asks for explicitly and which is
// easy to omit: how the shot ENDS. A clip that ends mid-action cannot be cut
// from, so [`ShotEnd`] is a required part of the specification and its
// phrase is always emitted.
//
// WHY ONE FUNCTION, CALLED TWICE
// -----------------------------
// [`ShotSpec::validate`] runs on the costing path AND on the submit path.
// A shot that is priced and then rejected has already burned a planning
// round and confused the user; a check that lives only on one of the two
// paths is exactly that bug waiting to happen.
//
// HONESTY ABOUT WHAT THE COMPILER KNOWS
// -------------------------------------
// It knows the capability table, because the table IS the model
// documentation. It does not know whether the render will be good. The
// compiled prompt is a well-formed request, not a quality claim, and
// nothing in this file says otherwise.

use crate::autofilm::domain::{
    CreativeBrief, ProductionBible, ShotPlan, ShotSpec, MAX_COMPILED_PROMPT_BYTES,
};
use crate::video_studio::capabilities::{AspectRatio, GenerationRequest, ModelCapabilities, Resolution};

/// The result of compiling one shot.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledShot {
    /// The exact text that will be sent to the provider.
    pub prompt: String,
    /// The provider request, ready for `capabilities::validate`.
    pub request: GenerationRequest,
    /// Which bible version compiled it. Recorded on the shot.
    pub bible_version: i64,
    /// Character count of the prompt, which is what the provider bounds.
    pub prompt_chars: usize,
}

/// Everything the compiler refuses to compile, with a reason.
#[derive(Debug, Clone, PartialEq)]
pub struct CompileError {
    pub message: String,
    /// Which part of the input is at fault, so the UI can point at it.
    pub field: String,
}

impl CompileError {
    fn new(field: &str, message: impl Into<String>) -> Self {
        Self {
            field: field.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// The sections a compiled prompt is assembled from, in order.
///
/// Exposed so a test â€” and the UI's prompt inspector â€” can see the structure
/// rather than one opaque string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptSection {
    Subject,
    Action,
    Environment,
    Camera,
    Lighting,
    Style,
    Continuity,
    Negative,
    Ending,
}

impl PromptSection {
    pub const ORDER: [PromptSection; 9] = [
        PromptSection::Subject,
        PromptSection::Action,
        PromptSection::Environment,
        PromptSection::Camera,
        PromptSection::Lighting,
        PromptSection::Style,
        PromptSection::Continuity,
        PromptSection::Negative,
        PromptSection::Ending,
    ];
}

/// Compile one shot into a provider request.
///
/// Fails, and says why, when:
///   * the specification is structurally incomplete;
///   * the requested resolution or aspect ratio is not in the capability
///     table â€” never coerced to a supported one;
///   * the duration is outside the documented range;
///   * the compiled prompt exceeds the provider's character ceiling.
///
/// The last case matters most: a continuity block that grows past the
/// ceiling must fail the shot, because silently truncating the prompt would
/// truncate the ENDING phrase and produce a clip nothing can be cut from.
pub fn compile(
    spec: &ShotSpec,
    duration_secs: u32,
    resolution: &str,
    aspect_ratio: &str,
    generate_audio: bool,
    bible: &ProductionBible,
    caps: &ModelCapabilities,
) -> Result<CompiledShot, CompileError> {
    // ---- 1. structural completeness -----------------------------------
    let structural = spec.validate();
    if !structural.is_empty() {
        return Err(CompileError::new("spec", structural));
    }

    // ---- 2. provider-level parameter mapping --------------------------
    let res = Resolution::parse(resolution)
        .ok_or_else(|| CompileError::new("resolution", format!("'{resolution}' ist keine unterstÃ¼tzte AuflÃ¶sung.")))?;
    if !caps.resolutions.contains(&res) {
        return Err(CompileError::new(
            "resolution",
            format!("{resolution} wird von diesem Modell nicht unterstÃ¼tzt."),
        ));
    }

    let ratio = AspectRatio::parse(aspect_ratio).ok_or_else(|| {
        CompileError::new(
            "aspect_ratio",
            format!("'{aspect_ratio}' ist kein unterstÃ¼tztes SeitenverhÃ¤ltnis."),
        )
    })?;
    if !caps.aspect_ratios.contains(&ratio) {
        return Err(CompileError::new(
            "aspect_ratio",
            format!("SeitenverhÃ¤ltnis {aspect_ratio} wird nicht unterstÃ¼tzt."),
        ));
    }

    if duration_secs < caps.min_duration_secs || duration_secs > caps.max_duration_secs {
        return Err(CompileError::new(
            "duration",
            format!(
                "Dauer {duration_secs} s liegt auÃŸerhalb der Grenzen {}..{} s.",
                caps.min_duration_secs, caps.max_duration_secs
            ),
        ));
    }

    // ---- 3. reference media -------------------------------------------
    // The provider documents 30 reference images; the product's own ceiling
    // is enforced by `ShotSpec::validate`. The frame-anchor exclusivity
    // rule is NOT reachable from here â€” Milo Studios never pins a first or
    // last frame on the user's behalf â€” so a shot with references goes to
    // the reference path, which is the one that allows creative
    // consistency to be carried between shots.
    let references = spec.reference_assets.clone();
    if references.len() > caps.max_reference_images {
        return Err(CompileError::new(
            "reference_assets",
            format!(
                "{} Referenzbilder; das Modell nimmt hÃ¶chstens {}.",
                references.len(),
                caps.max_reference_images
            ),
        ));
    }

    // ---- 4. prompt assembly -------------------------------------------
    let sections = build_sections(spec, bible);
    let prompt = assemble(&sections, generate_audio);

    // ---- 5. the bound that must not be exceeded -----------------------
    let prompt_chars = prompt.chars().count();
    if prompt_chars > caps.max_prompt_chars {
        return Err(CompileError::new(
            "prompt",
            format!(
                "Der zusammengesetzte Bildauftrag hat {prompt_chars} Zeichen; erlaubt sind hÃ¶chstens \
                 {}. KÃ¼rzen Sie die KontinuitÃ¤tsbeschreibung oder die Bildbeschreibung.",
                caps.max_prompt_chars
            ),
        ));
    }
    if prompt.len() > MAX_COMPILED_PROMPT_BYTES {
        return Err(CompileError::new(
            "prompt",
            "Der zusammengesetzte Bildauftrag Ã¼berschreitet die interne Obergrenze.",
        ));
    }

    let request = GenerationRequest {
        prompt,
        duration_secs,
        resolution: res,
        aspect_ratio: ratio,
        generate_audio,
        return_last_frame: false,
        // Seeded deterministically from the shot's identity so that two
        // attempts at the SAME shot explore the same neighbourhood of the
        // model's output distribution while two DIFFERENT shots do not
        // collide. See [`seed_for`].
        seed: Some(seed_for(spec, bible)),
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: references,
    };

    // The provider's own validator runs on the assembled request too. It is
    // the same function the standalone video tab uses, so a request that
    // Milo Studios produces is held to exactly the standard a hand-typed
    // one is.
    let issues = crate::video_studio::capabilities::validate(&request, caps);
    if !issues.is_empty() {
        return Err(CompileError::new(
            issues[0].field,
            issues
                .iter()
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }

    Ok(CompiledShot {
        prompt: request.prompt.clone(),
        request,
        bible_version: bible.version,
        prompt_chars,
    })
}

/// Assemble the sections. Kept separate from [`compile`] so the structure
/// is testable without a capability table.
fn build_sections(spec: &ShotSpec, bible: &ProductionBible) -> Vec<(PromptSection, String)> {
    let mut out: Vec<(PromptSection, String)> = Vec::with_capacity(PromptSection::ORDER.len());

    // 1 + 2. What the viewer sees and what the subject does. One sentence
    // rather than two, because a video model reads the subject and its
    // action as a single clause; splitting them invites it to stage the
    // action somewhere else in the frame.
    let mut see = spec.subject.trim().to_string();
    if !spec.action.trim().is_empty() {
        see.push_str(", ");
        see.push_str(&spec.action.trim());
    }
    if !see.ends_with('.') {
        see.push('.');
    }
    out.push((PromptSection::Subject, see));

    // 3. Environment.
    let mut env = spec.environment.trim().to_string();
    if !env.ends_with('.') {
        env.push('.');
    }
    out.push((PromptSection::Environment, env));

    // 4. Camera: size, then move, then composition. The order is the order
    // a camera operator would say them.
    let mut cam = String::new();
    if let Some(sz) = spec.shot_size {
        cam.push_str(sz.prompt_phrase());
    }
    if let Some(mv) = spec.camera_move {
        if !cam.is_empty() {
            cam.push_str(", ");
        }
        cam.push_str(mv.prompt_phrase());
    }
    if !spec.composition.trim().is_empty() {
        if !cam.is_empty() {
            cam.push_str(", ");
        }
        cam.push_str(spec.composition.trim());
    }
    if !cam.is_empty() {
        if !cam.ends_with('.') {
            cam.push('.');
        }
        out.push((PromptSection::Camera, cam));
    }

    // 5. Lighting and atmosphere.
    let mut light = spec.lighting.trim().to_string();
    if !spec.atmosphere.trim().is_empty() {
        if !light.is_empty() {
            light.push_str(", ");
        }
        light.push_str(spec.atmosphere.trim());
    }
    if !light.is_empty() {
        if !light.ends_with('.') {
            light.push('.');
        }
        out.push((PromptSection::Lighting, light));
    }

    // 6. Style, then continuity. The continuity block is the ONE place the
    // bible speaks, so every shot inherits the same palette, lighting and
    // character descriptions without any agent having to repeat them.
    let mut style = String::new();
    if !spec.atmosphere.is_empty() {
        // atmosphere already went into lighting; style is the bible's look
    }
    let continuity = bible.continuity_block();
    if !bible.palette.is_empty() {
        style.push_str(&format!("Colour palette: {}.", bible.palette.trim()));
    }
    if !spec.atmosphere.trim().is_empty() && style.is_empty() {
        style.push_str(&format!("{}.", spec.atmosphere.trim()));
    }
    if !style.is_empty() {
        out.push((PromptSection::Style, style));
    }
    if !continuity.trim().is_empty() {
        out.push((PromptSection::Continuity, continuity.trim().to_string()));
    }

    // 7. Negative constraints. Spec negatives first (shot-specific), then
    // the bible's global prohibitions (film-wide), deduplicated so the same
    // "no text" constraint stated twice does not consume prompt budget twice.
    let mut neg: Vec<String> = Vec::new();
    for n in spec.negative.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !neg.iter().any(|e| e.eq_ignore_ascii_case(n)) {
            neg.push(n.to_string());
        }
    }
    for n in bible.prohibitions.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !neg.iter().any(|e| e.eq_ignore_ascii_case(n)) {
            neg.push(n.to_string());
        }
    }
    if !neg.is_empty() {
        out.push((
            PromptSection::Negative,
            format!("Do not show: {}.", neg.join(", ")),
        ));
    }

    // 8. Ending. Always emitted â€” a shot without one is refused upstream,
    // so reaching here means there IS one.
    if let Some(end) = spec.ends_on {
        let mut e = end.prompt_phrase().to_string();
        if !spec.dialogue.trim().is_empty() {
            e.push_str(&format!(
                " {} says: \"{}\".",
                spec.characters.first().cloned().unwrap_or_else(|| "The subject".into()),
                spec.dialogue.trim()
            ));
        }
        if !spec.audio_intent.trim().is_empty() {
            e.push(' ');
            e.push_str(spec.audio_intent.trim());
            if !e.ends_with('.') {
                e.push('.');
            }
        }
        out.push((PromptSection::Ending, e));
    }

    out
}

/// Join the sections into the final prompt.
///
/// Semicolon-joined rather than newline-joined: the provider counts
/// characters and a newline-heavy prompt spends budget on whitespace while
/// reading like a form to be filled in. One paragraph, in the order a
/// person would describe a shot out loud.
fn assemble(sections: &[(PromptSection, String)], generate_audio: bool) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(sections.len() + 1);
    for (section, text) in sections {
        // `Style` is folded into the style sentence and does not need its
        // own lead-in; everything else reads better with the sentence as-is.
        let _ = section;
        let t = text.trim().trim_end_matches('.');
        if !t.is_empty() {
            parts.push(t.to_string());
        }
    }
    if generate_audio {
        parts.push("with synchronised ambient sound and no speech unless stated".into());
    }
    let mut out = parts.join("; ");
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

/// A deterministic seed for one shot.
///
/// Derived from the compiled shot's identity rather than drawn randomly, so
/// that re-running the orchestrator on an unchanged plan produces the SAME
/// seed and the same neighbourhood of the model's output â€” which is what
/// makes a run reproducible and a regression comparable. A revision gets a
/// different seed only if the plan changed, so the system explores a
/// different result instead of regenerating the identical clip.
fn seed_for(spec: &ShotSpec, bible: &ProductionBible) -> i64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(spec.subject.as_bytes());
    h.update(b"|");
    h.update(spec.action.as_bytes());
    h.update(b"|");
    h.update(spec.environment.as_bytes());
    h.update(b"|");
    h.update(bible.version.to_string().as_bytes());
    let digest = h.finalize();
    i64::from_be_bytes(digest[..8].try_into().unwrap_or([0u8; 8])) & 0x7fff_ffff
}

/// Compile a whole shot plan, including the level checks.
///
/// Thin, but it is the ONE function the orchestrator calls, so "what makes a
/// shot plan submittable" has exactly one answer.
pub fn compile_plan(
    plan: &ShotPlan,
    bible: &ProductionBible,
    caps: &ModelCapabilities,
) -> Result<CompiledShot, CompileError> {
    let shape = plan.validate_shape();
    if !shape.is_empty() {
        return Err(CompileError::new("plan", shape));
    }
    compile(
        &plan.spec,
        plan.duration_secs,
        &plan.resolution,
        &plan.aspect_ratio,
        plan.generate_audio,
        bible,
        caps,
    )
}

/// The prompt an agent should produce for a shot, given the project's
/// fixed settings.
///
/// The resolution, aspect ratio and audio flag are PROJECT decisions, not
/// per-shot ones â€” a film does not switch from 16:9 to 4:3 mid-story â€” so
/// the cinematography agent is never asked about them and cannot get them
/// wrong.
pub fn project_defaults(project: &crate::autofilm::domain::ProductionProject) -> (&str, &str, bool) {
    (
        project.resolution.as_str(),
        project.aspect_ratio.as_str(),
        // Audio is generated whenever the model can, because a silent shot
        // assembled into a silent film is worse than a clip the director
        // asked for no sound in.
        true,
    )
}

/// Fold a brief's prohibitions into the bible when the director did not
/// restate them.
///
/// A user who writes "no blood" in the brief must not get blood merely
/// because the director agent's JSON omitted the field. The brief is the
/// authority on prohibitions; the bible is where they are enforced.
pub fn inherit_prohibitions(bible: &mut ProductionBible, brief: &CreativeBrief) -> bool {
    let mut added = false;
    for p in brief.prohibitions.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !bible.prohibitions.iter().any(|e| e.eq_ignore_ascii_case(p)) {
            bible.prohibitions.push(p.to_string());
            added = true;
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofilm::domain::{CameraMove, ShotEnd, ShotSize};

    fn caps() -> ModelCapabilities {
        ModelCapabilities::seedance_2_5()
    }

    fn good_spec() -> ShotSpec {
        ShotSpec {
            subject: "a lighthouse keeper in a red wool coat".into(),
            action: "wipes salt from the lantern glass".into(),
            environment: "the lamp room of a North Sea lighthouse, night".into(),
            shot_size: Some(ShotSize::MediumClose),
            camera_move: Some(CameraMove::Static),
            lighting: "a single warm bulb against cold blue window light".into(),
            atmosphere: "cold, wet, isolated".into(),
            ends_on: Some(ShotEnd::Hold),
            ..Default::default()
        }
    }

    fn bible() -> ProductionBible {
        ProductionBible {
            version: 3,
            logline: "A keeper keeps a light that no one needs any more.".into(),
            palette: "steel blue and lamp amber".into(),
            lighting: "hard single-source practicals".into(),
            camera_language: "slow, deliberate, tripod-mounted".into(),
            characters: vec![crate::autofilm::domain::CharacterSheet {
                name: "MAREN".into(),
                appearance: "late fifties, grey hair, weathered face".into(),
                wardrobe: "red wool coat".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn compiles_a_complete_shot_and_survives_provider_validation() {
        let out = compile(&good_spec(), 6, "720p", "16:9", true, &bible(), &caps())
            .expect("a complete shot compiles");
        assert!(!out.request.prompt.is_empty());
        assert_eq!(out.request.duration_secs, 6);
        assert_eq!(out.request.resolution, Resolution::P720);
        assert!(out.prompt_chars <= caps().max_prompt_chars);
        assert_eq!(out.bible_version, 3);
    }

    #[test]
    fn an_unsupported_resolution_is_refused_not_coerced() {
        let e = compile(&good_spec(), 6, "1080p", "16:9", false, &bible(), &caps())
            .expect_err("1080p is not available at this provider");
        assert_eq!(e.field, "resolution");
        assert!(e.message.contains("1080p"));
    }

    #[test]
    fn an_out_of_range_duration_is_refused_not_clamped() {
        let e = compile(&good_spec(), 90, "720p", "16:9", false, &bible(), &caps())
            .expect_err("90 s exceeds the documented maximum");
        assert_eq!(e.field, "duration");
    }

    #[test]
    fn an_incomplete_specification_is_refused() {
        let mut spec = good_spec();
        spec.environment = String::new();
        let e = compile(&spec, 6, "720p", "16:9", false, &bible(), &caps())
            .expect_err("no environment");
        assert!(e.message.contains("Umgebung"));
    }

    #[test]
    fn the_ending_is_always_in_the_prompt() {
        let out = compile(&good_spec(), 5, "720p", "16:9", false, &bible(), &caps()).unwrap();
        assert!(
            out.prompt.contains("still hold"),
            "ending phrase missing from: {}",
            out.prompt
        );
    }

    #[test]
    fn the_bible_speaks_into_every_prompt() {
        let out = compile(&good_spec(), 5, "720p", "16:9", false, &bible(), &caps()).unwrap();
        assert!(out.prompt.contains("steel blue"));
        assert!(out.prompt.contains("MAREN"));
    }

    #[test]
    fn prohibitions_reach_the_prompt_from_both_places() {
        let mut b = bible();
        b.prohibitions = vec!["on-screen text".into()];
        let mut spec = good_spec();
        spec.negative = vec!["blood".into(), "ON-SCREEN TEXT".into()];
        let out = compile(&spec, 5, "720p", "16:9", false, &b, &caps()).unwrap();
        assert!(out.prompt.contains("blood"));
        // The duplicate, differing only in case, is collapsed to one clause.
        assert_eq!(
            out.prompt.to_lowercase().matches("on-screen text").count(),
            1,
            "a duplicated prohibition must not be emitted twice: {}",
            out.prompt
        );
    }

    #[test]
    fn an_oversized_continuity_block_fails_rather_than_truncating_the_ending() {
        let mut b = bible();
        // Fill the palette until the continuity block saturates.
        b.palette = "colour ".repeat(400);
        let e = compile(&good_spec(), 5, "720p", "16:9", false, &b, &caps())
            .expect_err("a saturated bible must not silently truncate");
        assert_eq!(e.field, "prompt");
    }

    #[test]
    fn the_seed_is_stable_for_an_unchanged_plan() {
        let a = compile(&good_spec(), 5, "720p", "16:9", false, &bible(), &caps()).unwrap();
        let b = compile(&good_spec(), 5, "720p", "16:9", false, &bible(), &caps()).unwrap();
        assert_eq!(a.request.seed, b.request.seed);
    }

    #[test]
    fn the_seed_changes_when_the_bible_changes() {
        let a = compile(&good_spec(), 5, "720p", "16:9", false, &bible(), &caps()).unwrap();
        let mut b2 = bible();
        b2.version = 4;
        let b = compile(&good_spec(), 5, "720p", "16:9", false, &b2, &caps()).unwrap();
        assert_ne!(a.request.seed, b.request.seed);
    }

    #[test]
    fn brief_prohibitions_are_inherited_without_duplicates() {
        let mut b = ProductionBible::new(1);
        let brief = CreativeBrief {
            text: "x".into(),
            prohibitions: vec!["Blut".into(), "blut".into(), " Logos".into()],
            ..Default::default()
        };
        assert!(inherit_prohibitions(&mut b, &brief));
        assert_eq!(b.prohibitions, vec!["Blut".to_string(), "Logos".to_string()]);
        // Second call adds nothing.
        assert!(!inherit_prohibitions(&mut b, &brief));
    }
}
