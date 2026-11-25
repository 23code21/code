// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PRODUCTION MODEL
// ============================================================================
//
// The creative contract of an autonomous production, in one file.
//
// SCOPE, STATED HONESTLY
// ---------------------
// This is the model behind the shipped vertical path:
//
//     Brief → Plan → Screenplay → Bible → Scenes/Shots → Compile →
//     Cost → Approve → Generate → Inspect → Assemble → Deliver
//
// Every stage is real and every stage persists. What is NOT here is a
// second, competing creative system: `crates/core/src/milo_studio/`
// contains a richer creative model (a separate bible module, a
// priority-budgeted prompt compiler, seven named agent roles) which is
// still in flight behind `#[cfg(unix)]` and is therefore not reachable
// from the Windows desktop. This file is what the shipped tab runs on.
// When that module lands, the adapter in `mod.rs` is the only thing
// that has to change.
//
// THE SPLIT
// ---------
// A creative fact ("the antagonist wears a rain-darkened grey coat") is
// free prose, authored by a model, read by another model and by a human.
// A machinery fact ("shot 4 of scene 2 is queued and holds 412 credits")
// is bounded, comparable and must be queryable in SQL.
//
// So: this file is the prose, serialised to JSON and encrypted by the
// store. Nothing here is queried by SQL. `ShotJobRow` in `store.rs` is
// the part that is.
//
// HONESTY RULES ENFORCED BY THE TYPES
// -----------------------------------
//   * `Brief::drafted` fills STRUCTURAL fields from the provider's own
//     verified capability table and leaves every creative field EMPTY.
//     Inventing "noir, rain-soaked" on a user's behalf is the model
//     writing the film instead of the user describing it.
//   * `QualityReport::recompute` can never produce `Fail` from a model's
//     opinion. A failed regeneration loop costs more than an imperfect
//     shot, so model judgement is recorded and shown, never acted on
//     alone.
//   * `Stage::is_valid_transition` is the only way a production moves.
//     A job that jumps from Delivered back to Rendering is exactly the
//     class of bug a user disputes over money.

use serde::{Deserialize, Serialize};

// ============================================================================
// BOUNDS
// ============================================================================

/// Longest free-text creative field, in characters.
pub const MAX_TEXT_CHARS: usize = 8_000;

/// Longest scene or screenplay prose, in characters.
pub const MAX_PROSE_CHARS: usize = 24_000;

/// Longest stored compiled prompt, in characters.
///
/// The STORAGE bound. The WIRE bound is the provider's documented 4 000,
/// and `compiler.rs` clamps to the smaller of the two — a longer prompt
/// is a rejected request, not a richer one.
pub const MAX_PROMPT_CHARS: usize = 8_000;

/// Hard ceiling on shots in one production. A loop guard, not a taste
/// decision: the budget is the real limit, this stops a planning agent
/// that loops.
pub const MAX_SHOTS: usize = 200;

/// Hard ceiling on scenes.
pub const MAX_SCENES: usize = 60;

/// Most shots one scene may carry.
pub const MAX_SHOTS_PER_SCENE: usize = 16;

/// Most canon entries (characters or locations) in the bible.
pub const MAX_CANON: usize = 24;

/// Most entries in any continuation list.
pub const MAX_LIST: usize = 12;

// ============================================================================
// HELPERS
// ============================================================================

/// Wall-clock seconds. One function so every timestamp in a production
/// has the same shape and the same source.
pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A short, stable, lowercase-hex digest.
///
/// Twelve hex chars: 48 bits. Against a per-production population in
/// the hundreds that makes a collision a non-event, and it keeps an id
/// readable in a log line and a URL bar. The workspace deliberately
/// carries no `uuid` dependency, so this plus a monotonic counter is how
/// ids are minted.
pub fn short_hash(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(&h.finalize()[..6])
}

/// Mint a self-describing identifier.
///
/// `shot_a3f21c…`, `scene_7c1e04…`, `run_0b9417…`. A log line that
/// says `a3f21c` is a log nobody can triage, so the domain is part of
/// the id.
pub fn mint_id(domain: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = chrono::Utc::now().timestamp_millis();
    format!("{domain}_{}", short_hash(&format!("{domain}:{now}:{n}")))
}

/// Trim, collapse whitespace and bound a piece of model-authored text.
///
/// The single entry point for every free-text field. A model that emits
/// a 90 000-character field gets a rejected artefact with a named
/// reason, not a row that breaks every later read.
pub fn clean_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut last_space = false;
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

/// Truncate to `max_chars` CHARACTERS, appending nothing.
///
/// Used by the prompt compiler, where a truncated section is a stated
/// budget decision rather than a data error — and where appending an
/// ellipsis would put a punctuation mark into a prompt the model reads.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// A readable slug for a shot list: lowercase, hyphenated, bounded.
pub fn slugify(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let t = out.trim_matches('-').to_string();
    if t.is_empty() {
        "einstellung".into()
    } else {
        t
    }
}

// ============================================================================
// BRIEF
// ============================================================================

/// What the user asked for.
///
/// A structured form, not a blob with a paragraph attached: every field
/// maps to something downstream that ACTUALLY reads it.
/// `aspect_ratio` and `resolution` are validated against the provider
/// capability table, `target_duration_secs` becomes the costing input,
/// `prohibitions` are compiled into every prompt. A field nothing reads
/// would only make the form look professional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Brief {
    #[serde(default)]
    pub premise: String,
    #[serde(default)]
    pub logline: String,
    #[serde(default)]
    pub genre: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub visual_style: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub target_duration_secs: u32,
    /// Wire aspect ratio, e.g. `"16:9"` or `"adaptive"`.
    #[serde(default)]
    pub aspect_ratio: String,
    /// Wire resolution, e.g. `"720p"`.
    #[serde(default)]
    pub resolution: String,
    #[serde(default)]
    pub music_direction: String,
    /// Things that must not appear. Compiled into every prompt.
    #[serde(default)]
    pub prohibitions: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

impl Brief {
    /// Structural defaults from the VERIFIED capability table, every
    /// creative field left empty.
    pub fn drafted(caps: &crate::video_studio::capabilities::ModelCapabilities) -> Self {
        Self {
            language: "Deutsch".into(),
            target_duration_secs: caps.default_duration_secs,
            aspect_ratio: caps.default_aspect_ratio.as_wire(),
            resolution: caps.default_resolution.as_wire(),
            ..Default::default()
        }
    }

    /// Whether there is enough to plan a production.
    ///
    /// The floor is deliberately low. "Ein kurzer Science-Fiction-Film
    /// über eine Rakete" is a genre and a premise; developing that is
    /// the Director agent's job, not a questionnaire's.
    pub fn is_actionable(&self) -> bool {
        self.premise.trim().chars().count() >= 8
    }

    /// The brief as a prompt block, shared by every agent so the bible,
    /// the scenes and the shot list cannot drift from the brief.
    pub fn as_prompt_block(&self) -> String {
        let mut s = String::new();
        let mut push = |k: &str, v: &str, s: &mut String| {
            if !v.trim().is_empty() {
                s.push_str(&format!("{k}: {}\n", v.trim()));
            }
        };
        push("GRUNDIDEE", &self.premise, &mut s);
        push("LOGLINE", &self.logline, &mut s);
        push("GENRE", &self.genre, &mut s);
        push("TON", &self.tone, &mut s);
        push("BILDSPRACHE", &self.visual_style, &mut s);
        push("PUBLIKUM", &self.audience, &mut s);
        push("SPRACHE", &self.language, &mut s);
        push("MUSIK", &self.music_direction, &mut s);
        push("NOTIZEN", &self.notes, &mut s);
        let prohib: Vec<String> = self
            .prohibitions
            .iter()
            .map(|p| clean_text(p, 120))
            .filter(|p| !p.is_empty())
            .take(MAX_LIST)
            .collect();
        if !prohib.is_empty() {
            s.push_str(&format!("VERBOTEN: {}\n", prohib.join("; ")));
        }
        s
    }

    /// Structural problems, named. An empty string means valid.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if !self.is_actionable() {
            e.push("Die Grundidee fehlt oder ist zu kurz. Ein Satz reicht.".into());
        }
        if self.premise.chars().count() > MAX_TEXT_CHARS {
            e.push(format!(
                "Die Grundidee hat {} Zeichen; erlaubt sind höchstens {MAX_TEXT_CHARS}.",
                self.premise.chars().count()
            ));
        }
        if self.target_duration_secs == 0 {
            e.push("Die Zieldauer fehlt.".into());
        }
        e
    }
}

// ============================================================================
// PLAN
// ============================================================================

/// The Executive Producer's answer to "what are we making and what will
/// it cost".
///
/// Produced BEFORE any expensive model call and validated against the
/// brief. That ordering is the point: a plan the brief does not support
/// is caught while fixing it is still free.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    #[serde(default)]
    pub logline: String,
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub beats: Vec<String>,
    #[serde(default)]
    pub scene_count: u32,
    #[serde(default)]
    pub shot_count: u32,
    #[serde(default)]
    pub pacing: String,
    /// What could go wrong. Surfaced, not swallowed.
    #[serde(default)]
    pub risks: Vec<String>,
}

impl Plan {
    /// Every reason this plan cannot be executed, joined.
    pub fn validate(&self, brief: &Brief) -> Vec<String> {
        let mut e = Vec::new();
        if self.logline.trim().is_empty() {
            e.push("Der Plan hat keine Logline.".into());
        }
        if self.beats.is_empty() {
            e.push("Der Plan hat keine Beats.".into());
        }
        if self.shot_count == 0 {
            e.push("Der Plan plant keine einzige Einstellung.".into());
        }
        if self.shot_count as usize > MAX_SHOTS {
            e.push(format!(
                "{} Einstellungen geplant; Obergrenze ist {MAX_SHOTS}.",
                self.shot_count
            ));
        }
        if self.scene_count as usize > MAX_SCENES {
            e.push(format!(
                "{} Szenen geplant; Obergrenze ist {MAX_SCENES}.",
                self.scene_count
            ));
        }
        // The honest cross-check: a shot budget that cannot fill the
        // requested runtime at the provider's MAXIMUM shot length is a
        // plan that cannot deliver what was asked for.
        let caps = crate::video_studio::capabilities::ModelCapabilities::seedance_2_5();
        let reachable = self.shot_count.saturating_mul(caps.max_duration_secs);
        if brief.target_duration_secs > 0 && reachable < brief.target_duration_secs {
            e.push(format!(
                "{} Einstellungen à höchstens {} s ergeben höchstens {} s, gewünscht sind {} s. \
                 Mehr Einstellungen planen oder Zieldauer senken.",
                self.shot_count, caps.max_duration_secs, reachable, brief.target_duration_secs
            ));
        }
        e
    }
}

// ============================================================================
// SCREENPLAY
// ============================================================================

/// One written scene, before it becomes a shot list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptScene {
    #[serde(default)]
    pub heading: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub dialogue: Vec<String>,
    /// What changes for the characters.
    #[serde(default)]
    pub turn: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Screenplay {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub logline: String,
    #[serde(default)]
    pub synopsis: String,
    #[serde(default)]
    pub scenes: Vec<ScriptScene>,
}

impl Screenplay {
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.scenes.is_empty() {
            e.push("Das Drehbuch enthält keine Szene.".into());
        }
        if self.scenes.len() > MAX_SCENES {
            e.push(format!(
                "{} Szenen; erlaubt sind höchstens {MAX_SCENES}.",
                self.scenes.len()
            ));
        }
        e
    }

    pub fn as_prompt_block(&self) -> String {
        let mut s = String::new();
        if !self.logline.trim().is_empty() {
            s.push_str(&format!("LOGLINE: {}\n", self.logline.trim()));
        }
        for (i, sc) in self.scenes.iter().enumerate() {
            s.push_str(&format!("\nSZENE {}\n", i + 1));
            if !sc.heading.trim().is_empty() {
                s.push_str(&format!("ORT/ZEIT: {}\n", clean_text(&sc.heading, 200)));
            }
            if !sc.action.trim().is_empty() {
                s.push_str(&format!("HANDLUNG: {}\n", clean_text(&sc.action, 1_200)));
            }
            if !sc.dialogue.is_empty() {
                let d: Vec<String> = sc
                    .dialogue
                    .iter()
                    .take(12)
                    .map(|l| clean_text(l, 300))
                    .filter(|l| !l.is_empty())
                    .collect();
                if !d.is_empty() {
                    s.push_str(&format!("DIALOG: {}\n", d.join(" / ")));
                }
            }
            if !sc.turn.trim().is_empty() {
                s.push_str(&format!("WENDUNG: {}\n", clean_text(&sc.turn, 400)));
            }
        }
        s
    }
}

// ============================================================================
// BIBLE
// ============================================================================

/// One canon fact: a character or a location.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Canon {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// The concrete, repeatable description. Not a mood.
    #[serde(default)]
    pub detail: String,
    /// The one or two features that MUST NOT drift between shots.
    #[serde(default)]
    pub anchors: String,
}

impl Canon {
    pub fn fill_id(&mut self, domain: &str) {
        if self.id.trim().is_empty() {
            self.id = slugify(&self.name, 40);
        }
        if self.id.trim().is_empty() {
            self.id = mint_id(domain);
        }
    }

    pub fn matches(&self, token: &str) -> bool {
        self.id == token || self.name.eq_ignore_ascii_case(token)
    }
}

/// The versioned canonical source of creative continuity.
///
/// VERSIONED, not mutated in place. Every shot records the bible version
/// it was compiled against, so "which bible produced this clip" is
/// answerable — the question that decides whether a regeneration is a
/// fix or a different film.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bible {
    pub version: u32,
    #[serde(default)]
    pub characters: Vec<Canon>,
    #[serde(default)]
    pub locations: Vec<Canon>,
    #[serde(default)]
    pub palette: String,
    #[serde(default)]
    pub lighting: String,
    #[serde(default)]
    pub camera: String,
    #[serde(default)]
    pub lens: String,
    #[serde(default)]
    pub sound: String,
    #[serde(default)]
    pub timeline_facts: Vec<String>,
    #[serde(default)]
    pub prohibitions: Vec<String>,
}

impl Default for Bible {
    fn default() -> Self {
        Self {
            version: 1,
            characters: Vec::new(),
            locations: Vec::new(),
            palette: String::new(),
            lighting: String::new(),
            camera: String::new(),
            lens: String::new(),
            sound: String::new(),
            timeline_facts: Vec::new(),
            prohibitions: Vec::new(),
        }
    }
}

impl Bible {
    pub fn character(&self, token: &str) -> Option<&Canon> {
        self.characters.iter().find(|c| c.matches(token))
    }

    pub fn location(&self, token: &str) -> Option<&Canon> {
        self.locations.iter().find(|c| c.matches(token))
    }

    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.characters.is_empty() {
            e.push(
                "Die Produktionsbibel beschreibt keine Figur. Ohne Figurenbezug ist keine \
                 Kontinuität zwischen den Einstellungen prüfbar."
                    .into(),
            );
        }
        if self.characters.len() + self.locations.len() > MAX_CANON {
            e.push(format!(
                "{} Kanoneinträge; erlaubt sind höchstens {MAX_CANON}.",
                self.characters.len() + self.locations.len()
            ));
        }
        for c in self.characters.iter().chain(self.locations.iter()) {
            if c.detail.trim().is_empty() {
                e.push(format!(
                    "Kanoneintrag '{}' hat keine Beschreibung. Ein Eintrag ohne Beschreibung ist \
                     ein Eintrag, den der Anbieter bei jeder Einstellung neu erfindet.",
                    if c.name.trim().is_empty() { "<ohne Namen>" } else { &c.name }
                ));
            }
        }
        e
    }

    /// The compact continuity block injected into every compiled prompt.
    ///
    /// Deliberately SHORT. A prompt stuffed with the whole bible
    /// competes with the shot description for the model's attention, and
    /// the shot description is what the viewer actually sees. So: the
    /// named characters and their anchors, the palette, the lens
    /// language, the prohibitions. Nothing else.
    pub fn continuity_block(&self, tokens: &[String]) -> String {
        let mut s = String::new();

        let chosen: Vec<&Canon> = if tokens.is_empty() {
            self.characters.iter().take(3).collect()
        } else {
            tokens.iter().filter_map(|t| self.character(t)).collect()
        };
        if !chosen.is_empty() {
            let parts: Vec<String> = chosen
                .iter()
                .map(|c| {
                    let mut d = clean_text(&c.name, 60);
                    let detail = clean_text(&c.detail, 220);
                    if !detail.is_empty() {
                        d.push_str(": ");
                        // The FIRST sentence is the part that must not
                        // drift; the rest is texture.
                        let head = detail
                            .split_once(". ")
                            .map(|(a, _)| a)
                            .unwrap_or(&detail);
                        d.push_str(head);
                    }
                    let anchors = clean_text(&c.anchors, 120);
                    if !anchors.is_empty() {
                        d.push_str(&format!(" (unveränderlich: {anchors})"));
                    }
                    d
                })
                .collect();
            s.push_str(&format!("FIGUREN (über alle Einstellungen identisch): {}\n", parts.join("; ")));
        }

        let mut push = |k: &str, v: &str, s: &mut String| {
            let v = clean_text(v, 300);
            if !v.is_empty() {
                s.push_str(&format!("{k}: {v}\n"));
            }
        };
        push("FARBWELT", &self.palette, &mut s);
        push("LICHT", &self.lighting, &mut s);
        push("KAMERA", &self.camera, &mut s);
        push("OBJEKTIV", &self.lens, &mut s);

        let prohib: Vec<String> = self
            .prohibitions
            .iter()
            .map(|p| clean_text(p, 120))
            .filter(|p| !p.is_empty())
            .take(MAX_LIST)
            .collect();
        if !prohib.is_empty() {
            s.push_str(&format!("VERBOTEN: {}\n", prohib.join("; ")));
        }
        s
    }
}

// ============================================================================
// SCENES AND SHOTS
// ============================================================================

/// The normalized shot representation.
///
/// The type the prompt compiler consumes and the provider request is
/// DERIVED from. Nothing here is named after a Seedance parameter;
/// `compiler.rs` is the only place that knows how to map this onto
/// `video_studio::capabilities::GenerationRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shot {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub scene_id: String,
    /// 1-based within the scene.
    #[serde(default)]
    pub index: u32,
    /// `3.2`
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub purpose: String,
    // --- the eight questions a cinematic prompt must answer ---
    /// What the viewer sees and the subject does.
    #[serde(default)]
    pub subject_action: String,
    /// Where it happens.
    #[serde(default)]
    pub environment: String,
    /// How the camera observes the action.
    #[serde(default)]
    pub framing: String,
    #[serde(default)]
    pub camera_move: String,
    #[serde(default)]
    pub lens: String,
    /// How it is lit.
    #[serde(default)]
    pub lighting: String,
    #[serde(default)]
    pub composition: String,
    #[serde(default)]
    pub style: String,
    // --- the rest ---
    #[serde(default)]
    pub duration_secs: u32,
    #[serde(default)]
    pub dialogue: String,
    #[serde(default)]
    pub audio_intent: String,
    #[serde(default)]
    pub continuity: Vec<String>,
    #[serde(default)]
    pub negatives: Vec<String>,
    #[serde(default)]
    pub acceptance: Vec<String>,
    /// Video Studio asset ids used as visual references.
    #[serde(default)]
    pub reference_asset_ids: Vec<i64>,
    // --- compiled output, written by `compiler.rs` only ---
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub negative_prompt: String,
    #[serde(default)]
    pub bible_version: u32,
}

impl Shot {
    pub fn is_compiled(&self) -> bool {
        !self.prompt.trim().is_empty()
    }

    /// Structural problems, before the compiler is involved.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.subject_action.trim().is_empty() {
            e.push(format!("Einstellung {}: es steht nicht, WAS passiert.", self.index));
        }
        if self.framing.trim().is_empty() {
            e.push(format!("Einstellung {}: die Bildgröße fehlt.", self.index));
        }
        if self.duration_secs == 0 {
            e.push(format!("Einstellung {}: die Dauer fehlt.", self.index));
        }
        e
    }
}

/// One scene in the director's breakdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scene {
    #[serde(default)]
    pub id: String,
    /// 1-based, as a human counts.
    #[serde(default)]
    pub index: u32,
    #[serde(default)]
    pub heading: String,
    #[serde(default)]
    pub objective: String,
    /// Canon id of the location, or free text if the model invented a
    /// place the bible does not carry — reported, not hidden.
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub time_of_day: String,
    /// Canon ids appearing in this scene.
    #[serde(default)]
    pub characters: Vec<String>,
    #[serde(default)]
    pub emotion: String,
    #[serde(default)]
    pub target_secs: u32,
    /// Facts later scenes must not contradict.
    #[serde(default)]
    pub continuity: Vec<String>,
    #[serde(default)]
    pub shots: Vec<Shot>,
}

impl Scene {
    pub fn total_secs(&self) -> u32 {
        self.shots.iter().map(|s| s.duration_secs).sum()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.objective.trim().is_empty() {
            e.push(format!("Szene {} hat kein Ziel. Ohne Ziel ist sie eine Reihe schöner Bilder.", self.index));
        }
        if self.shots.is_empty() {
            e.push(format!("Szene {} enthält keine Einstellung.", self.index));
        }
        if self.shots.len() > MAX_SHOTS_PER_SCENE {
            e.push(format!(
                "{} Einstellungen in Szene {}; erlaubt sind höchstens {MAX_SHOTS_PER_SCENE}.",
                self.shots.len(),
                self.index
            ));
        }
        e
    }
}

/// Every shot of a production with its scene coordinates.
///
/// Scenes stay nested, because a scene IS the unit of continuity. Every
/// consumer that wants "all the shots" walks this flat view so it never
/// writes the nesting loop itself.
pub fn all_shots(scenes: &[Scene]) -> Vec<(usize, &Scene, &Shot)> {
    let mut out = Vec::new();
    for (si, sc) in scenes.iter().enumerate() {
        for sh in &sc.shots {
            out.push((si, sc, sh));
        }
    }
    out
}

// ============================================================================
// STAGES
// ============================================================================

/// The production pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Nothing but a row. The user has not described anything.
    Intake,
    /// Brief captured; plan not yet produced.
    Briefed,
    /// Plan exists and validates against the brief.
    Planned,
    /// Screenplay written.
    Written,
    /// Bible built.
    Biblio,
    /// Scene breakdown done, with shots.
    Broken,
    /// Every shot compiled into a provider-ready prompt.
    Compiled,
    /// Costs estimated against the real price table.
    Costed,
    /// Waiting for a human at a configured gate.
    AwaitingApproval,
    /// Provider jobs in flight.
    Rendering,
    /// Generated clips being inspected.
    Reviewing,
    /// Approved clips being assembled.
    Assembling,
    /// An export exists and was verified.
    Delivered,
    /// Stopped by the user or by a recoverable fault. Resumable.
    Paused,
    /// Stopped by an unrecoverable fault.
    Failed,
}

impl Stage {
    pub const ALL: [Stage; 15] = [
        Stage::Intake,
        Stage::Briefed,
        Stage::Planned,
        Stage::Written,
        Stage::Biblio,
        Stage::Broken,
        Stage::Compiled,
        Stage::Costed,
        Stage::AwaitingApproval,
        Stage::Rendering,
        Stage::Reviewing,
        Stage::Assembling,
        Stage::Delivered,
        Stage::Paused,
        Stage::Failed,
    ];

    /// The ordered pipeline, excluding the non-pipeline states.
    pub const PIPELINE: [Stage; 13] = [
        Stage::Briefed,
        Stage::Planned,
        Stage::Written,
        Stage::Biblio,
        Stage::Broken,
        Stage::Compiled,
        Stage::Costed,
        Stage::AwaitingApproval,
        Stage::Rendering,
        Stage::Reviewing,
        Stage::Assembling,
        Stage::Delivered,
        Stage::Intake,
    ];

    pub fn wire(self) -> &'static str {
        match self {
            Stage::Intake => "intake",
            Stage::Briefed => "briefed",
            Stage::Planned => "planned",
            Stage::Written => "written",
            Stage::Biblio => "biblio",
            Stage::Broken => "broken",
            Stage::Compiled => "compiled",
            Stage::Costed => "costed",
            Stage::AwaitingApproval => "awaiting_approval",
            Stage::Rendering => "rendering",
            Stage::Reviewing => "reviewing",
            Stage::Assembling => "assembling",
            Stage::Delivered => "delivered",
            Stage::Paused => "paused",
            Stage::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Stage::ALL.into_iter().find(|s| s.wire() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            Stage::Intake => "Eingang",
            Stage::Briefed => "Konzept",
            Stage::Planned => "Geplant",
            Stage::Written => "Geschrieben",
            Stage::Biblio => "Bibel",
            Stage::Broken => "Szenen gebrochen",
            Stage::Compiled => "Shots kompiliert",
            Stage::Costed => "Kalkuliert",
            Stage::AwaitingApproval => "Wartet auf Freigabe",
            Stage::Rendering => "Wird gerendert",
            Stage::Reviewing => "Wird geprüft",
            Stage::Assembling => "Wird geschnitten",
            Stage::Delivered => "Ausgeliefert",
            Stage::Paused => "Pausiert",
            Stage::Failed => "Fehlgeschlagen",
        }
    }

    /// The single transition authority.
    ///
    /// Three deliberate non-linearities, each with a reason:
    ///
    ///   * ANY non-terminal → `Paused` / `Failed`. A user pressing pause,
    ///     or a provider going down, must not have to know which stage
    ///     it was in to stop the thing.
    ///   * `Paused` → any earlier stage. Resuming after an edit is not
    ///     the same as continuing: the runner invalidates downstream
    ///     artefacts itself when the brief changed.
    ///   * `Reviewing` → `Rendering` and `Assembling` → `Rendering`. A
    ///     rejected shot and a failed render both go back to the
    ///     provider, and neither is a pipeline violation.
    pub fn is_valid_transition(self, to: Stage) -> bool {
        use Stage::*;
        if self == to {
            return true;
        }
        if self == Delivered {
            return false; // final
        }
        if matches!(to, Paused | Failed) {
            return true;
        }
        if self == Failed {
            return !to.is_terminal();
        }
        if self == Paused {
            return !to.is_terminal();
        }
        matches!(
            (self, to),
            (Intake, Briefed)
                | (Briefed, Planned)
                | (Planned, Written)
                | (Written, Biblio)
                | (Biblio, Broken)
                | (Broken, Compiled)
                | (Compiled, Costed)
                | (Costed, AwaitingApproval)
                // No gate configured: straight through.
                | (Costed, Rendering)
                | (AwaitingApproval, Rendering)
                | (Rendering, Reviewing)
                | (Reviewing, Rendering)
                | (Reviewing, Assembling)
                | (Assembling, Rendering)
                | (Assembling, Delivered)
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Stage::Delivered)
    }

    /// Whether the runner may pick this stage up and drive it.
    pub fn is_runnable(self) -> bool {
        matches!(
            self,
            Stage::Briefed
                | Stage::Planned
                | Stage::Written
                | Stage::Biblio
                | Stage::Broken
                | Stage::Compiled
                | Stage::Costed
                | Stage::AwaitingApproval
                | Stage::Rendering
                | Stage::Reviewing
                | Stage::Assembling
        )
    }

    /// Progress through the pipeline, 0..=100.
    ///
    /// Computed from the PIPELINE index, so a project whose second
    /// stage is still running cannot report 80 %. `Paused` and `Failed`
    /// report where the project WAS: pausing at 70 % must not reset the
    /// bar and make a nearly-finished film look untouched.
    pub fn progress_percent(self) -> u8 {
        const REAL: [Stage; 12] = [
            Stage::Briefed,
            Stage::Planned,
            Stage::Written,
            Stage::Biblio,
            Stage::Broken,
            Stage::Compiled,
            Stage::Costed,
            Stage::AwaitingApproval,
            Stage::Rendering,
            Stage::Reviewing,
            Stage::Assembling,
            Stage::Delivered,
        ];
        if let Some(i) = REAL.iter().position(|s| *s == self) {
            let pct = (i as f64 / (REAL.len() as f64 - 1.0) * 100.0).round();
            return pct.clamp(0.0, 100.0) as u8;
        }
        0
    }

    /// The next stage the runner should drive, if the current one is
    /// already done. `None` at a gate, when paused, or when delivered.
    pub fn next(self) -> Option<Stage> {
        use Stage::*;
        Some(match self {
            Briefed => Planned,
            Planned => Written,
            Written => Biblio,
            Biblio => Broken,
            Broken => Compiled,
            Compiled => Costed,
            Costed => AwaitingApproval,
            AwaitingApproval => Rendering,
            Rendering => Reviewing,
            Reviewing => Assembling,
            Assembling => Delivered,
            _ => return None,
        })
    }
}

// ============================================================================
// SHOT EXECUTION STATE
// ============================================================================

/// Where one shot is in its own lifecycle.
///
/// Separate from `video_studio::store::JobState` on purpose. The
/// provider job knows whether the RENDER succeeded; the shot knows
/// whether the result was GOOD ENOUGH. Different questions — and
/// collapsing them produces the worst bug in a generation tool: a clip
/// that rendered perfectly, was rejected for continuity, and shows up
/// next to a provider error as "failed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotState {
    /// Spec exists, no prompt compiled yet.
    Planned,
    /// Prompt compiled and validated against the capability table.
    Compiled,
    /// Costed, budget authorised, ready to submit.
    Ready,
    /// A provider job exists and is running.
    Rendering,
    /// A clip exists locally, not yet judged.
    Delivered,
    /// Judged acceptable; may enter the cut.
    Approved,
    /// Judged not acceptable; a regeneration is pending.
    Rejected,
    /// The provider job failed. Recoverable.
    Failed,
    /// User-locked: regeneration and replacement are refused.
    Locked,
}

impl ShotState {
    pub const ALL: [ShotState; 9] = [
        ShotState::Planned,
        ShotState::Compiled,
        ShotState::Ready,
        ShotState::Rendering,
        ShotState::Delivered,
        ShotState::Approved,
        ShotState::Rejected,
        ShotState::Failed,
        ShotState::Locked,
    ];

    pub fn wire(self) -> &'static str {
        match self {
            ShotState::Planned => "planned",
            ShotState::Compiled => "compiled",
            ShotState::Ready => "ready",
            ShotState::Rendering => "rendering",
            ShotState::Delivered => "delivered",
            ShotState::Approved => "approved",
            ShotState::Rejected => "rejected",
            ShotState::Failed => "failed",
            ShotState::Locked => "locked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        ShotState::ALL.into_iter().find(|s| s.wire() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotState::Planned => "Geplant",
            ShotState::Compiled => "Kompiliert",
            ShotState::Ready => "Bereit",
            ShotState::Rendering => "Wird gerendert",
            ShotState::Delivered => "Lieferbar",
            ShotState::Approved => "Freigegeben",
            ShotState::Rejected => "Verworfen",
            ShotState::Failed => "Fehlgeschlagen",
            ShotState::Locked => "Gesperrt",
        }
    }

    /// Whether a provider job is currently consuming money. The budget
    /// and concurrency checks both read this, so they cannot disagree
    /// about what is in flight.
    pub fn is_live(self) -> bool {
        matches!(self, ShotState::Rendering)
    }

    /// Whether this shot's clip may enter the cut.
    pub fn is_usable(self) -> bool {
        matches!(self, ShotState::Approved | ShotState::Locked)
    }

    /// Whether a regeneration is meaningful from here.
    pub fn is_regenerable(self) -> bool {
        !matches!(self, ShotState::Locked | ShotState::Rendering)
    }
}

// ============================================================================
// AUTONOMY AND APPROVALS
// ============================================================================

/// How much the system may decide on its own.
///
/// A LEVEL, not a switch. "Autonomous" inside an explicit budget and an
/// explicit gate list is a bounded delegation; "autonomous" with no
/// bound is not a setting this product offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    /// Every stage waits for a human.
    Guided,
    /// Approve the plan and the expensive batch; the rest runs.
    Balanced,
    /// Runs to completion inside the budget, escalating only on a hard
    /// fault or a budget breach.
    Autonomous,
}

impl Autonomy {
    pub fn wire(self) -> &'static str {
        match self {
            Autonomy::Guided => "guided",
            Autonomy::Balanced => "balanced",
            Autonomy::Autonomous => "autonomous",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "guided" => Some(Autonomy::Guided),
            "balanced" => Some(Autonomy::Balanced),
            "autonomous" => Some(Autonomy::Autonomous),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Autonomy::Guided => "Geführt",
            Autonomy::Balanced => "Ausgewogen",
            Autonomy::Autonomous => "Autonom",
        }
    }

    /// The gates this level enforces.
    ///
    /// Derived, not stored separately: a policy that can drift from the
    /// autonomy level is a policy that will eventually be wrong. Even
    /// `Autonomous` asks before the FINAL export, because writing a
    /// file to disk is the one cheap moment to confirm it.
    pub fn policy(self) -> Gates {
        match self {
            Autonomy::Guided => Gates {
                plan: true,
                bible: true,
                scene_plan: true,
                generation_batch: true,
                final_export: true,
            },
            Autonomy::Balanced => Gates {
                plan: true,
                bible: false,
                scene_plan: true,
                generation_batch: true,
                final_export: true,
            },
            Autonomy::Autonomous => Gates {
                plan: false,
                bible: false,
                scene_plan: false,
                generation_batch: false,
                final_export: true,
            },
        }
    }
}

/// Which checkpoints require a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gates {
    pub plan: bool,
    pub bible: bool,
    pub scene_plan: bool,
    /// Before a batch whose total exceeds the single-generation ceiling.
    pub generation_batch: bool,
    pub final_export: bool,
}

impl Gates {
    pub fn none() -> Self {
        Self { plan: false, bible: false, scene_plan: false, generation_batch: false, final_export: false }
    }

    pub fn all() -> Self {
        Self { plan: true, bible: true, scene_plan: true, generation_batch: true, final_export: true }
    }

    /// Which gate, if any, applies at `stage`.
    pub fn gate_for(self, stage: Stage) -> Option<&'static str> {
        match stage {
            Stage::Planned if self.plan => Some("plan"),
            Stage::Biblio if self.bible => Some("bible"),
            Stage::Broken if self.scene_plan => Some("scene_plan"),
            Stage::Rendering if self.generation_batch => Some("generation_batch"),
            Stage::Assembling if self.final_export => Some("final_export"),
            _ => None,
        }
    }
}

impl Default for Gates {
    fn default() -> Self {
        Autonomy::Balanced.policy()
    }
}

/// A parked request for a human decision.
///
/// PARKED, NOT BLOCKING. The runner writes the request, moves the
/// production to `AwaitingApproval` and RETURNS. The production sits
/// there — visible, truthful, resumable — until the UI answers. A gate
/// implemented as a `Notify` inside a long-lived task is a gate that
/// dies with the task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// `plan`, `bible`, `scene_plan`, `generation_batch`,
    /// `final_export`.
    pub gate: String,
    pub stage: Stage,
    /// One sentence the user can act on.
    pub summary: String,
    /// What the next step would commit, when the gate is about money.
    pub cost_micros: Option<i64>,
    pub requested_at: i64,
}

impl Approval {
    pub fn label(&self) -> String {
        match self.gate.as_str() {
            "plan" => "Produktionsplan freigeben",
            "bible" => "Produktionsbibel freigeben",
            "scene_plan" => "Szenenplan freigeben",
            "generation_batch" => "Generierungs-Batch freigeben",
            "final_export" => "Export freigeben",
            other => format!("Freigabe: {other}"),
        }
    }
}

// ============================================================================
// BUDGET
// ============================================================================

/// Credits in, reserved, spent, still projected.
///
/// Three numbers, not one, because "what did it cost" and "what is
/// left" are different questions — and collapsing them is how a system
/// tells a user they have 4 € left when 3 € is already committed to
/// renders that are running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    /// The ceiling the user set. 0 = the account balance is the only
    /// ceiling.
    pub limit_micros: i64,
    /// Held by jobs currently running. Real money, already committed.
    pub reserved_micros: i64,
    /// Actually taken.
    pub spent_micros: i64,
    /// What the remaining shots are projected to cost.
    pub estimate_micros: i64,
}

impl Budget {
    pub fn new(limit_micros: i64) -> Self {
        Self { limit_micros: limit_micros.max(0), reserved_micros: 0, spent_micros: 0, estimate_micros: 0 }
    }

    /// Committed plus spent. The number that must stay under the ceiling.
    pub fn committed(&self) -> i64 {
        self.spent_micros.saturating_add(self.reserved_micros)
    }

    /// What may still be spent under the project ceiling.
    /// `i64::MAX` when there is no project ceiling — the caller then
    /// checks the account balance separately.
    pub fn remaining(&self) -> i64 {
        if self.limit_micros <= 0 {
            i64::MAX
        } else {
            self.limit_micros.saturating_sub(self.committed())
        }
    }

    pub fn can_commit(&self, micros: i64) -> bool {
        micros >= 0 && micros <= self.remaining()
    }

    /// `None` when the project has no ceiling — the UI shows "—", not
    /// 0 %, which would read as "you have spent nothing".
    pub fn used_percent(&self) -> Option<u8> {
        if self.limit_micros <= 0 {
            return None;
        }
        let pct = (self.committed() as f64 / self.limit_micros as f64 * 100.0).round();
        Some(pct.clamp(0.0, 100.0) as u8)
    }

    pub fn render(&self) -> String {
        let spent = crate::billing::format_credits(self.spent_micros);
        let reserved = crate::billing::format_credits(self.reserved_micros);
        match self.used_percent() {
            None => format!("{spent} ausgegeben · {reserved} reserviert · ohne Obergrenze"),
            Some(p) => format!("{spent} ausgegeben · {reserved} reserviert · {p} % des Budgets"),
        }
    }
}

// ============================================================================
// LIMITS
// ============================================================================

/// The bounds inside which autonomy operates.
///
/// EVERY field is a bound, never a target. `max_retries_per_shot: 3`
/// means "at most 3"; reaching it produces an escalation, not a fourth
/// attempt. A limit that is a target is a suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub budget_micros: i64,
    pub max_shots: u32,
    /// Provider jobs in flight at once. Deliberately BELOW the Video
    /// Studio's own per-account cap, so a production can never starve
    /// the user's manual generations.
    pub max_concurrent: u32,
    /// Regenerations of ONE shot before the system gives up on it.
    pub max_retries_per_shot: u32,
    /// Full inspect/regenerate cycles over the whole production.
    pub max_revision_rounds: u32,
    /// Wall-clock bound for one runner pass, seconds.
    pub max_wall_secs: i64,
    /// Compiled prompt ceiling in CHARACTERS, never above the provider's
    /// documented maximum — a longer prompt is a rejected request.
    pub max_prompt_chars: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self::conservative()
    }
}

impl Limits {
    /// Small, explicit, and never able to spend an unbounded amount on a
    /// first attempt.
    pub fn conservative() -> Self {
        Self {
            budget_micros: 2_000_000, // EUR 2.00
            max_shots: 16,
            max_concurrent: 2,
            max_retries_per_shot: 2,
            max_revision_rounds: 2,
            max_wall_secs: 45 * 60,
            max_prompt_chars: 3_800,
        }
    }

    /// Clamp every field into a range the system can actually honour.
    pub fn sanitized(mut self) -> Self {
        let caps = crate::video_studio::capabilities::ModelCapabilities::seedance_2_5();
        self.budget_micros = self.budget_micros.max(0);
        self.max_shots = self.max_shots.clamp(1, MAX_SHOTS as u32);
        self.max_concurrent = self
            .max_concurrent
            .clamp(1, (crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT as u32).saturating_sub(1).max(1));
        self.max_retries_per_shot = self.max_retries_per_shot.clamp(0, 5);
        self.max_revision_rounds = self.max_revision_rounds.clamp(0, 5);
        self.max_wall_secs = self.max_wall_secs.clamp(60, 6 * 3_600);
        self.max_prompt_chars = self
            .max_prompt_chars
            .clamp(caps.min_prompt_chars as u32, caps.max_prompt_chars as u32);
        self
    }
}

// ============================================================================
// QUALITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Deterministically measurable and wrong: unreadable file, zero
    /// duration, missing audio, duration mismatch.
    Blocking,
    /// Measurable but recoverable: the clip is 2 s shorter than planned.
    Warning,
    /// Model-evaluated opinion. Never blocking on its own.
    Advisory,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Blocking => "blockierend",
            Severity::Warning => "Warnung",
            Severity::Advisory => "Hinweis",
        }
    }
}

/// One observation about one shot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable machine code, so the UI can branch without parsing prose.
    pub code: String,
    pub severity: Severity,
    pub message: String,
    /// What the observation rests on. A deterministic finding cites a
    /// measurement; a model-evaluated finding cites the model and says
    /// so, because an unlabelled model opinion read as a measurement is
    /// exactly the failure this module exists to prevent.
    pub evidence: String,
}

impl Finding {
    pub fn measured(code: &str, severity: Severity, message: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self { code: code.into(), severity, message: message.into(), evidence: evidence.into() }
    }

    pub fn advisory(code: &str, message: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self::measured(code, Severity::Advisory, message, evidence)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Deterministic checks pass.
    Pass,
    /// Regenerate, with stated reasons.
    Revise,
    /// Cannot be fixed by regenerating this shot.
    Fail,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "Freigegeben",
            Verdict::Revise => "Überarbeiten",
            Verdict::Fail => "Fehlgeschlagen",
        }
    }
}

/// Evidence about one generated shot.
///
/// The two kinds of judgement are separated in the DATA, not just in
/// prose: `measured` findings come from media inspection and can block;
/// `creative` findings come from a model and are advisory by
/// construction. `recompute` therefore never lets a model's opinion
/// produce a `Fail` — a failed regeneration loop is more expensive than
/// an imperfect shot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityReport {
    #[serde(default)]
    pub shot_id: String,
    /// Which attempt this describes.
    #[serde(default)]
    pub revision: u32,
    pub verdict: Verdict,
    #[serde(default)]
    pub measured: Vec<Finding>,
    #[serde(default)]
    pub creative: Vec<Finding>,
    #[serde(default)]
    pub advice: String,
    #[serde(default)]
    pub created_at: i64,
}

impl QualityReport {
    pub fn new(shot_id: &str, revision: u32) -> Self {
        Self {
            shot_id: shot_id.into(),
            revision,
            verdict: Verdict::Pass,
            measured: Vec::new(),
            creative: Vec::new(),
            advice: String::new(),
            created_at: now_unix(),
        }
    }

    pub fn add(&mut self, f: Finding) {
        match f.severity {
            Severity::Advisory => self.creative.push(f),
            _ => self.measured.push(f),
        }
    }

    /// Derive the verdict from the findings.
    ///
    /// Any measured blocking or warning finding → `Revise`. Otherwise
    /// `Pass`. Creative findings never change the verdict on their own;
    /// they are recorded and shown to the user.
    pub fn recompute(&mut self) {
        self.verdict = if self.measured.iter().any(|f| f.severity != Severity::Advisory) {
            Verdict::Revise
        } else {
            Verdict::Pass
        };
    }
}

// ============================================================================
// TASKS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Pending,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl TaskState {
    pub fn wire(self) -> &'static str {
        match self {
            TaskState::Pending => "pending",
            TaskState::Running => "running",
            TaskState::Done => "done",
            TaskState::Failed => "failed",
            TaskState::Cancelled => "cancelled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TaskState::Pending => "Ausstehend",
            TaskState::Running => "Läuft",
            TaskState::Done => "Fertig",
            TaskState::Failed => "Fehlgeschlagen",
            TaskState::Cancelled => "Abgebrochen",
        }
    }
}

/// What kind of work a task is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Plan,
    Screenplay,
    Bible,
    SceneBreak,
    Compile,
    Cost,
    Generate,
    Inspect,
    Regenerate,
    Assemble,
    Deliver,
}

impl TaskKind {
    pub fn wire(self) -> &'static str {
        match self {
            TaskKind::Plan => "plan",
            TaskKind::Screenplay => "screenplay",
            TaskKind::Bible => "bible",
            TaskKind::SceneBreak => "scene_break",
            TaskKind::Compile => "compile",
            TaskKind::Cost => "cost",
            TaskKind::Generate => "generate",
            TaskKind::Inspect => "inspect",
            TaskKind::Regenerate => "regenerate",
            TaskKind::Assemble => "assemble",
            TaskKind::Deliver => "deliver",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TaskKind::Plan => "Planung",
            TaskKind::Screenplay => "Drehbuch",
            TaskKind::Bible => "Produktionsbibel",
            TaskKind::SceneBreak => "Szenenaufbau",
            TaskKind::Compile => "Prompt-Kompilierung",
            TaskKind::Cost => "Kalkulation",
            TaskKind::Generate => "Generierung",
            TaskKind::Inspect => "Qualitätsprüfung",
            TaskKind::Regenerate => "Neuerzeugung",
            TaskKind::Assemble => "Schnitt",
            TaskKind::Deliver => "Auslieferung",
        }
    }
}

/// One recorded unit of runner work.
///
/// The audit trail. Each names what it did, how often it ran and what it
/// produced — which is what turns "the agent loop went wrong at 3am"
/// into a sentence a user can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub kind: TaskKind,
    pub stage: Stage,
    /// One sentence: what this task did or will do.
    pub title: String,
    pub state: TaskState,
    /// Attempts made, including the current one.
    pub attempts: u32,
    /// Sanitised failure text. Never a provider body, never a key.
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub at: i64,
}

impl Task {
    pub fn new(kind: TaskKind, stage: Stage, title: impl Into<String>) -> Self {
        Self {
            id: mint_id("task"),
            kind,
            stage,
            title: clean_text(&title.into(), 300),
            state: TaskState::Pending,
            attempts: 0,
            error: String::new(),
            at: now_unix(),
        }
    }
}

// ============================================================================
// EDIT MANIFEST
// ============================================================================

/// One clip in the assembled sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cut {
    /// 1-based position.
    #[serde(default)]
    pub order: u32,
    #[serde(default)]
    pub shot_id: String,
    /// `2.1`
    #[serde(default)]
    pub label: String,
    /// Video Studio asset id.
    pub asset_id: i64,
    #[serde(default)]
    pub rel_path: String,
    #[serde(default)]
    pub in_secs: f64,
    #[serde(default)]
    pub out_secs: f64,
    /// `cut` | `dissolve` | `fade_in` | `fade_out`.
    #[serde(default)]
    pub transition: String,
    #[serde(default)]
    pub audio_note: String,
}

impl Cut {
    pub fn duration_secs(&self) -> f64 {
        (self.out_secs - self.in_secs).max(0.0)
    }
}

/// The reproducible source of truth for the assembly.
///
/// DETERMINISTIC BY CONSTRUCTION: the same approved assets and the same
/// manifest produce the same film. `generated_at` is metadata and is not
/// an input to the render, which is why `cut_fingerprint` ignores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub fps: u32,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub cuts: Vec<Cut>,
    #[serde(default)]
    pub generated_at: i64,
}

impl Manifest {
    pub fn duration_secs(&self) -> f64 {
        self.cuts.iter().map(|c| c.duration_secs()).sum()
    }

    /// Stable identity of the CUT, ignoring generation metadata.
    ///
    /// This is what makes "did anything change since the last render" a
    /// cheap string comparison instead of a re-diff of every clip.
    pub fn cut_fingerprint(&self) -> String {
        let mut s = format!("{}x{}@{}|", self.width, self.height, self.fps);
        for c in &self.cuts {
            s.push_str(&format!(
                "{}:{}:{:.3}-{:.3}:{};",
                c.order, c.asset_id, c.in_secs, c.out_secs, c.transition
            ));
        }
        short_hash(&s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> crate::video_studio::capabilities::ModelCapabilities {
        crate::video_studio::capabilities::ModelCapabilities::seedance_2_5()
    }

    #[test]
    fn a_delivered_production_is_final() {
        for to in Stage::ALL {
            assert!(
                !Stage::Delivered.is_valid_transition(to),
                "Delivered -> {to:?} must be refused"
            );
        }
    }

    #[test]
    fn any_live_stage_can_be_paused_and_resumed_earlier() {
        for s in [Stage::Rendering, Stage::Reviewing, Stage::Assembling, Stage::Costed] {
            assert!(s.is_valid_transition(Stage::Paused), "{s:?} -> Paused");
            assert!(Stage::Paused.is_valid_transition(Stage::Planned), "Paused -> Planned");
        }
    }

    #[test]
    fn the_pipeline_cannot_be_skipped() {
        assert!(!Stage::Briefed.is_valid_transition(Stage::Rendering));
        assert!(!Stage::Planned.is_valid_transition(Stage::Compiled));
        assert!(Stage::Compiled.is_valid_transition(Stage::Costed));
        // A rejected shot and a failed render both go back to the provider.
        assert!(Stage::Reviewing.is_valid_transition(Stage::Rendering));
        assert!(Stage::Assembling.is_valid_transition(Stage::Rendering));
    }

    #[test]
    fn a_plan_that_cannot_reach_the_requested_runtime_is_rejected() {
        let brief = Brief { premise: "Eine Rakete, die zu spät kommt.".into(), target_duration_secs: 300, ..Brief::drafted(&caps()) };
        let plan = Plan {
            logline: "x".into(),
            beats: vec!["a".into()],
            scene_count: 2,
            shot_count: 2, // 2 × 30 s = 60 s, far short of 300 s
            ..Default::default()
        };
        assert!(
            plan.validate(&brief).iter().any(|e| e.contains("höchstens 60 s")),
            "{:?}",
            plan.validate(&brief)
        );
    }

    #[test]
    fn a_model_opinion_alone_cannot_fail_a_shot() {
        let mut r = QualityReport::new("s1", 0);
        r.add(Finding::advisory("continuity_soft", "Figur wirkt jünger als im Vorspann.", "Modellbewertung, keine Messung."));
        r.recompute();
        assert_eq!(r.verdict, Verdict::Pass);
    }

    #[test]
    fn a_measured_duration_mismatch_requests_a_revision() {
        let mut r = QualityReport::new("s1", 0);
        r.add(Finding::measured(
            "duration_mismatch",
            Severity::Warning,
            "Clip ist 1,4 s kürzer als geplant.",
            "mvhd 6,6 s gegen Plan 8,0 s",
        ));
        r.recompute();
        assert_eq!(r.verdict, Verdict::Revise);
    }

    #[test]
    fn a_budget_blocks_the_commit_that_would_breach_it() {
        let b = Budget { limit_micros: 1_000, reserved_micros: 400, spent_micros: 500, estimate_micros: 0 };
        assert_eq!(b.remaining(), 100);
        assert!(!b.can_commit(101));
        assert!(b.can_commit(100));
    }

    #[test]
    fn an_unbounded_project_budget_falls_back_to_the_account() {
        let b = Budget::new(0);
        assert_eq!(b.remaining(), i64::MAX);
        assert_eq!(b.used_percent(), None);
    }

    #[test]
    fn limits_are_clamped_below_the_provider_queue() {
        let l = Limits { max_concurrent: 99, max_retries_per_shot: 99, max_prompt_chars: 99_999, ..Limits::conservative() }.sanitized();
        assert!(l.max_concurrent < crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT as u32);
        assert!(l.max_retries_per_shot <= 5);
        assert!(l.max_prompt_chars <= caps().max_prompt_chars as u32);
    }

    #[test]
    fn autonomy_derives_its_gates_and_never_drops_the_final_one() {
        for a in [Autonomy::Guided, Autonomy::Balanced, Autonomy::Autonomous] {
            assert!(a.policy().final_export, "{a:?} must still ask before delivering");
        }
        assert!(Autonomy::Guided.policy().plan);
        assert!(!Autonomy::Autonomous.policy().plan);
    }

    #[test]
    fn clean_text_collapses_and_bounds() {
        assert_eq!(clean_text("  a \n\n b  ", 100), "a b");
        assert_eq!(clean_text("abcdef", 3).chars().count(), 3);
    }

    #[test]
    fn the_cut_fingerprint_ignores_generation_metadata() {
        let mk = |asset: i64, at: i64| Manifest {
            version: 1,
            fps: 24,
            width: 1280,
            height: 720,
            cuts: vec![Cut {
                order: 1,
                shot_id: "s".into(),
                label: "1.1".into(),
                asset_id: asset,
                rel_path: "x".into(),
                in_secs: 0.0,
                out_secs: 4.0,
                transition: "cut".into(),
                audio_note: String::new(),
            }],
            generated_at: at,
        };
        assert_eq!(mk(7, 1).cut_fingerprint(), mk(7, 999).cut_fingerprint());
        assert_ne!(mk(7, 1).cut_fingerprint(), mk(8, 1).cut_fingerprint());
    }
}