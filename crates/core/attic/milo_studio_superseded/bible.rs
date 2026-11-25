// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PRODUCTION BIBLE
// ============================================================================
//
// The canonical source of creative continuity.
//
// WHY A BIBLE AND NOT "A BIG PROMPT"
// ---------------------------------
// Every agent in the Studio needs the same facts: what the protagonist
// looks like, where the scene is, what the palette is, what must never
// happen. If each agent is handed the brief and asked to recall the rest,
//// they will invent conflicting details — the core failure mode of every
// multi-agent creative system.
//
// So the facts live in one versioned document. Agents *read* it. Only the
// user and the Director agent *write* it, and every write bumps the
// version.
//
// VERSIONING IS LOAD-BEARING
// --------------------------
// Each `ShotSpec` records the `bible_version` it was compiled against.
// When the bible changes to version 4, the orchestrator can ask exactly
// which shots were built on version 2 and regenerate only those. That is
// the whole difference between a revision costing one shot and a revision
// costing the film.

use crate::milo_studio::domain::{clean_text, now_unix, MAX_CANON_CHARS, MAX_SHOT_CONTINUITY};
use serde::{Deserialize, Serialize};

/// One character, described so that two agents describing them would
/// produce the same person.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Character {
    pub name: String,
    pub role: String,
    /// Age range, build, height — the body facts a camera can see.
    pub appearance: String,
    /// Face, hair, distinguishing marks.
    pub face: String,
    /// Costume. The single most common source of continuity failure.
    pub wardrobe: String,
    /// Objects the character carries or is associated with.
    pub props: String,
    /// How the character moves and speaks.
    pub performance: String,
    /// Reference asset ids from `video_assets`, when the user supplied
    /// approved images. Empty is normal and not an error.
    pub reference_asset_ids: Vec<i64>,
}

impl Character {
    /// Whether this character carries enough description to be rendered
    /// consistently. A name alone is not a character.
    pub fn is_renderable(&self) -> bool {
        !self.appearance.trim().is_empty() || !self.face.trim().is_empty()
    }

    fn render(&self) -> String {
        let mut out = format!("{} ({})", self.name, if self.role.is_empty() { "Rolle" } else { &self.role });
        for (label, value) in [
            ("Aussehen", &self.appearance),
            ("Gesicht", &self.face),
            ("Kostüm", &self.wardrobe),
            ("Requisiten", &self.props),
            ("Spielweise", &self.performance),
        ] {
            if !value.trim().is_empty() {
                out.push_str(&format!("; {label}: {value}"));
            }
        }
        out
    }
}

/// One location, described so the geography stays the same between cuts.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Location {
    pub name: String,
    /// The kind of place: "verlassene Lagerhalle", "Wohnung, Nacht".
    pub kind: String,
    /// Layout, so a character's screen direction stays consistent.
    pub layout: String,
    /// Materials, textures, era.
    pub detail: String,
    /// Ambient sound. Used for the audio intent of shots set here.
    pub ambience: String,
    pub reference_asset_ids: Vec<i64>,
}

impl Location {
    pub fn is_renderable(&self) -> bool {
        !self.kind.trim().is_empty() || !self.detail.trim().is_empty()
    }

    fn render(&self) -> String {
        let mut out = self.name.clone();
        if !self.kind.is_empty() {
            out.push_str(&format!(" ({})", self.kind));
        }
        for value in [&self.detail, &self.layout] {
            if !value.trim().is_empty() {
                out.push_str(&format!("; {value}"));
            }
        }
        out
    }
}

/// The film's visual and sonic identity.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StyleGuide {
    pub visual: String,
    pub lighting_principles: String,
    pub palette: String,
    pub lens_language: String,
    pub camera_language: String,
    pub music_direction: String,
    pub sound_direction: String,
    /// Things that would break the look. Carried into every negative list.
    pub forbidden_aesthetics: Vec<String>,
}

impl StyleGuide {
    pub fn is_empty(&self) -> bool {
        self.visual.trim().is_empty()
            && self.lighting_principles.trim().is_empty()
            && self.palette.trim().is_empty()
            && self.lens_language.trim().is_empty()
            && self.camera_language.trim().is_empty()
    }
}

/// A narrative fact that must hold across the whole film.
///
/// Distinct from a continuity constraint on one shot: a `NarrativeFact` is
/// true everywhere ("Mira trägt den Ring bis Szene 4"), and the Continuity
/// agent checks shots against all of them.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct NarrativeFact {
    pub statement: String,
    /// Scene ordinals this applies to. Empty means the whole film.
    pub scene_scope: Vec<u32>,
    /// `false` once something in the story invalidates it. Kept rather than
    /// deleted so the QA trail can explain why a shot changed.
    pub active: bool,
}

/// Everything the agents must agree on.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ProductionBible {
    pub logline: String,
    pub synopsis: String,
    pub characters: Vec<Character>,
    pub locations: Vec<Location>,
    pub style: StyleGuide,
    pub facts: Vec<NarrativeFact>,
    /// User-imposed rules. Never edited by an agent.
    pub prohibitions: Vec<String>,
    /// Bumped on every write.
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ProductionBible {
    pub fn new() -> Self {
        let now = now_unix();
        Self {
            version: 1,
            created_at: now,
            updated_at: now,
            ..Default::default()
        }
    }

    pub fn character(&self, name: &str) -> Option<&Character> {
        let want = name.trim();
        self.characters
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(want))
    }

    pub fn location(&self, name: &str) -> Option<&Location> {
        let want = name.trim();
        self.locations
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(want))
    }

    /// Mark the document dirty. Called by every mutator so `version` can
    /// never drift from the content.
    pub fn touch(&mut self) {
        self.version += 1;
        self.updated_at = now_unix();
    }

    pub fn upsert_character(&mut self, mut c: Character) {
        c.name = clean_text(&c.name, 80).unwrap_or_default();
        if c.name.is_empty() {
            return;
        }
        for slot in self.characters.iter_mut() {
            if slot.name.eq_ignore_ascii_case(&c.name) {
                // Merge rather than replace: the user may have added a
                // reference image that the agent's description does not
                // know about, and overwriting it would lose it.
                if c.appearance.is_empty() {
                    c.appearance = std::mem::take(&mut slot.appearance);
                }
                if c.face.is_empty() {
                    c.face = std::mem::take(&mut slot.face);
                }
                if c.wardrobe.is_empty() {
                    c.wardrobe = std::mem::take(&mut slot.wardrobe);
                }
                if c.props.is_empty() {
                    c.props = std::mem::take(&mut slot.props);
                }
                if c.performance.is_empty() {
                    c.performance = std::mem::take(&mut slot.performance);
                }
                if c.role.is_empty() {
                    c.role = std::mem::take(&mut slot.role);
                }
                if c.reference_asset_ids.is_empty() {
                    c.reference_asset_ids = std::mem::take(&mut slot.reference_asset_ids);
                }
                *slot = c;
                self.touch();
                return;
            }
        }
        self.characters.push(c);
        self.touch();
    }

    pub fn upsert_location(&mut self, mut l: Location) {
        l.name = clean_text(&l.name, 80).unwrap_or_default();
        if l.name.is_empty() {
            return;
        }
        for slot in self.locations.iter_mut() {
            if slot.name.eq_ignore_ascii_case(&l.name) {
                if l.kind.is_empty() {
                    l.kind = std::mem::take(&mut slot.kind);
                }
                if l.detail.is_empty() {
                    l.detail = std::mem::take(&mut slot.detail);
                }
                if l.layout.is_empty() {
                    l.layout = std::mem::take(&mut slot.layout);
                }
                if l.ambience.is_empty() {
                    l.ambience = std::mem::take(&mut slot.ambience);
                }
                if l.reference_asset_ids.is_empty() {
                    l.reference_asset_ids = std::mem::take(&mut slot.reference_asset_ids);
                }
                *slot = l;
                self.touch();
                return;
            }
        }
        self.locations.push(l);
        self.touch();
    }

    pub fn add_fact(&mut self, statement: &str, scene_scope: Vec<u32>) {
        let s = match clean_text(statement, MAX_CANON_CHARS) {
            Some(s) => s,
            None => return,
        };
        if self.facts.iter().any(|f| f.statement == s) {
            return;
        }
        self.facts.push(NarrativeFact {
            statement: s,
            scene_scope,
            active: true,
        });
        self.touch();
    }

    /// Facts that hold for a given scene.
    pub fn facts_for(&self, scene_ordinal: u32) -> Vec<&NarrativeFact> {
        self.facts
            .iter()
            .filter(|f| {
                f.active && (f.scene_scope.is_empty() || f.scene_scope.contains(&scene_ordinal))
            })
            .collect()
    }

    /// Does this bible contain enough for a shot to be renderable
    /// consistently?
    ///
    /// Deliberately permissive: a short film with one unnamed figure and no
    /// named location is legitimate. What would be wrong is generating
    /// without ever having written the bible at all, so that is the only
    /// hard requirement — plus a logline to aim at.
    pub fn is_renderable(&self) -> bool {
        !self.logline.trim().is_empty() || !self.synopsis.trim().is_empty()
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    /// The full document, for the Director and QA agents to read.
    pub fn render_full(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str(&format!("PRODUKTIONSBIBEL v{}\n", self.version));
        if !self.logline.is_empty() {
            out.push_str(&format!("LOGLINE: {}\n", self.logline));
        }
        if !self.synopsis.is_empty() {
            out.push_str(&format!("SYNOPSE: {}\n", self.synopsis));
        }
        if !self.characters.is_empty() {
            out.push_str("\nFIGUREN (verbindlich, in jedem Shot gleich):\n");
            for c in &self.characters {
                out.push_str(&format!("- {}\n", c.render()));
                if !c.reference_asset_ids.is_empty() {
                    out.push_str(&format!("  (Referenzbilder: {:?})\n", c.reference_asset_ids));
                }
            }
        }
        if !self.locations.is_empty() {
            out.push_str("\nORTE (Geografie bleibt gleich):\n");
            for l in &self.locations {
                out.push_str(&format!("- {}\n", l.render()));
                if !l.ambience.trim().is_empty() {
                    out.push_str(&format!(" Raumbild: {}\n", l.ambience));
                }
            }
        }
        if !self.style.is_empty() {
            out.push_str("\nBILDSPRACHE:\n");
            for (label, value) in [
                ("Optik", &self.style.visual),
                ("Licht", &self.style.lighting_principles),
                ("Farbwelt", &self.style.palette),
                ("Objektive", &self.style.lens_language),
                ("Kamera", &self.style.camera_language),
            ] {
                if !value.trim().is_empty() {
                    out.push_str(&format!("- {label}: {value}\n"));
                }
            }
            if !self.style.music_direction.trim().is_empty() {
                out.push_str(&format!("- Musik: {}\n", self.style.music_direction));
            }
            if !self.style.sound_direction.trim().is_empty() {
                out.push_str(&format!("- Sound: {}\n", self.style.sound_direction));
            }
            if !self.style.forbidden_aesthetics.is_empty() {
                out.push_str(&format!(
                    "- Unerwünscht: {}\n",
                    self.style.forbidden_aesthetics.join(", ")
                ));
            }
        }
        let active: Vec<&NarrativeFact> = self.facts.iter().filter(|f| f.active).collect();
        if !active.is_empty() {
            out.push_str("\nNARRATIVE FAKTEN (gelten überall):\n");
            for f in &active {
                let scope = if f.scene_scope.is_empty() {
                    String::new()
                } else {
                    format!(" (Szenen {:?})", f.scene_scope)
                };
                out.push_str(&format!("- {}{}\n", f.statement, scope));
            }
        }
        if !self.prohibitions.is_empty() {
            out.push_str("\nVERBOTEN (vom Nutzer festgelegt):\n");
            for p in &self.prohibitions {
                out.push_str(&format!("- {p}\n"));
            }
        }
        out
    }

    /// The slice of the bible that matters for one shot, inside a character
    /// budget.
    ///
    /// This is the function that makes a 200-shot film possible: the bible
    /// is never sent whole. Priority order is deliberate — the characters
    /// in *this* shot, then the location, then the global style, then the
    /// facts — because those are ordered by how badly the shot breaks
    /// without them.
    pub fn context_for_shot(
        &self,
        characters: &[String],
        location: &str,
        scene_ordinal: u32,
        budget_chars: usize,
    ) -> String {
        let mut out = String::new();

        // 1. Named characters in this shot.
        for name in characters {
            if out.chars().count() >= budget_chars {
                break;
            }
            if let Some(c) = self.character(name) {
                if c.is_renderable() {
                    out.push_str(&format!("{}\n", c.render()));
                }
            }
        }
        // A shot with people but no named character is the classic
        // consistency hole: the agent invented them. Say so explicitly
        // rather than leaving the model free to improvise.
        if characters.is_empty() && self.characters.len() == 1 {
            let c = &self.characters[0];
            if c.is_renderable() {
                out.push_str(&format!("{}\n", c.render()));
            }
        }

        // 2. The location.
        if let Some(l) = self.location(location) {
            if l.is_renderable() {
                out.push_str(&format!("{}\n", l.render()));
                if !l.ambience.trim().is_empty() {
                    out.push_str(&format!("Raumbild: {}\n", l.ambience));
                }
            }
        } else if !location.trim().is_empty() {
            out.push_str(&format!("Ort: {location}\n"));
        }

        // 3. Global style — the most compressible part.
        for value in [
            &self.style.visual,
            &self.style.lighting_principles,
            &self.style.palette,
            &self.style.lens_language,
            &self.style.camera_language,
        ] {
            if value.trim().is_empty() || out.chars().count() >= budget_chars {
                continue;
            }
            out.push_str(value);
            out.push('\n');
        }

        // 4. Facts scoped to this scene.
        for f in self.facts_for(scene_ordinal) {
            if out.chars().count() >= budget_chars {
                break;
            }
            out.push_str(&format!("{}\n", f.statement));
        }

        crate::milo_studio::domain::truncate_chars(out.trim(), budget_chars)
    }

    /// Everything forbidden, for a shot's negative list.
    ///
    /// Union of the user prohibitions, the style guide's forbidden
    /// aesthetics, and the shot's own negatives. Deduplicated and capped.
    pub fn negatives_for_shot(&self, own: &[String], cap: usize) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |s: &str| {
            let t = s.trim();
            if t.is_empty() {
                return;
            }
            if !out.iter().any(|e| e.eq_ignore_ascii_case(t)) {
                out.push(t.to_string());
            }
        };
        for p in &self.prohibitions {
            push(p);
        }
        for f in &self.style.forbidden_aesthetics {
            push(f);
        }
        for n in own {
            push(n);
        }
        out.truncate(cap);
        out
    }

    /// Continuity constraints for one shot: its own, plus the facts.
    pub fn continuity_for_shot(
        &self,
        own: &[String],
        scene_ordinal: u32,
        cap: usize,
    ) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in own {
            let t = s.trim();
            if !t.is_empty() && !out.iter().any(|e| e.eq_ignore_ascii_case(t)) {
                out.push(t.to_string());
            }
        }
        for f in self.facts_for(scene_ordinal) {
            if out.len() >= cap {
                break;
            }
            if !out.iter().any(|e| e == &f.statement) {
                out.push(f.statement.clone());
            }
        }
        out.truncate(cap.min(MAX_SHOT_CONTINUITY));
        out
    }

    /// Problems that would make generation produce an inconsistent film.
    ///
    /// Warnings, not errors. A film with an undescribed protagonist is
    /// still a film; the user is told, and decides.
    pub fn continuity_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.logline.trim().is_empty() {
            out.push("Die Produktionsbibel hat keine Logline.".into());
        }
        for c in &self.characters {
            if !c.is_renderable() {
                out.push(format!(
                    "Figur '{}' ist nur benannt, nicht beschrieben — sie wird in jedem Shot anders aussehen.",
                    c.name
                ));
            }
            if c.wardrobe.trim().is_empty() && !c.appearance.trim().is_empty() {
                out.push(format!(
                    "Figur '{}' hat kein Kostüm — Kleidung ist die häufigste Kontinuitätsbruchstelle.",
                    c.name
                ));
            }
        }
        if self.characters.is_empty() {
            out.push("Keine Figuren in der Bibel.".into());
        }
        if self.locations.is_empty() {
            out.push("Keine Orte in der Bibel.".into());
        }
        if self.style.visual.trim().is_empty() {
            out.push("Keine Bildsprache festgelegt.".into());
        }
        out
    }

    /// Reference image ids this bible wants used, capped at what the
    /// provider accepts.
    pub fn reference_assets_for_shot(
        &self,
        characters: &[String],
        location: &str,
        max_images: usize,
    ) -> Vec<i64> {
        let mut out: Vec<i64> = Vec::new();
        let mut push = |ids: &Vec<i64>| {
            for id in ids {
                if out.len() >= max_images {
                    return;
                }
                if !out.contains(id) {
                    out.push(*id);
                }
            }
        };
        for name in characters {
            if let Some(c) = self.character(name) {
                push(&c.reference_asset_ids);
            }
        }
        if let Some(l) = self.location(location) {
            push(&l.reference_asset_ids);
        }
        out
    }
}