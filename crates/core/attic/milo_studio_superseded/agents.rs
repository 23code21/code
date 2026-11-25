// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — SPECIALIZED AGENTS
// ============================================================================
//
// Seven roles, one LLM, one strict output contract.
//
// WHY THESE ARE PROMPTS AND NOT SEVEN AUTONOMOUS LOOPS
// ----------------------------------------------------
// An "autonomous agent" that decides what to do next is exactly the thing
// that burns a credit budget while nobody is watching. So the Studio's
// agents are *stateless transformations*: the orchestrator decides the
// order, the agent produces a typed artefact from a bounded context, and
// the artefact is validated before it is stored. There is no agent that
// can decide to spend money, retry itself, or loop.
//
// The decision-making that does exist is structural — in `orchestrator.rs`
// — and therefore testable without a model.
//
// THE OUTPUT CONTRACT
// -------------------
// Every agent returns JSON, parsed strictly. A reply that is prose, that
// wraps JSON in a code fence, or that answers a different question is a
// PARSE FAILURE, reported as such. Scraping fields out of prose would
// accept a model reply that mentioned "16:9" while asking a question, and
// turn that into a render.
//
// The German UI means every agent speaks German. The JSON keys stay
// English: they are code, and code does not get translated.

use crate::milo_studio::bible::{Character, Location, ProductionBible};
use crate::milo_studio::domain::{
    CameraMove, CreativeBrief, Scene, ShotSize, ShotSpec, Stage, MAX_CANON_CHARS,
    MAX_SCENES_PER_PRODUCTION, MAX_SHOTS_PER_PRODUCTION, MAX_SHOTS_PER_SCENE,
};
use serde::Deserialize;

// ============================================================================
// LLM TRANSPORT
// ============================================================================

/// Why an agent did not produce a usable artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// The provider was unreachable or refused. Distinct from a bad reply
    /// because retrying the provider is reasonable; retrying a bad reply
    /// is usually not.
    Provider(String),
    /// The model answered, but the answer could not be read as the
    /// contract. Carries enough of the raw text to debug it.
    Unreadable(String),
    /// The answer parsed, but failed validation against the brief or the
    /// capability table.
    Rejected(Vec<String>),
}

impl AgentError {
    pub fn render(&self) -> String {
        match self {
            AgentError::Provider(m) => format!("Das Sprachmodell ist nicht erreichbar: {m}"),
            AgentError::Unreadable(m) => format!("Die Antwort war nicht lesbar: {m}"),
            AgentError::Rejected(v) => format!("Der Entwurf wurde abgelehnt: {}", v.join("; ")),
        }
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render())
    }
}

/// Run one agent turn and return its raw text.
///
/// Same transport the Video Studio's chat uses — Milo's ordinary
/// `llm::Provider`. A second, separately configured model for the same job
/// would be a second bill and a second set of credentials for no benefit.
pub async fn ask(
    provider: crate::llm::Provider,
    system: String,
    user: String,
    temperature: f32,
) -> Result<String, AgentError> {
    let messages = vec![
        crate::llm::Message {
            role: "system".into(),
            content: system,
            tool_calls: None,
            tool_call_id: None,
        },
        crate::llm::Message {
            role: "user".into(),
            content: user,
            tool_calls: None,
            tool_call_id: None,
        },
    ];

    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::llm::ChatChunk>(256);
    let worker = tokio::spawn(async move {
        // The result is discarded on purpose: a provider failure shows up
        // as an empty reply below, and the caller reports it as a provider
        // problem rather than inventing content.
        let _ = crate::llm::stream_chat_json_opts(
            provider,
            messages,
            Vec::new(),
            tx,
            crate::llm::StreamOptions {
                temperature,
                max_tokens: 8192,
                network_policy: None,
            },
        )
        .await;
    });

    let mut raw = String::new();
    while let Some(chunk) = rx.recv().await {
        raw.push_str(&chunk.delta);
        if chunk.done {
            break;
        }
    }
    drop(rx);
    let _ = worker.await;

    if raw.trim().is_empty() {
        return Err(AgentError::Provider(
            "Das Modell hat nichts zurückgegeben.".into(),
        ));
    }
    Ok(raw)
}

/// Extract the first complete JSON object from a model reply.
///
/// Tolerates a code fence and surrounding prose, but requires a real
/// balanced object. Returns the raw text when no object is present, so the
/// caller can quote it in the error.
pub fn extract_json(raw: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    let bytes: Vec<char> = trimmed.chars().collect();
    let start = bytes.iter().position(|c| *c == '{');
    let Some(start) = start else {
        return Err(AgentError::Unreadable(
            "die Antwort enthielt kein JSON-Objekt".into(),
        ));
    };

    // Walk with a depth counter so a `}` inside a string value does not
    // end the object early — a real failure mode for models that write
    // prose into a field.
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut end: Option<usize> = None;
    for (i, c) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if escaped {
                escaped = false;
            } else if *c == '\\' {
                escaped = true;
            } else if *c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }

    let end = end.ok_or_else(|| {
        AgentError::Unreadable("das JSON-Objekt war nicht abgeschlossen".into())
    })?;
    Ok(bytes[start..=end].iter().collect())
}

/// Ask for JSON and parse it into `T`.
///
/// The single entry point every agent uses. One place where "the model
/// replied with something that is not the contract" becomes an error.
pub async fn ask_json<T: for<'de> Deserialize<'de>>(
    provider: crate::llm::Provider,
    system: String,
    user: String,
    temperature: f32,
) -> Result<T, AgentError> {
    let raw = ask(provider, system, user, temperature).await?;
    let json = extract_json(&raw)?;
    serde_json::from_str(&json).map_err(|e| {
        AgentError::Unreadable(format!(
            "die JSON-Struktur passte nicht zum Vertrag: {e}. Antwort: {}",
            crate::milo_studio::domain::truncate_chars(&json, 200)
        ))
    })
}

// ============================================================================
// AGENT 1 — EXECUTIVE PRODUCER
// ============================================================================

/// What the Executive Producer decided.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ProductionPlan {
    /// Clarifying question, if the brief is genuinely ambiguous.
    /// `None` means "proceed" — never a question for its own sake.
    #[serde(default)]
    pub question: Option<String>,
    /// A one-sentence statement of what will be made.
    #[serde(default)]
    pub summary: String,
    /// Filled-in brief fields the user did not specify.
    #[serde(default)]
    pub genre: Option<String>,
    #[serde(default)]
    pub tone: Option<String>,
    #[serde(default)]
    pub visual_style: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    /// How many scenes the film will have.
    #[serde(default)]
    pub scene_count: u32,
    /// Rough total runtime, seconds.
    #[serde(default)]
    pub target_duration_secs: u32,
    /// What could go wrong. Shown to the user before they commit.
    #[serde(default)]
    pub risks: Vec<String>,
    /// Why the chosen scope fits the budget.
    #[serde(default)]
    pub scope_reasoning: String,
}

impl ProductionPlan {
    /// Reject plans that cannot be executed, before they cost anything.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.summary.trim().is_empty() {
            out.push("Der Produktionsplan hat keine Zusammenfassung.".into());
        }
        if self.scene_count == 0 {
            out.push("Der Produktionsplan hat keine Szenen.".into());
        } else if self.scene_count > MAX_SCENES_PER_PRODUCTION {
            out.push(format!(
                "{} Szenen sind mehr als die {} erlaubten.",
                self.scene_count, MAX_SCENES_PER_PRODUCTION
            ));
        }
        if self.target_duration_secs == 0 {
            out.push("Der Produktionsplan hat keine Zieldauer.".into());
        }
        // The cheapest possible runtime: one minimum-length shot per scene.
        let min_secs = self
            .scene_count
            .saturating_mul(crate::video_studio::capabilities::ModelCapabilities::seedance_2_5().min_duration_secs);
        if self.target_duration_secs < min_secs {
            out.push(format!(
                "{} Sekunden sind kürzer als {self.scene_count} Szenen mit je einem Minimal-Shot \
                 ({min_secs} s) erlauben.",
                self.target_duration_secs
            ));
        }
        out
    }

    /// Merge into the brief without overwriting what the user wrote.
    ///
    /// The user's own words always win: the agent fills gaps, it does not
    /// edit decisions.
    pub fn apply(&self, brief: &mut CreativeBrief) {
        if brief.logline.is_none() {
            brief.logline = crate::milo_studio::domain::clean_text(&self.summary, 400);
        }
        if brief.genre.is_none() {
            brief.genre = crate::milo_studio::domain::clean_text(self.genre.as_deref().unwrap_or(""), 120);
        }
        if brief.tone.is_none() {
            brief.tone = crate::milo_studio::domain::clean_text(self.tone.as_deref().unwrap_or(""), 200);
        }
        if brief.visual_style.is_none() {
            brief.visual_style =
                crate::milo_studio::domain::clean_text(self.visual_style.as_deref().unwrap_or(""), 300);
        }
        if brief.language.is_none() {
            brief.language =
                crate::milo_studio::domain::clean_text(self.language.as_deref().unwrap_or(""), 40);
        }
        if brief.target_duration_secs.is_none() && self.target_duration_secs > 0 {
            brief.target_duration_secs = Some(self.target_duration_secs);
        }
    }
}

const EP_SYSTEM: &str = "\
Du bist der Produzent eines autonomen Filmproduktionssystems. Du planst, du erstellst \
keine Bilder und du gibst kein Geld aus.

ANTWORTEFORMAT — ohne Ausnahme:
Ein einziges JSON-Objekt, kein Vorwort, kein Codeblock, keine Erklärung danach.

Felder:
  question          string|null   Eine einzige Rückfrage, NUR wenn die Aufgabe wirklich \
                                  blockierend unklar ist. null bedeutet: weitermachen.
  summary           string        Ein Satz: welcher Film entsteht.
  genre             string        z.B. \"Thriller\", \"Doku\", \"Sci-Fi-Kurzfilm\"
  tone              string        z.B. \"angespannt, kühl\"
  visual_style      string        z.B. \"35mm, gedämpfte Sättigung, viel Nachtlicht\"
  language          string        Sprache des Films, z.B. \"Deutsch\"
  scene_count       integer       Wie viele Szenen der Film haben soll.
  target_duration_secs integer    Gesamtlänge des Films in SEKUNDEN.
  risks             string[]      Was könnte schiefgehen. Konkret, nicht höflich.
  scope_reasoning   string        Warum dieser Umfang zum Budget passt.

REGELN:
- Frage nur, wenn ohne die Antwort keine einzige sinnvolle Szene gebaut werden kann.
  Besser ist question: null und eine Annahme, die in scope_reasoning benannt wird.
- scene_count ist die Zahl der SZENEN, nicht der Shots.
- Der Film ist aus generierten Clips zusammengesetzt. Jede Szene braucht mindestens
  einen Shot. Plane die Gesamtdauer als Summe realer Clip-Längen, nicht als Wunsch.
- Sei konkret. \"Spannung\" ist keine Haltung; \"ein Mann merkt, dass die Tür hinter ihm
  zufällt\" ist eine.";

/// The Executive Producer's turn.
pub async fn executive_producer(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    ceiling_label: &str,
) -> Result<ProductionPlan, AgentError> {
    let user = format!(
        "FOLGENDE IDEE:\n{}\n\nKostenlimit für die gesamte Produktion: {ceiling_label}.\n\
         Plane innerhalb dieses Limits. Wenn die Idee es überschreitet, kürze den Umfang \
         und sage warum.\n\nErstelle jetzt den Produktionsplan als JSON.",
        brief.render()
    );
    ask_json(provider, EP_SYSTEM.to_string(), user, 0.4).await
}

// ============================================================================
// AGENT 2 — DIRECTOR AND STORY
// ============================================================================

/// The Director's screenplay output.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct Screenplay {
    pub logline: String,
    pub synopsis: String,
    /// Scene headings and their content, in order.
    pub scenes: Vec<ScriptScene>,
    /// Figures the story needs, to seed the bible.
    pub characters: Vec<ScriptCharacter>,
    /// Locations the story needs.
    pub locations: Vec<ScriptLocation>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct ScriptScene {
    /// 1-based.
    pub ordinal: u32,
    /// "INT. ABSTURZWÜSTE — NACHT"
    pub heading: String,
    /// What happens, in prose.
    pub summary: String,
    /// What this scene must achieve for the story.
    pub intent: String,
    /// Scene ordinals this one directly follows.
    pub continues_from: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct ScriptCharacter {
    pub name: String,
    pub role: String,
    pub appearance: String,
    pub face: String,
    pub wardrobe: String,
    pub props: String,
    pub performance: String,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct ScriptLocation {
    pub name: String,
    pub kind: String,
    pub detail: String,
    pub layout: String,
    pub ambience: String,
}

impl Screenplay {
    pub fn validate(&self, brief: &CreativeBrief) -> Vec<String> {
        let mut out = Vec::new();
        if self.logline.trim().is_empty() {
            out.push("Das Drehbuch hat keine Logline.".into());
        }
        if self.scenes.is_empty() {
            out.push("Das Drehbuch hat keine Szenen.".into());
        }
        if self.scenes.len() as u32 > MAX_SCENES_PER_PRODUCTION {
            out.push(format!(
                "{} Szenen überschreiten das Limit von {MAX_SCENES_PER_PRODUCTION}.",
                self.scenes.len()
            ));
        }
        // Scene ordinals must be a permutation of 1..n. A duplicate means
        // the shot list will collide and two scenes will overwrite one
        // another in storage.
        let mut seen: Vec<u32> = self.scenes.iter().map(|s| s.ordinal).collect();
        seen.sort_unstable();
        for (i, o) in seen.iter().enumerate() {
            if *o != (i as u32) + 1 {
                out.push(format!(
                    "Die Szenennummerierung ist lückenhaft (gefunden {o} statt {}).",
                    i as u32 + 1
                ));
                break;
            }
        }
        for s in &self.scenes {
            if s.heading.trim().is_empty() {
                out.push(format!("Szene {} hat keine Überschrift.", s.ordinal));
            }
            if s.intent.trim().is_empty() {
                out.push(format!("Szene {} hat kein Ziel.", s.ordinal));
            }
        }
        // Narrative check against the brief: the user's own words must
        // survive into the story. A screenplay that ignores the brief is
        // rejected before any money moves.
        if let Some(logline) = brief.logline.as_ref().filter(|l| !l.trim().is_empty()) {
            let a = key_words(logline);
            let b = key_words(&self.logline);
            if !a.is_empty() && !b.is_empty() {
                let shared = a.iter().filter(|w| b.contains(w)).count();
                if shared * 3 < a.len().min(b.len()) {
                    out.push(format!(
                        "Die Logline des Drehbuchs stimmt kaum mit der Vorgabe überein \
                         ({shared} von {} Schlüsselwörtern).",
                        a.len()
                    ));
                }
            }
        }
        out
    }

    /// Render the screenplay as the text a human reads.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("LOGLINE\n{}\n\n", self.logline));
        if !self.synopsis.is_empty() {
            out.push_str(&format!("SYNOPSE\n{}\n\n", self.synopsis));
        }
        for s in &self.scenes {
            out.push_str(&format!("{}\n", if s.heading.is_empty() {
                format!("SZENE {}", s.ordinal)
            } else {
                s.heading.clone()
            }));
            if !s.intent.is_empty() {
                out.push_str(&format!("Ziel: {}\n", s.intent));
            }
            if !s.continues_from.is_empty() {
                out.push_str(&format!("Setzt fort: {:?}\n", s.continues_from));
            }
            out.push_str(&format!("{}\n\n", s.summary));
        }
        out
    }

    /// Seed a bible from the screenplay. Does not touch the version —
    /// the caller decides when the document is committed.
    pub fn seed_bible(&self, brief: &CreativeBrief) -> ProductionBible {
        let mut bible = ProductionBible::new();
        bible.logline = crate::milo_studio::domain::clean_text(&self.logline, MAX_CANON_CHARS)
            .unwrap_or_else(|| brief.logline.clone().unwrap_or_default());
        bible.synopsis = crate::milo_studio::domain::clean_text(&self.synopsis, MAX_CANON_CHARS)
            .unwrap_or_default();
        for c in &self.characters {
            if let Some(name) = crate::milo_studio::domain::clean_text(&c.name, 80) {
                // `upsert_character` bumps the version; the bible is still
                // local here, so the caller reads `version` after.
                bible.upsert_character(Character {
                    name,
                    role: crate::milo_studio::domain::clean_text(&c.role, 120).unwrap_or_default(),
                    appearance: crate::milo_studio::domain::clean_text(&c.appearance, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    face: crate::milo_studio::domain::clean_text(&c.face, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    wardrobe: crate::milo_studio::domain::clean_text(&c.wardrobe, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    props: crate::milo_studio::domain::clean_text(&c.props, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    performance: crate::milo_studio::domain::clean_text(&c.performance, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    reference_asset_ids: Vec::new(),
                });
            }
        }
        for l in &self.locations {
            if let Some(name) = crate::milo_studio::domain::clean_text(&l.name, 80) {
                bible.upsert_location(Location {
                    name,
                    kind: crate::milo_studio::domain::clean_text(&l.kind, 200).unwrap_or_default(),
                    detail: crate::milo_studio::domain::clean_text(&l.detail, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    layout: crate::milo_studio::domain::clean_text(&l.layout, MAX_CANON_CHARS)
                        .unwrap_or_default(),
                    ambience: crate::milo_studio::domain::clean_text(&l.ambience, 200)
                        .unwrap_or_default(),
                    reference_asset_ids: Vec::new(),
                });
            }
        }
        if let Some(style) = brief.visual_style.as_ref().filter(|s| !s.trim().is_empty()) {
            bible.style.visual = style.clone();
        }
        bible.prohibitions = brief.prohibitions.clone();
        bible
    }
}

/// Lower-cased words of six or more characters — a crude but stable
/// overlap measure for "did the story drift from the brief".
fn key_words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 6)
        .map(|w| w.to_string())
        .collect()
}

const DIRECTOR_SYSTEM: &str = "\
Du bist Regisseur und Drehbuchautor eines autonomen Filmproduktionssystems.

ANTWORTEFORMAT — ohne Ausnahme:
Ein einziges JSON-Objekt, kein Vorwort, kein Codeblock.

Felder:
  logline    string   Ein Satz. Wer will was, was steht im Weg, was passiert.
  synopsis   string   Drei bis fünf Sätze. Der ganze Film in Klartext.
  scenes     object[] Jede Szene:
                ordinal        integer      fortlaufend ab 1, ohne Lücke
                heading        string       \"INT. ORT — TAGESZEIT\"
                summary        string       Was passiert, in Sätzen.
                intent         string       Was diese Szene für den Film bewirkt.
                continues_from integer[]    Szenen, die sie direkt fortsetzt.
  characters object[]  Jede Figur:
                name, role, appearance, face, wardrobe, props, performance
  locations  object[]  Jeder Ort:
                name, kind, detail, layout, ambience

REGELN:
- Die Zahlen scene_count und target_duration_secs aus dem Plan sind verbindlich.
  Schreibe exakt so viele Szenen, wie geplant wurden.
- appearance und wardrobe sind SICHTBAR beschrieben, weil ein Videomodell nur
  das rendern kann, was man ihm sagt. \"Unheimlich\" ist kein Aussehen.
  \"Schmale Frau, Ende dreißig, eingefallene Wangen, kurze graue Haare\" ist eins.
- Jede Figur, die in einer Szene auftaucht, steht in characters.
- Szenen, die am selben Ort spielen, teilen denselben Location-Namen.
- Das Drehbuch muss die Logline der Vorgabe einhalten. Du entwickelst sie aus,
  du erfindest einen anderen Film.";

/// The Director's turn.
pub async fn director(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    plan: &ProductionPlan,
) -> Result<Screenplay, AgentError> {
    let user = format!(
        "PRODUKTIONSPLAN:\n  Zusammenfassung: {}\n  Szenen: {}\n  Zieldauer: {} s\n  \
         Risiken: {}\n\nVORGABE:\n{}\n\nSchreibe das Drehbuch als JSON.",
        plan.summary,
        plan.scene_count,
        plan.target_duration_secs,
        if plan.risks.is_empty() { "keine".into() } else { plan.risks.join("; ") },
        brief.render()
    );
    ask_json(provider, DIRECTOR_SYSTEM.to_string(), user, 0.6).await
}

// ============================================================================
// AGENT 3 — CINEMATOGRAPHY AND STORYBOARD
// ============================================================================

/// One shot as the cinematography agent designed it.
///
/// A separate type from [`ShotSpec`] because this is untrusted input from
/// a model: it carries the agent's own strings plus loose enums, and is
/// validated and converted before it is ever stored as a spec.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ShotProposal {
    /// Which script scene this belongs to, 1-based.
    pub scene: u32,
    pub purpose: String,
    pub duration_secs: u32,
    pub subject: String,
    pub action: String,
    pub environment: String,
    #[serde(default)]
    pub framing: String,
    #[serde(default)]
    pub camera_move: String,
    #[serde(default)]
    pub lens: String,
    pub lighting: String,
    #[serde(default)]
    pub composition: String,
    #[serde(default)]
    pub style: String,
    #[serde(default)]
    pub dialogue: String,
    #[serde(default)]
    pub audio_intent: String,
    #[serde(default)]
    pub continuity: Vec<String>,
    #[serde(default)]
    pub negative: Vec<String>,
    #[serde(default)]
    pub start_state: String,
    #[serde(default)]
    pub end_state: String,
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub generate_audio: Option<bool>,
}

/// Convert untrusted proposals into trusted specs.
///
/// Every enum is parsed against the real variant list, every duration
/// clamped to the provider's table, and every string cleaned. A model that
/// invents `framing: "fisheye_dreamscape"` gets `ShotSize::Medium` — not
/// an error, because the rest of the shot is usually still useful, and not
/// a silent pass-through, because the compiler would otherwise have no idea
/// what to render.
pub fn to_specs(
    proposals: &[ShotProposal],
    bible: &ProductionBible,
    caps: &crate::video_studio::capabilities::ModelCapabilities,
    want_audio: bool,
) -> (Vec<(u32, u32, ShotSpec)>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();

    // Per-scene ordinal counter, so the same scene number can appear in
    // several agent batches.
    let mut per_scene: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();

    for p in proposals {
        let ordinal = per_scene.entry(p.scene).or_insert(0);
        *ordinal += 1;
        if *ordinal > MAX_SHOTS_PER_SCENE {
            notes.push(format!(
                "Szene {} hätte mehr als {MAX_SHOTS_PER_SCENE} Shots; der Rest wurde verworfen.",
                p.scene
            ));
            break;
        }

        let framing = match ShotSize::parse(&p.framing) {
            Some(f) => f,
            None => {
                if !p.framing.trim().is_empty() {
                    notes.push(format!(
                        "Unbekanntes Framing '{}' in Szene {} — auf 'medium' gesetzt.",
                        p.framing, p.scene
                    ));
                }
                ShotSize::Medium
            }
        };
        let camera = match CameraMove::parse(&p.camera_move) {
            Some(c) => c,
            None => {
                if !p.camera_move.trim().is_empty() {
                    notes.push(format!(
                        "Unbekannte Kamerabewegung '{}' in Szene {} — auf 'static' gesetzt.",
                        p.camera_move, p.scene
                    ));
                }
                CameraMove::Static
            }
        };

        let mut spec = ShotSpec {
            purpose: clean(&p.purpose, 400),
            duration_secs: p
                .duration_secs
                .clamp(caps.min_duration_secs, caps.max_duration_secs),
            subject: clean(&p.subject, 600),
            action: clean(&p.action, 800),
            environment: clean(&p.environment, 600),
            framing,
            camera_move: camera,
            lens: clean(&p.lens, 200),
            lighting: clean(&p.lighting, 400),
            composition: clean(&p.composition, 300),
            style: if p.style.trim().is_empty() {
                bible.style.visual.clone()
            } else {
                clean(&p.style, 300)
            },
            dialogue: clean(&p.dialogue, 300),
            audio_intent: clean(&p.audio_intent, 300),
            continuity: p
                .continuity
                .iter()
                .filter_map(|c| clean(c, 200))
                .take(crate::milo_studio::domain::MAX_SHOT_CONTINUITY)
                .collect(),
            negative: p
                .negative
                .iter()
                .filter_map(|c| clean(c, 200))
                .take(crate::milo_studio::domain::MAX_SHOT_NEGATIVES)
                .collect(),
            start_state: clean(&p.start_state, 200),
            end_state: clean(&p.end_state, 200),
            acceptance: p
                .acceptance
                .iter()
                .filter_map(|c| clean(c, 200))
                .take(crate::milo_studio::domain::MAX_SHOT_ACCEPTANCE)
                .collect(),
            generate_audio: want_audio
                && caps.supports_generate_audio
                && p.generate_audio.unwrap_or(true),
            bible_version: bible.version,
        };

        // Scene style inherits from the bible when the agent left it out.
        if spec.style.trim().is_empty() && !bible.style.visual.trim().is_empty() {
            spec.style = bible.style.visual.clone();
        }

        out.push((p.scene, *ordinal, spec));
    }

    if out.len() as u32 > MAX_SHOTS_PER_PRODUCTION {
        notes.push(format!(
            "Die Shotliste wurde von {} auf {MAX_SHOTS_PER_PRODUCTION} gekürzt.",
            out.len()
        ));
        out.truncate(MAX_SHOTS_PER_PRODUCTION as usize);
    }

    (out, notes)
}

fn clean(s: &str, max: usize) -> String {
    crate::milo_studio::domain::clean_text(s, max).unwrap_or_default()
}

/// Like [`clean`] but keeps "absent" distinguishable from "empty".
fn opt_clean(s: &str, max: usize) -> Option<String> {
    crate::milo_studio::domain::clean_text(s, max)
}

const CINE_SYSTEM: &str = "\
Du bist Kameramann und Storyboard Artist eines autonomen Filmproduktionssystems. Du \
zerlegst Szenen in einzelne Shots, die ein Text-zu-Video-Modell tatsächlich rendern kann.

ANTWORTEFORMAT — ohne Ausnahme:
Ein einziges JSON-Objekt mit dem Feld shots. Kein Vorwort, kein Codeblock.

Jeder Shot:
  scene          integer  Nummer der Szene aus dem Drehbuch
  purpose        string   Warum dieser Shot existiert. Ein Satz.
  duration_secs  integer  4 bis 30. So lang wie die Handlung wirklich braucht.
  subject        string   Was man sieht. Sichtbar beschrieben.
  action         string   Was passiert. Konkret, nicht \"spannungsvoll\".
  environment    string   Wo. Name des Ortes aus der Produktionsbibel, wo möglich.
  framing        string   extreme_wide | wide | full | medium_wide | medium | \
                          medium_close | close_up | extreme_close_up | \
                          over_the_shoulder | point_of_view | two_shot | insert
  camera_move    string   static | pan | tilt | dolly | push_in | pull_out | truck | \
                          track | crane | handheld | steadicam | zoom | orbit
  lens           string   Objektivcharakter, z.B. \"35mm, flache Schärfentiefe\"
  lighting       string   Lichtsituation, konkret
  composition    string   Bildaufbau
  style          string   Bildsprache. Nur wenn die Bibel sie nicht schon festlegt.
  dialogue       string   Gesprochener Satz, oder leerer String
  audio_intent   string   Was der Ton transportiert
  continuity     string[] Fakten, die in diesem Shot unverändert gelten müssen
  negative       string[] Was nicht auftauchen darf
  start_state    string   Wie das Bild beginnt
  end_state      string   Wie das Bild endet
  acceptance     string[] Konkrete Abnahmekriterien, z.B. \"die Tür ist offen\"
  generate_audio boolean  true, wenn der Shot Ton braucht

REGELN:
- Ein Shot ist eine EINZIGNE unveränderliche Kameraeinstellung. Wenn sich die
  Einstellung ändert, ist es ein neuer Shot.
- Szenen, die einander direkt folgen, müssen anschlussfähig sein: der end_state
  des einen Shot ist der start_state des nächsten.
- Setze die Zahlen aus der Produktionsbibel wörtlich in continuity, wenn sie
  für diesen Shot gelten. Dann werden sie geprüft.
- Die Gesamtdauer aller Shots einer Szene soll zur geplanten Szenenlänge passen.";

/// The cinematography turn: shot list for a subset of scenes.
pub async fn cinematography(
    provider: crate::llm::Provider,
    bible: &ProductionBible,
    screenplay: &Screenplay,
    scenes: &[u32],
    min_shot_secs: u32,
    max_shot_secs: u32,
    existing_total: u32,
) -> Result<Vec<ShotProposal>, AgentError> {
    let script: String = screenplay
        .scenes
        .iter()
        .filter(|s| scenes.contains(&s.ordinal))
        .map(|s| format!("SZENE {} — {}\nZiel: {}\n{}\n", s.ordinal, s.heading, s.intent, s.summary))
        .collect::<Vec<_>>()
        .join("\n");

    let user = format!(
        "PRODUKTIONSBIBEL:\n{}\n\nDREHBUCH:\n{script}\n\nAUFGABE:\n\
         Zerlege die oben genannten Szenen in Shots.\n\
         Jeder Shot dauert zwischen {min_shot_secs} und {max_shot_secs} Sekunden.\n\
         Bisher geplant: {existing_total} Shots.\n\nErstelle die Shotliste als JSON.",
        bible.render_full()
    );
    let value: ShotsEnvelope = ask_json(provider, CINE_SYSTEM.to_string(), user, 0.5).await?;
    Ok(value.shots)
}

#[derive(Debug, Deserialize)]
struct ShotsEnvelope {
    #[serde(default)]
    shots: Vec<ShotProposal>,
}

// ============================================================================
// AGENT 4 — CHARACTER AND CONTINUITY
// ============================================================================

/// The Continuity agent's refinement of the bible.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct BibleRefinement {
    #[serde(default)]
    pub logline: String,
    #[serde(default)]
    pub synopsis: String,
    #[serde(default)]
    pub characters: Vec<ScriptCharacter>,
    #[serde(default)]
    pub locations: Vec<ScriptLocation>,
    pub style: StyleSheet,
    #[serde(default)]
    pub facts: Vec<FactProposal>,
    /// Contradictions found in the current plan, with the fix.
    #[serde(default)]
    pub conflicts: Vec<ConflictProposal>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct StyleSheet {
    #[serde(default)]
    pub visual: String,
    #[serde(default)]
    pub lighting_principles: String,
    #[serde(default)]
    pub palette: String,
    #[serde(default)]
    pub lens_language: String,
    #[serde(default)]
    pub camera_language: String,
    #[serde(default)]
    pub music_direction: String,
    #[serde(default)]
    pub sound_direction: String,
    #[serde(default)]
    pub forbidden_aesthetics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct FactProposal {
    pub statement: String,
    #[serde(default)]
    pub scene_scope: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct ConflictProposal {
    /// 1-based scene ordinal.
    pub scene: u32,
    pub problem: String,
    pub fix: String,
}

impl BibleRefinement {
    /// Merge into an existing bible, preserving user-owned fields.
    ///
    /// `prohibitions` and every `reference_asset_ids` belong to the user:
    /// the agent may read them, never overwrite them.
    pub fn apply(&self, bible: &mut ProductionBible) {
        if let Some(l) = opt_clean(&self.logline, MAX_CANON_CHARS) {
            if bible.logline.trim().is_empty() {
                bible.logline = l;
            }
        }
        if let Some(s) = opt_clean(&self.synopsis, MAX_CANON_CHARS) {
            if bible.synopsis.trim().is_empty() {
                bible.synopsis = s;
            }
        }
        for c in &self.characters {
            if let Some(name) = clean(&c.name, 80) {
                bible.upsert_character(Character {
                    name,
                    role: clean(&c.role, 120).unwrap_or_default(),
                    appearance: clean(&c.appearance, MAX_CANON_CHARS).unwrap_or_default(),
                    face: clean(&c.face, MAX_CANON_CHARS).unwrap_or_default(),
                    wardrobe: clean(&c.wardrobe, MAX_CANON_CHARS).unwrap_or_default(),
                    props: clean(&c.props, MAX_CANON_CHARS).unwrap_or_default(),
                    performance: clean(&c.performance, MAX_CANON_CHARS).unwrap_or_default(),
                    reference_asset_ids: Vec::new(),
                });
            }
        }
        for l in &self.locations {
            if let Some(name) = clean(&l.name, 80) {
                bible.upsert_location(Location {
                    name,
                    kind: clean(&l.kind, 200).unwrap_or_default(),
                    detail: clean(&l.detail, MAX_CANON_CHARS).unwrap_or_default(),
                    layout: clean(&l.layout, MAX_CANON_CHARS).unwrap_or_default(),
                    ambience: clean(&l.ambience, 200).unwrap_or_default(),
                    reference_asset_ids: Vec::new(),
                });
            }
        }
        // Style: fill gaps only.
        let s = &self.style;
        if bible.style.visual.trim().is_empty() {
            bible.style.visual = clean(&s.visual, 400).unwrap_or_default();
        }
        if bible.style.lighting_principles.trim().is_empty() {
            bible.style.lighting_principles = clean(&s.lighting_principles, 400).unwrap_or_default();
        }
        if bible.style.palette.trim().is_empty() {
            bible.style.palette = clean(&s.palette, 300).unwrap_or_default();
        }
        if bible.style.lens_language.trim().is_empty() {
            bible.style.lens_language = clean(&s.lens_language, 300).unwrap_or_default();
        }
        if bible.style.camera_language.trim().is_empty() {
            bible.style.camera_language = clean(&s.camera_language, 300).unwrap_or_default();
        }
        if bible.style.music_direction.trim().is_empty() {
            bible.style.music_direction = clean(&s.music_direction, 300).unwrap_or_default();
        }
        if bible.style.sound_direction.trim().is_empty() {
            bible.style.sound_direction = clean(&s.sound_direction, 300).unwrap_or_default();
        }
        for f in &s.forbidden_aesthetics {
            if let Some(v) = clean(f, 120) {
                if !bible.style.forbidden_aesthetics.contains(&v) {
                    bible.style.forbidden_aesthetics.push(v);
                }
            }
        }
        for f in &self.facts {
            if let Some(v) = clean(&f.statement, MAX_CANON_CHARS) {
                bible.add_fact(&v, f.scene_scope.clone());
            }
        }
    }
}

const CONTINUITY_SYSTEM: &str = "\
Du bist Continuity Supervisor eines autonomen Filmproduktionssystems. Deine einzige \
Aufgabe ist, dass Figuren, Orte und Fakten über den ganzen Film hinweg GLEICH aussehen.

ANTWORTEFORMAT — ohne Ausnahme:
Ein einziges JSON-Objekt, kein Vorwort, kein Codeblock.

Felder:
  logline, synopsis   string
  characters           object[] name, role, appearance, face, wardrobe, props, performance
  locations            object[] name, kind, detail, layout, ambience
  style                object   visual, lighting_principles, palette, lens_language, \
                               camera_language, music_direction, sound_direction, \
                               forbidden_aesthetics (string[])
  facts                object[] statement, scene_scope (integer[])
  conflicts            object[] scene (integer), problem, fix

REGELN:
- Beschreibe nur, was eine Kamera sehen kann. Kein Seelenleben, keine Absicht.
- wardrobe ist die wichtigste Angabe. Ein Modell kennt keine Continuity —
  beschreibt man die Kleidung nicht, ändert sie sich in jedem Shot.
- Ein Fakt ist ein Satz, der in mindestens zwei Shots sichtbar gilt.
  scene_scope leer = gilt für den ganzen Film.
- conflicts benennt echte Widersprüche im gelieferten Plan, nicht
  Empfehlungen zur Verbesserung.
- Du überschreibst nichts, was der Nutzer festgelegt hat. Du füllst Lücken.";

/// The Continuity agent's turn.
pub async fn continuity(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    screenplay: &Screenplay,
    shot_digest: &str,
) -> Result<BibleRefinement, AgentError> {
    let user = format!(
        "VORGABE:\n{}\n\nDREHBUCH:\n{}\n\nVORLÄUFIGE SHOTS (Auszug):\n{shot_digest}\n\n\
         Erstelle die verbindliche Produktionsbibel und benenne Widersprüche als JSON.",
        brief.render(),
        screenplay.render()
    );
    ask_json(provider, CONTINUITY_SYSTEM.to_string(), user, 0.3).await
}

// ============================================================================
// AGENT 6 — EDITING AND AUDIO
// ============================================================================

/// The editor's decision about pacing and transitions.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct EditPlan {
    /// For each shot id, how many seconds it occupies in the final cut.
    #[serde(default)]
    pub durations: Vec<ShotDuration>,
    /// Transitions between consecutive shots.
    #[serde(default)]
    pub transitions: Vec<Transition>,
    /// Title cards to place, with the shot they sit over.
    #[serde(default)]
    pub titles: Vec<TitleCard>,
    #[serde(default)]
    pub music_intent: String,
    #[serde(default)]
    pub ambience_intent: String,
    /// What the assembled sequence is still missing.
    #[serde(default)]
    pub gaps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ShotDuration {
    pub shot_id: i64,
    pub seconds: f32,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Transition {
    /// The shot the transition sits in front of.
    pub into_shot_id: i64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub seconds: f32,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TitleCard {
    pub text: String,
    #[serde(default)]
    pub over_shot_id: Option<i64>,
    #[serde(default)]
    pub seconds: f32,
}

const EDITOR_SYSTEM: &str = "\
Du bist Cutter und Sounddesigner eines autonomen Filmproduktionssystems.

ANTWORTEFORMAT — ohne Ausnahme:
Ein einziges JSON-Objekt, kein Vorwort, kein Codeblock.

Felder:
  durations   object[] shot_id (integer, die ID aus der Shotliste), seconds (number)
  transitions object[] into_shot_id (integer), kind (string: cut|fade| dissolve), \
                         seconds (number, 0 für harten Schnitt)
  titles      object[] text, over_shot_id (integer oder null), seconds (number)
  music_intent  string
  ambience_intent string
  gaps           string[] Was dem fertigen Film noch fehlt.

REGELN:
- durations bezieht sich auf die tatsächlich gerenderte Länge der Clips. Der
  tatsächliche Wert steht in actual_secs; du darfst nicht kürzen, was kürzer ist
  als dein Wunsch, und nicht dehnen, was länger ist.
- Eine Szene, die atmen muss, bekommt mehr. Eine, die hetzt, weniger.
- kinds sind: cut, fade, dissolve. Nichts anderes.
- gaps ist ehrlich. Wenn der Ton fehlt, schreib es hin, statt es zu erfinden.";

/// The editor's turn.
pub async fn editor(
    provider: crate::llm::Provider,
    bible: &ProductionBible,
    scenes: &[Scene],
) -> Result<EditPlan, AgentError> {
    let shot_lines: Vec<String> = scenes
        .iter()
        .flat_map(|s| s.shots.iter())
        .map(|s| {
            format!(
                "  shot_id {} (Szene {}, Shot {}): {} s gerendert",
                s.id, s.scene_id, s.ordinal, s.spec.duration_secs
            )
        })
        .collect();

    let user = format!(
        "BIBEL:\n{}\n\nFREIGEGEBENE CLIPS:\n{}\n\nErstelle den Schnittplan als JSON.",
        bible.render_full(),
        shot_lines.join("\n")
    );
    ask_json(provider, EDITOR_SYSTEM.to_string(), user, 0.3).await
}

// ============================================================================
// AGENT 7 — QUALITY ASSURANCE
// ============================================================================

/// The QA agent's opinion of one render.
///
/// Labelled subjective on purpose. It is shown next to the objective checks
/// and never acted on without a human, because a language model's read of
/// an image it did not actually see is not evidence.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct QaOpinion {
    #[serde(default)]
    pub adheres_to_brief: Option<bool>,
    #[serde(default)]
    pub continuity_ok: Option<bool>,
    #[serde(default)]
    pub composition_ok: Option<bool>,
    #[serde(default)]
    pub observations: String,
    #[serde(default)]
    pub problems: Vec<String>,
    #[serde(default)]
    pub revision_hint: String,
    /// Confidence the model claims, 0–1.
    #[serde(default)]
    pub confidence: Option<f32>,
}

const QA_SYSTEM: &str = "\
Du bist Qualitätsprüfer eines autonomen Filmproduktionssystems.

WICHTIG — Grenze deiner Wahrnehmung:
Du siehst das Video NICHT. Du bekommst den Auftrag, die technischen Daten des \
Clips und die Spezifikation. Du kannst AUSSAGEKRÄFTIG prüfen, ob Daten zur \
Spezifikation passen (Länge, hatte Audio, wurde geliefert) und ob die \
Spezifikation in sich stimmig ist. Du kannst NICHT beurteilen, ob das Bild gut \
aussieht, ob eine Figur ähnlich aussieht oder ob die Kameraführung stimmt.

ANTWORTEFORMAT — ohne Ausweise, kein Codeblock. Ein JSON-Objekt:
  adheres_to_brief  boolean|null
  continuity_ok      boolean|null
  composition_ok     boolean|null   setze null, wenn du es nicht beurteilen kannst
  observations       string         Was du tatsächlich aus den Daten ableiten kannst
  problems           string[]       Konkrete, messbare Probleme
  revision_hint      string         Was geändert werden muss, damit es besser wird
  confidence         number|null    0.0 bis 1.0

REGELN:
- Setze ein Feld auf null, wenn du es nicht begründen kannst. Ein erfundenes \
  \"ja, sieht gut aus\" ist schlimmer als null.
- observations muss sich auf die gelieferten Daten beziehen.
- problems nur, wenn sie in den Daten nachweisbar sind.";

/// The QA agent's turn.
pub async fn quality(
    provider: crate::llm::Provider,
    spec: &ShotSpec,
    technical: &str,
) -> Result<QaOpinion, AgentError> {
    let user = format!(
        "SHOT-SPEZIFIKATION:\n  Zweck: {}\n  Motiv: {}\n  Handlung: {}\n  Umgebung: {}\n  \
         Framing: {} | Kamera: {}\n  Dauer: {} s | Audio: {}\n  \
         Abnahmekriterien: {}\n\nTECHNISCHE DATEN DES CLIPS:\n{technical}\n\n\
         Prüfe. Antworte als JSON.",
        spec.purpose,
        spec.subject,
        spec.action,
        spec.environment,
        spec.framing.as_str(),
        spec.camera_move.as_str(),
        spec.duration_secs,
        if spec.generate_audio { "ja" } else { "nein" },
        if spec.acceptance.is_empty() {
            "keine angegeben".into()
        } else {
            spec.acceptance.join("; ")
        }
    );
    ask_json(provider, QA_SYSTEM.to_string(), user, 0.1).await
}

// ============================================================================
// STAGE NAMES FOR TELEMETRY
// ============================================================================

/// Stable stage identifiers for the event log.
pub fn stage_key(stage: Stage) -> &'static str {
    stage.as_str()
}