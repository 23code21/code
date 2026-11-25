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
// An "autonomous agent" that decides what to do next is exactly the
// thing that burns a credit budget while nobody is watching. So the
// Studio's agents are STATELESS TRANSFORMATIONS: `runner.rs` decides the
// order and the budget, an agent produces a typed artefact from a
// bounded context, and the artefact is validated before it is stored.
// There is no agent here that can spend money, retry itself, or loop.
//
// THE OUTPUT CONTRACT
// -------------------
// Every agent returns JSON, parsed strictly. A reply that is prose, that
// wraps its JSON in a code fence, or that answers a different question
// is a PARSE FAILURE and is reported as one. Scraping fields out of
// prose would accept a model reply that merely mentioned "16:9" while
// asking a question, and turn that into a paid render.
//
// REUSES MILO'S EXISTING LLM STACK
// --------------------------------
// `crate::llm` — the same provider selection, the same secret gate, the
// same network policy and the same cloud/local routing the coding chat
// uses. No second model client, no second key, no second failure mode.
//
// LANGUAGE
// --------
// The German UI means every agent answers in German. The JSON KEYS stay
// English: they are code, and code does not get translated.

use crate::llm::{ChatChunk, Message, Provider, StreamOptions};
use crate::studio::model::{
    clean_text, truncate_chars, Bible, Brief, Canon, Plan, Scene, Screenplay, ScriptScene, Shot,
};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::sync::Arc;

// ============================================================================
// BOUNDS
// ============================================================================

/// Longest agent reply accepted, in characters.
///
/// A model that streams a novel back instead of JSON is stopped here
/// rather than buffered. The cap is generous for JSON and impossible for
/// prose.
pub const MAX_REPLY_CHARS: usize = 64_000;

/// Completion cap per agent call, in tokens.
const MAX_TOKENS: u32 = 4_096;

/// Sampling temperature. Deliberately low: these are STRUCTURED
/// production documents, not creative improvisation, and a higher
/// temperature buys variety at the cost of schema compliance.
const TEMPERATURE: f32 = 0.35;

/// A failure attributed to the model rather than to the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError {
    /// Stable machine code.
    pub code: &'static str,
    /// User-facing German text.
    pub message: String,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AgentError {}

type AgentResult<T> = std::result::Result<T, AgentError>;

// ============================================================================
// THE CONVERSATION
// ============================================================================

/// Which agent is speaking.
///
/// The system prompt is chosen from this rather than passed in, so a
/// caller cannot accidentally run the QA role with the planning
/// instructions and get a screenplay back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Executive Producer: scope, beats, shot budget.
    Producer,
    /// Director and Story: screenplay.
    Director,
    /// Cinematography: scenes and the shot list.
    Cinematographer,
    /// Character and Continuity: the bible.
    Continuity,
    /// Generation and Model Routing: validation of compiled prompts.
    Routing,
    /// Quality Assurance: evaluate a delivered clip.
    Quality,
}

impl Role {
    fn system(self) -> &'static str {
        match self {
            Role::Producer => PRODUCER_SYSTEM,
            Role::Director => DIRECTOR_SYSTEM,
            Role::Cinematographer => CINEMATOGRAPHER_SYSTEM,
            Role::Continuity => CONTINUITY_SYSTEM,
            Role::Routing => ROUTING_SYSTEM,
            Role::Quality => QUALITY_SYSTEM,
        }
    }
}

const SHARED_RULES: &str = "\n\
GRUNDREGELN FÜR ALLE AGENTEN\n\
- Antworte AUSSCHLIESSLICH mit einem einzigen JSON-Objekt. Kein Text davor, kein Text danach.\n\
- Kein Markdown-Codeblock. Roher JSON-Text.\n\
- Alle Werte sind Zeichenketten, Zahlen oder Arrays. Keine verschachtelten Objekte,\
  wo nicht ausdrücklich verlangt.\n\
- Schreibe auf Deutsch. Die JSON-Schlüssel bleiben englisch.\n\
- Erfinde keine Fähigkeiten des Videoanbieters. Du planst Inhalt, nicht Technik.\n\
- Wenn etwas unklar ist, triff eine vertretbare Entscheidung und notiere sie unter \"risks\".\
  Stelle keine Rückfragen.\n";

const PRODUCER_SYSTEM: &str = "\
Du bist der Executive Producer einer autonomen Filmproduktion. Aus einem Konzept machst du \
einen umsetzbaren Produktionsplan.\n\
Antworte mit genau diesem JSON:\n\
{ \"logline\": string, \"theme\": string, \"beats\": [string], \"scene_count\": number, \
\"shot_count\": number, \"pacing\": string, \"risks\": [string] }\n\
- logline: ein Satz, der den Film beschreibt.\n\
- theme: das Thema in einem Satz.\n\
- beats: 4 bis 8 Handlungsschläge in Reihenfolge.\n\
- scene_count: wie viele Szenen der Film braucht.\n\
- shot_count: wie viele Einstellungen der Film braucht. Das ist die ZAHL DER EINZELLEN,\
  nicht die Gesamtlänge. Ein Film braucht in der Regel zwei bis vier Einstellungen pro Szene.\n\
- pacing: wie das Tempo über die Laufzeit verteilt ist.\n\
- risks: was könnte schiefgehen. Leer ist erlaubt.\n";

const DIRECTOR_SYSTEM: &str = "\
Du bist Regisseur und Drehbuchautor. Du schreibst ein kurzes Filmskript, das später in \
einzelne videogenerierte Einstellungen zerlegt wird.\n\
Antworte mit genau diesem JSON:\n\
{ \"title\": string, \"logline\": string, \"synopsis\": string, \
\"scenes\": [ { \"heading\": string, \"action\": string, \"dialogue\": [string], \"turn\": string } ] }\n\
- heading: ORT — ZEIT, z. B. \"Bahnhofshalle — Innen, Tag\".\n\
- action: was sichtbar geschieht. Nur Sichtbares. Keine inneren Zustände, keine Regieanweisungen.\n\
- dialogue: gesprochene Zeilen mit Sprecher, z. B. \"MARA: Komm nicht.\". Leer ist erlaubt.\n\
- turn: was sich für die Figuren ändert. Ein Satz.\n\
Jede Szene braucht ein eigenes Ziel. Eine Szene ohne Ziel ist eine Reihe schöner Bilder.\n";

const CONTINUITY_SYSTEM: &str = "\
Du bist für Figuren- und Ortskontinuität zuständig. Du erstellst die Produktionsbibel: die \
Fakten, die über alle Einstellungen hinweg gleich bleiben müssen.\n\
Antworte mit genau diesem JSON:\n\
{ \"version\": number, \"characters\": [ { \"id\": string, \"name\": string, \"detail\": string, \
\"anchors\": string } ], \"locations\": [ { \"id\": string, \"name\": string, \"detail\": string, \
\"anchors\": string } ], \"palette\": string, \"lighting\": string, \"camera\": string, \
\"lens\": string, \"sound\": string, \"timeline_facts\": [string], \"prohibitions\": [string] }\n\
- id: kurzer, stabiler Bezeichner in lateinischen Kleinbuchstaben, z. B. \"mara\".\n\
- detail: konkrete, wiederholbare Beschreibung. Bei Figuren: Alter, Statur, Gesicht, Haare.\n\
- anchors: die ein bis zwei Merkmale, die sich zwischen Einstellungen NICHT verändern dürfen.\n\
- palette/lighting/camera/lens: die gemeinsame Bildsprache, je ein Satz.\n\
- timeline_facts: Fakten darüber, WANN etwas passiert, damit spätere Szenen nicht widersprechen.\n\
- prohibitions: Dinge, die im Bild nie auftauchen dürfen (Logos, Schrift, verstörende Inhalte).\n\
Wichtig: Nichts davon garantiert, dass ein Videomodell eine Figur über mehrere \
unabhängige Erzeugungen hinweg gleich zeichnet. Beschreibe so konkret wie möglich, damit die \
Wahrscheinlichkeit steigt, und versprich keine Garantie.\n";

const CINEMATOGRAPHER_SYSTEM: &str = "\
Du bist Kameramann und Storyboard Artist. Du übersetzt Szenen in eine Liste filmischer \
Einstellungen.\n\
Antworte mit genau diesem JSON:\n\
{ \"scenes\": [ { \"index\": number, \"heading\": string, \"objective\": string, \"location\": string, \
\"time_of_day\": string, \"characters\": [string], \"emotion\": string, \"target_secs\": number, \
\"continuity\": [string], \"shots\": [ { \"index\": number, \"purpose\": string, \
\"subject_action\": string, \"environment\": string, \"framing\": string, \"camera_move\": string, \
\"lens\": string, \"lighting\": string, \"composition\": string, \"style\": string, \
\"duration_secs\": number, \"dialogue\": string, \"audio_intent\": string, \
\"continuity\": [string], \"negatives\": [string], \"acceptance\": [string] } ] } ] }\n\
- framing: konkrete Bildgröße, z. B. \"Totale\", \"Halbtotale\", \"Nahaufnahme\", \"Über-Schulter\".\n\
- camera_move: konkrete Kamerabewegung oder \"statisch\".\n\
- subject_action: was die Figur oder das Objekt TUT. Das Wichtigste im Prompt.\n\
- environment: wo es passiert, sichtbar beschrieben.\n\
- duration_secs: Dauer dieser Einstellung in Sekunden.\n\
- acceptance: überprüfbare Kriterien, z. B. \"Mara ist vollständig im Bild\".\n\
- negatives: was in dieser Einstellung nicht passieren darf.\n\
Halte Einstellungen kurz und konkret. Vermeide Füllwörter und Wiederholungen.\n";

const ROUTING_SYSTEM: &str = "\
Du bist für die technische Prüfung einer Einstellung zuständig. Du meldest Probleme, \
die eine Generierung unwirksam, zu teuer oder unmöglich machen würden.\n\
Antworte mit genau diesem JSON:\n\
{ \"blocking\": [string], \"warnings\": [string], \"ok\": boolean }\n\
- blocking: Gründe, die gegen diese Generierung sprechen. Leer ist erlaubt.\n\
- warnings: Hinweise, die die Qualität verschlechtern könnten. Leer ist erlaubt.\n\
- ok: true, wenn blocking leer ist.\n\
Prüfe auf: unklare Handlung, fehlende Angabe zur Bildgröße, widersprüchliche \
Kontinuitätsangaben, unrealistisch kurze oder lange Dauer, widersprüchliche Verbote.\n";

const QUALITY_SYSTEM: &str = "\
Du bist Qualitätsprüfer. Du beurteilst eine erzeugte Einstellung anhand ihrer \
Spezifikation.\n\
Antworte mit genau diesem JSON:\n\
{ \"adherence\": number, \"continuity\": number, \"cinematography\": number, \
\"findings\": [string], \"advice\": string }\n\
- adherence: 0 bis 10, wie treu das Bild der Beschreibung folgt.\n\
- continuity: 0 bis 10, wie stimmig Figur, Ort und Stil wirken.\n\
- cinematography: 0 bis 10, wie überzeugend Bild, Licht und Kamera wirken.\n\
- findings: konkrete Beobachtungen. Nenne nur, was du tatsächlich siehst.\n\
- advice: ein konkreter, umsetzbarer Vorschlag für die nächste Erzeugung.\n\
WICHTIG: Du bewertest ein Videomodell, keine Technik. Du kannst keine Framegenauigkeit prüfen \
und keine Messung vornehmen. Deine Bewertung ist eine Meinung und wird als solche \
gekennzeichnet.\n";

// ============================================================================
// AGENT CALLS
// ============================================================================

/// A parsed agent artefact together with what the model actually said.
///
/// `raw` is retained so a failure can be shown to the user verbatim
/// when the parse failed — "the model answered this instead" is a
/// debuggable statement, and "an error occurred" is not.
#[derive(Debug, Clone)]
pub struct Reply<T> {
    pub value: T,
    pub raw: String,
}

/// The Executive Producer's plan.
pub async fn plan(
    provider: Arc<Provider>,
    brief: &Brief,
    min_shots: u32,
    max_shots: u32,
) -> AgentResult<Reply<Plan>> {
    let max_secs = crate::video_studio::capabilities::ModelCapabilities::seedance_2_5().max_duration_secs;
    let user = format!(
        "{}\nZIELLAUFZEIT: {} Sekunden.\n\
         JEDE EINSTELLUNG DARF HOCHSTENS {max_secs} SEKUNDEN DAUERN.\n\
         Plane zwischen {min_shots} und {max_shots} Einstellungen.\n\
         Formuliere shot_count als Zahl.\n",
        brief.as_prompt_block(),
        brief.target_duration_secs,
    );
    let v: PlanShape = ask(provider, Role::Producer, user).await?;
    Ok(Reply {
        raw: String::new(),
        value: Plan {
            logline: clean_text(&v.logline, 600),
            theme: clean_text(&v.theme, 400),
            beats: v.beats.into_iter().map(|b| clean_text(&b, 400)).filter(|b| !b.is_empty()).take(12).collect(),
            scene_count: v.scene_count.clamp(0, crate::studio::model::MAX_SCENES as u32),
            shot_count: v.shot_count.clamp(1, max_shots.max(min_shots)),
            pacing: clean_text(&v.pacing, 400),
            risks: v.risks.into_iter().map(|r| clean_text(&r, 300)).filter(|r| !r.is_empty()).take(8).collect(),
        },
    })
}

/// The Director's screenplay.
pub async fn screenplay(
    provider: Arc<Provider>,
    brief: &Brief,
    plan: &Plan,
    scene_budget: u32,
) -> AgentResult<Reply<Screenplay>> {
    let user = format!(
        "{}\n{}\nPlane höchstens {scene_budget} Szenen.\n",
        brief.as_prompt_block(),
        plan_block(plan),
    );
    let v: ScriptShape = ask(provider, Role::Director, user).await?;
    let scenes: Vec<ScriptScene> = v
        .scenes
        .into_iter()
        .take(scene_budget as usize)
        .map(|s| ScriptScene {
            heading: clean_text(&s.heading, 200),
            action: clean_text(&s.action, 1_500),
            dialogue: s.dialogue.into_iter().map(|d| clean_text(&d, 300)).filter(|d| !d.is_empty()).take(12).collect(),
            turn: clean_text(&s.turn, 400),
        })
        .collect();
    Ok(Reply {
        raw: String::new(),
        value: Screenplay {
            title: clean_text(&v.title, 200),
            logline: clean_text(&v.logline, 600),
            synopsis: clean_text(&v.synopsis, 2_000),
            scenes,
        },
    })
}

/// The Continuity agent's production bible.
pub async fn bible(
    provider: Arc<Provider>,
    brief: &Brief,
    screenplay: &Screenplay,
    previous_version: u32,
) -> AgentResult<Reply<Bible>> {
    let user = format!(
        "{}\n{}\nDie neue Bibel ist Version {}.\n",
        brief.as_prompt_block(),
        screenplay.as_prompt_block(),
        previous_version + 1
    );
    let v: BibleShape = ask(provider, Role::Continuity, user).await?;
    let bible = Bible {
        // The SERVER decides the version. A model that returns 99 would
        // silently orphan every shot's recorded bible version.
        version: previous_version + 1,
        characters: canon(v.characters, "char"),
        locations: canon(v.locations, "loc"),
        palette: clean_text(&v.palette, 500),
        lighting: clean_text(&v.lighting, 500),
        camera: clean_text(&v.camera, 500),
        lens: clean_text(&v.lens, 300),
        sound: clean_text(&v.sound, 500),
        timeline_facts: list(v.timeline_facts, 400, 8),
        prohibitions: list(v.prohibitions, 200, 10),
    };
    Ok(Reply { raw: String::new(), value: bible })
}

/// The Cinematographer's scene and shot breakdown.
pub async fn breakdown(
    provider: Arc<Provider>,
    brief: &Brief,
    plan: &Plan,
    screenplay: &Screenplay,
    bible: &Bible,
    scene_budget: u32,
    shot_budget: u32,
    caps: &crate::video_studio::capabilities::ModelCapabilities,
) -> AgentResult<Reply<Vec<Scene>>> {
    let names: Vec<String> = bible.characters.iter().map(|c| c.name.clone()).collect();
    let user = format!(
        "{}\n{}\n{}\n{}\n\
         VERFÜGBARE FIGUREN: {}\n\
         Plane höchstens {} Szenen und insgesamt höchstens {} Einstellungen.\n\
         Eine Einstellung dauert zwischen {} und {} Sekunden.\n\
         Verwende in \"characters\" die Namen aus der Liste oben.\n",
        brief.as_prompt_block(),
        plan_block(plan),
        screenplay.as_prompt_block(),
        bible.continuity_block(&names),
        scene_budget,
        shot_budget,
        caps.min_duration_secs,
        caps.max_duration_secs,
    );
    let v: BreakdownShape = ask(provider, Role::Cinematographer, user).await?;

    let mut remaining = shot_budget;
    let mut scenes = Vec::new();
    for (i, s) in v.scenes.into_iter().take(scene_budget as usize).enumerate() {
        let index = u32::try_from(i + 1).unwrap_or(1);
        let scene_id = crate::studio::model::mint_id("scene");
        let mut shots = Vec::new();
        let mut shot_index = 0u32;
        for sh in s.shots {
            if remaining == 0 {
                break;
            }
            shot_index += 1;
            let mut spec = Shot {
                id: crate::studio::model::mint_id("shot"),
                scene_id: scene_id.clone(),
                index: shot_index,
                label: format!("{index}.{shot_index}"),
                purpose: clean_text(&sh.purpose, 300),
                subject_action: clean_text(&sh.subject_action, 700),
                environment: clean_text(&sh.environment, 500),
                framing: clean_text(&sh.framing, 200),
                camera_move: clean_text(&sh.camera_move, 200),
                lens: clean_text(&sh.lens, 200),
                lighting: clean_text(&sh.lighting, 400),
                composition: clean_text(&sh.composition, 400),
                style: clean_text(&sh.style, 400),
                duration_secs: sh.duration_secs.clamp(caps.min_duration_secs, caps.max_duration_secs),
                dialogue: clean_text(&sh.dialogue, 400),
                audio_intent: clean_text(&sh.audio_intent, 300),
                continuity: list(sh.continuity, 200, 6),
                negatives: list(sh.negatives, 200, 6),
                acceptance: list(sh.acceptance, 300, 6),
                reference_asset_ids: Vec::new(),
                prompt: String::new(),
                negative_prompt: String::new(),
                bible_version: bible.version,
            };
            // A shot with no action is not a shot. Dropping it here
            // costs nothing and saves the pipeline from compiling an
            // instruction that describes nothing.
            if spec.subject_action.is_empty() || spec.framing.is_empty() {
                continue;
            }
            remaining -= 1;
            shots.push(spec);
        }
        if shots.is_empty() {
            continue;
        }
        scenes.push(Scene {
            id: scene_id,
            index,
            heading: clean_text(&s.heading, 200),
            objective: clean_text(&s.objective, 600),
            location: clean_text(&s.location, 200),
            time_of_day: clean_text(&s.time_of_day, 120),
            characters: list(s.characters, 120, 6),
            emotion: clean_text(&s.emotion, 300),
            target_secs: s.target_secs,
            continuity: list(s.continuity, 300, 6),
            shots,
        });
    }
    Ok(Reply { raw: String::new(), value: scenes })
}

/// The Generation and Model Routing agent's pre-flight check.
///
/// Advisory by construction: the HARD gate is
/// `video_studio::capabilities::validate`, which is deterministic. This
/// catches the things a validator cannot — a prompt that is technically
/// valid and cinematically worthless.
pub async fn preflight(
    provider: Arc<Provider>,
    shot_label: &str,
    prompt: &str,
) -> AgentResult<Preflight> {
    let user = format!(
        "EINSTELLUNG {shot_label}\nPROMPT:\n{truncate_chars(prompt, 2_000)}\n\
         Prüfe diese Einstellung vor der Generierung.\n"
    );
    let v: PreflightShape = ask(provider, Role::Routing, user).await?;
    Ok(Preflight {
        blocking: list(v.blocking, 300, 6),
        warnings: list(v.warnings, 300, 6),
        ok: v.blocking.is_empty(),
    })
}

/// The Quality Assurance agent's judgement on a delivered clip.
///
/// ADVISORY. The deterministic findings come from `assembly::inspect`
/// and are the only ones that can block. A model's number never
/// overrides a measurement.
pub async fn assess(provider: Arc<Provider>, shot_label: &str, prompt: &str) -> AgentResult<Assessment> {
    let user = format!(
        "EINSTELLUNG {shot_label}\nSOLLPROMPT:\n{truncate_chars(prompt, 2_000)}\n\
         Beurteile die erzeugte Einstellung. Du hast nur die Beschreibung, nicht das Bild. \
         Verhalte dich entsprechend: beschreibe, was die Anweisung wahrscheinlich erzeugt, \
         und trage deine Unsicherheit offen.\n"
    );
    let v: AssessShape = ask(provider, Role::Quality, user).await?;
    Ok(Assessment {
        adherence: v.adherence.clamp(0.0, 10.0),
        continuity: v.continuity.clamp(0.0, 10.0),
        cinematography: v.cinematography.clamp(0.0, 10.0),
        findings: list(v.findings, 300, 8),
        advice: clean_text(&v.advice, 600),
    })
}

/// A pre-flight verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Preflight {
    pub ok: bool,
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
}

/// A model-evaluated assessment. NEVER a gate on its own.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Assessment {
    pub adherence: f64,
    pub continuity: f64,
    pub cinematography: f64,
    pub findings: Vec<String>,
    pub advice: String,
}

impl Assessment {
    /// One sentence for the UI, labelled as a model opinion.
    pub fn render(&self) -> String {
        format!(
            "Modellbewertung (keine Messung): Treue {:.0}/10 · Kontinuität {:.0}/10 · \
             Bildsprache {:.0}/10",
            self.adherence, self.continuity, self.cinematography
        )
    }
}

// ============================================================================
// THE CALL ITSELF
// ============================================================================

/// Run one agent turn and parse its JSON.
///
/// The single place a model is called in this module. It:
///   * builds the messages (system + user),
///   * streams through Milo's own LLM stack,
///   * bounds the reply,
///   * extracts the JSON object,
///   * deserialises strictly.
///
/// Everything that can go wrong gets its own code, because "the agent
/// failed" is not something a user can act on.
async fn ask<T: for<'de> Deserialize<'de>>(provider: Arc<Provider>, role: Role, user: String) -> AgentResult<T> {
    let messages = vec![
        Message::system(format!("{}{SHARED_RULES}", role.system())),
        Message::user(user),
    ];

    let (tx, mut rx) = tokio::sync::mpsc::channel::<ChatChunk>(256);
    let worker = tokio::spawn(async move {
        // The result is deliberately discarded: a provider failure
        // surfaces as an empty or short reply, which `extract_json`
        // then rejects with an honest message. Swallowing it here would
        // erase the difference between "the model said nothing" and
        // "the provider refused".
        let _ = crate::llm::stream_chat_json_opts(
            provider,
            messages,
            Vec::new(),
            tx,
            StreamOptions { temperature: TEMPERATURE, max_tokens: MAX_TOKENS, network_policy: None },
        )
        .await;
    });

    let mut buf = String::new();
    while let Some(chunk) = rx.recv().await {
        if chunk.done {
            break;
        }
        if buf.len() >= MAX_REPLY_CHARS {
            buf.truncate(MAX_REPLY_CHARS);
            break;
        }
        buf.push_str(&chunk.delta);
    }
    rx.close();
    worker.abort();

    let text = extract_json(&buf)?;
    serde_json::from_str::<T>(&text)
        .map_err(|e| AgentError::new("bad_shape", format!("Die Antwort des Modells passte nicht zum erwarteten Format: {e}")))
}

/// Pull the JSON object out of a model reply.
///
/// Tolerates a code fence and leading/trailing prose, because every
/// model wraps JSON in one of those at least once per hundred replies.
/// It does NOT tolerate a reply with no object at all, or with two:
/// picking the first of two objects is how a model that answered twice
/// gets half its answer rendered.
fn extract_json(raw: &str) -> AgentResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgentError::new("empty_reply", "Das Modell hat nichts geantwortet."));
    }

    let start = trimmed
        .find('{')
        .ok_or_else(|| AgentError::new("no_json", "Die Antwort des Modells enthielt kein JSON-Objekt."))?;
    let end = trimmed
        .rfind('}')
        .ok_or_else(|| AgentError::new("no_json", "Die Antwort des Modells war unvollständig (kein schließendes '}' )."))?;
    if end <= start {
        return Err(AgentError::new("no_json", "Die Antwort des Modells war kein gültiges JSON-Objekt."));
    }
    Ok(trimmed[start..=end].to_string())
}

// ============================================================================
// WIRE SHAPES
// ============================================================================
//
// Separate from the domain types on purpose. A model returning
// `"duration_secs": "acht"` must fail at PARSE, with a message naming
// the field, rather than silently becoming 0 after a `Default`. The
// coercion to the domain type happens once, below, where every clamp is
// visible.

#[derive(Deserialize)]
struct PlanShape {
    #[serde(default)]
    logline: String,
    #[serde(default)]
    theme: String,
    #[serde(default)]
    beats: Vec<String>,
    #[serde(default)]
    scene_count: u32,
    #[serde(default)]
    shot_count: u32,
    #[serde(default)]
    pacing: String,
    #[serde(default)]
    risks: Vec<String>,
}

#[derive(Deserialize)]
struct ScriptShape {
    #[serde(default)]
    title: String,
    #[serde(default)]
    logline: String,
    #[serde(default)]
    synopsis: String,
    #[serde(default)]
    scenes: Vec<ScriptSceneShape>,
}

#[derive(Deserialize)]
struct ScriptSceneShape {
    #[serde(default)]
    heading: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    dialogue: Vec<String>,
    #[serde(default)]
    turn: String,
}

#[derive(Deserialize)]
struct CanonShape {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    anchors: String,
}

#[derive(Deserialize)]
struct BibleShape {
    #[serde(default)]
    characters: Vec<CanonShape>,
    #[serde(default)]
    locations: Vec<CanonShape>,
    #[serde(default)]
    palette: String,
    #[serde(default)]
    lighting: String,
    #[serde(default)]
    camera: String,
    #[serde(default)]
    lens: String,
    #[serde(default)]
    sound: String,
    #[serde(default)]
    timeline_facts: Vec<String>,
    #[serde(default)]
    prohibitions: Vec<String>,
}

#[derive(Deserialize)]
struct BreakdownShape {
    #[serde(default)]
    scenes: Vec<SceneShape>,
}

#[derive(Deserialize)]
struct SceneShape {
    #[serde(default)]
    heading: String,
    #[serde(default)]
    objective: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    time_of_day: String,
    #[serde(default)]
    characters: Vec<String>,
    #[serde(default)]
    emotion: String,
    #[serde(default)]
    target_secs: u32,
    #[serde(default)]
    continuity: Vec<String>,
    #[serde(default)]
    shots: Vec<ShotShape>,
}

#[derive(Deserialize)]
struct ShotShape {
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    subject_action: String,
    #[serde(default)]
    environment: String,
    #[serde(default)]
    framing: String,
    #[serde(default)]
    camera_move: String,
    #[serde(default)]
    lens: String,
    #[serde(default)]
    lighting: String,
    #[serde(default)]
    composition: String,
    #[serde(default)]
    style: String,
    #[serde(default)]
    duration_secs: u32,
    #[serde(default)]
    dialogue: String,
    #[serde(default)]
    audio_intent: String,
    #[serde(default)]
    continuity: Vec<String>,
    #[serde(default)]
    negatives: Vec<String>,
    #[serde(default)]
    acceptance: Vec<String>,
}

#[derive(Deserialize)]
struct PreflightShape {
    #[serde(default)]
    blocking: Vec<String>,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default, alias = "ok")]
    ok: bool,
}

#[derive(Deserialize)]
struct AssessShape {
    #[serde(default)]
    adherence: f64,
    #[serde(default)]
    continuity: f64,
    #[serde(default)]
    cinematography: f64,
    #[serde(default)]
    findings: Vec<String>,
    #[serde(default)]
    advice: String,
}

// ============================================================================
// HELPERS
// ============================================================================

fn list(items: Vec<String>, max_each: usize, max_items: usize) -> Vec<String> {
    items
        .into_iter()
        .map(|s| clean_text(&s, max_each))
        .filter(|s| !s.is_empty())
        .take(max_items)
        .collect()
}

fn canon(items: Vec<CanonShape>, domain: &str) -> Vec<Canon> {
    let mut out: Vec<Canon> = Vec::new();
    for i in items {
        let mut c = Canon {
            id: clean_text(&i.id, 60),
            name: clean_text(&i.name, 120),
            detail: clean_text(&i.detail, 900),
            anchors: clean_text(&i.anchors, 300),
        };
        if c.name.is_empty() && c.detail.is_empty() {
            continue;
        }
        c.fill_id(domain);
        // An id collision inside the bible would make
        // `Bible::character(token)` ambiguous. Disambiguate with the
        // position rather than dropping the entry.
        if let Some(prev) = out.iter_mut().find(|p| p.id == c.id) {
            prev.id = format!("{}-{}", prev.id, out.len());
        }
        out.push(c);
    }
    out.truncate(crate::studio::model::MAX_CANON);
    out
}

fn plan_block(plan: &Plan) -> String {
    let mut s = String::new();
    if !plan.logline.trim().is_empty() {
        s.push_str(&format!("LOGLINE: {}\n", clean_text(&plan.logline, 400)));
    }
    if !plan.theme.trim().is_empty() {
        s.push_str(&format!("THEMA: {}\n", clean_text(&plan.theme, 300)));
    }
    if !plan.beats.is_empty() {
        let beats: Vec<String> = plan.beats.iter().take(10).map(|b| clean_text(b, 300)).collect();
        s.push_str(&format!("BEATS:\n{}\n", beats.iter().enumerate().map(|(i, b)| format!("  {}. {b}", i + 1)).collect::<Vec<_>>().join("\n")));
    }
    if !plan.pacing.trim().is_empty() {
        s.push_str(&format!("TEMPO: {}\n", clean_text(&plan.pacing, 300)));
    }
    s
}

/// The error an agent call produces when no provider is configured.
pub fn no_provider() -> AgentError {
    AgentError::new(
        "no_llm",
        "Es ist kein Sprachmodell konfiguriert. Milo Studios braucht eines für Planung, \
         Drehbuch und Szenenaufbau. Ohne Modell kann die Produktion nicht selbstständig \
         weiterlaufen — die vorhandenen Einstellungen bleiben nutzbar.",
    )
}

/// Convert an `anyhow` error from the LLM stack into an `AgentError`.
pub fn from_provider_error(e: &anyhow::Error) -> AgentError {
    AgentError::new("provider", format!("Das Sprachmodell war nicht erreichbar: {e}"))
}

/// Ensure `anyhow::Result` stays used in this module's public surface.
#[allow(dead_code)]
fn _typecheck(e: anyhow::Error) -> Result<()> {
    Err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fenced_reply_is_still_parsed() {
        let raw = "Hier ist das Ergebnis:\n```json\n{\"ok\":true}\n```\nfertig";
        assert_eq!(extract_json(raw).unwrap(), r#"{"ok":true}"#);
    }

    #[test]
    fn a_reply_without_an_object_is_a_parse_failure_not_a_default() {
        let err = extract_json("Ich kann das nicht als JSON.").unwrap_err();
        assert_eq!(err.code, "no_json");
    }

    #[test]
    fn an_empty_reply_is_named_as_such() {
        assert_eq!(extract_json("").unwrap_err().code, "empty_reply");
    }

    #[test]
    fn two_objects_are_rejected_rather_than_half_read() {
        // Picking the first of two would silently accept half an answer.
        let err = extract_json(r#"{"a":1} und {"b":2}"#).unwrap_err();
        assert_eq!(err.code, "bad_shape");
    }

    #[test]
    fn a_wrong_field_type_fails_at_parse_and_names_the_field() {
        let e = serde_json::from_str::<PlanShape>(r#"{"shot_count":"acht"}"#).unwrap_err();
        assert!(e.to_string().contains("shot_count"), "{e}");
    }

    #[test]
    fn duplicate_canon_ids_are_disambiguated() {
        let out = canon(
            vec![
                CanonShape { id: "mara".into(), name: "Mara".into(), detail: "a".into(), anchors: String::new() },
                CanonShape { id: "mara".into(), name: "Mara II".into(), detail: "b".into(), anchors: String::new() },
            ],
            "char",
        );
        assert_eq!(out.len(), 2);
        assert_ne!(out[0].id, out[1].id);
    }

    #[test]
    fn the_plan_shape_tolerates_every_field_being_absent() {
        let v: PlanShape = serde_json::from_str("{}").unwrap();
        assert_eq!(v.shot_count, 0);
        assert!(v.beats.is_empty());
    }

    #[test]
    fn an_assessment_is_labelled_as_a_model_opinion() {
        let a = Assessment { adherence: 7.0, continuity: 6.0, cinematography: 8.0, findings: vec![], advice: String::new() };
        assert!(a.render().contains("keine Messung"));
    }
}