// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// AUTOFILM — SPECIALIZED AGENTS (Milo Studios)
// ============================================================================
//
// Five responsibilities, one shape: a system prompt that names the model's
// real limits, a JSON output contract, a strict parser, and a validator that
// refuses a structurally wrong answer before anything downstream sees it.
//
// WHY THE PROVIDER'S LIMITS ARE IN EVERY PROMPT
// ---------------------------------------------
// The four times an agent asks for something the video model cannot do, the
// failure is expensive: a 90-second shot, a 1080p render, thirty reference
// images, a shot with no end state. Each agent that produces something
// which will eventually become a generation is told the bounds in its own
// system prompt, so a refusal happens in the planner, where it costs one
// round trip, instead of in the generator, where it costs a reservation.
//
// WHY STRICT PARSING
// ------------------
// Every agent returns a JSON object, and the parser REFUSES prose. The
// video studio's chat assistant already established this precedent: a model
// that says "how about 1080p?" inside a paragraph must not become a
// generation. The same rule applies here with more force, because the
// caller is an orchestrator with no user in the loop to notice.
//
// WHAT AN AGENT MAY NOT DO
// ------------------------
//   * decide whether money is spent — that is the budget, and the budget
//     is arithmetic;
//   * decide whether the provider supports something — that is the
//     capability table, and the capability table is documentation;
//   * approve its own output — `Quality` recommends, a human decides.
//
// WHAT AN AGENT MAY NOT SEE
// -------------------------
// Nothing about the account, the balance, the API keys, or the video
// provider. The agents are given creative context and nothing else. A
// system prompt that leaked the balance would be a prompt that could talk
// a model into spending it.

use crate::autofilm::domain::*;
use crate::autofilm::store::SceneRecord;
use crate::video_studio::capabilities::ModelCapabilities;
use serde::Deserialize;
use std::time::Instant;

/// Bound on any single agent reply, in bytes.
pub const MAX_AGENT_REPLY_BYTES: usize = 512 * 1024;

/// Bound on the prompt an agent is given, in bytes.
pub const MAX_AGENT_PROMPT_BYTES: usize = 256 * 1024;

// ============================================================================
// THE CALL
// ============================================================================

/// What an agent produced.
#[derive(Debug, Clone)]
pub struct AgentReply<T> {
    /// The parsed, validated result.
    pub value: T,
    /// Character count of the model's raw reply. Recorded on the agent-run
    /// row so the user can see what the planning side actually cost.
    pub billed_chars: i64,
    pub duration_ms: i64,
}

/// Why an agent could not deliver.
#[derive(Debug, Clone)]
pub enum AgentError {
    /// The provider could not be reached, or refused. Nothing was produced.
    Provider(String),
    /// The model replied, but not in the contract's shape.
    Contract(String),
    /// The model's answer parsed but is structurally unusable.
    Invalid(String),
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::Provider(d) => write!(f, "Modellanbieter nicht erreichbar: {d}"),
            AgentError::Contract(d) => write!(f, "Antwortformat ungültig: {d}"),
            AgentError::Invalid(d) => write!(f, "Antwort unbrauchbar: {d}"),
        }
    }
}

impl std::error::Error for AgentError {}

/// A result that refuses to pass downstream in a broken shape.
pub trait Validate {
    /// `Ok(())` when usable. The string names every problem, so the user
    /// sees one round of fixes rather than N.
    fn validate(&self) -> Result<(), String>;
}

/// Run one agent: build the messages, stream the reply, parse the JSON,
/// validate it.
///
/// `provider` is Milo's normal chat provider — the same one the coding chat
/// uses. A second provider for planning work would be a second bill and a
/// second set of credentials for the same job.
pub async fn run<T>(
    provider: crate::llm::Provider,
    system: String,
    user: String,
    label: &str,
) -> Result<AgentReply<T>, AgentError>
where
    T: for<'de> Deserialize<'de> + Validate,
{
    let started = Instant::now();

    let system = bound_chars(system, MAX_AGENT_PROMPT_BYTES);
    let user = bound_chars(user, MAX_AGENT_PROMPT_BYTES);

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
        // Deliberately discarded: a provider failure surfaces as an empty
        // or short reply below, which the parser rejects with an honest
        // message. Swallowing it here would hide the difference between
        // "the model said nothing" and "the provider refused".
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
        if raw.len() < MAX_AGENT_REPLY_BYTES {
            raw.push_str(&chunk.delta);
        }
        if chunk.done {
            break;
        }
    }
    let _ = worker.await;

    if raw.trim().is_empty() {
        return Err(AgentError::Provider(format!(
            "Der Modellanbieter hat für '{label}' keine Antwort geliefert."
        )));
    }

    let json = extract_object(&raw)
        .ok_or_else(|| {
            AgentError::Contract(format!(
                "Die Antwort von '{label}' war kein JSON-Objekt ({} Zeichen).",
                raw.chars().count()
            ))
        })?
        .to_string();

    let value: T = serde_json::from_str(&json).map_err(|e| {
        AgentError::Contract(format!("Die Antwort von '{label}' war nicht lesbar: {e}"))
    })?;

    value
        .validate()
        .map_err(|d| AgentError::Invalid(format!("'{label}': {d}")))?;

    Ok(AgentReply {
        value,
        billed_chars: raw.chars().count() as i64,
        duration_ms: started.elapsed().as_millis() as i64,
    })
}

/// Pull the outermost `{ … }` out of a reply, tolerating a markdown fence
/// and surrounding prose.
///
/// Not a regex scrape of named fields: the WHOLE object must parse as JSON.
/// A reply that mentions `shot_size` in a sentence has no object and is
/// refused.
fn extract_object(raw: &str) -> Option<&str> {
    let t = strip_fence(raw.trim());
    let start = t.find('{')?;
    let end = t.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(&t[start..=end])
}

fn strip_fence(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        let rest = rest.strip_prefix("JSON").unwrap_or(rest);
        return rest.trim_end_matches("```").trim();
    }
    s
}

fn bound_chars(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        return s;
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("\n[abgeschnitten: Eingabe war länger als das System erlaubt]");
    out
}

// ============================================================================
// SHARED PROMPT FRAGMENTS
// ============================================================================

/// The generation bounds, as a paragraph every producing agent reads.
///
/// One function, so the number a planning agent is told and the number the
/// compiler enforces cannot drift. Both come from the same capability table.
fn generation_bounds(caps: &ModelCapabilities) -> String {
    let resolutions: Vec<&str> = caps.resolutions.iter().map(|r| r.as_wire()).collect();
    let ratios: Vec<String> = caps.aspect_ratios.iter().map(|r| r.as_wire()).collect();
    let unsupported: Vec<String> = caps
        .unsupported
        .iter()
        .map(|u| format!("{} ({})", u.name, u.reason))
        .collect();
    format!(
        "Das Video-Modell {model} ({vendor}) kann genau Folgendes:\n\
         - Dauer: {min_dur} bis {max_dur} Sekunden, jede ganze Zahl.\n\
         - Auflösung: nur {resolutions}.\n\
         - Seitenverhältnis: nur {ratios} oder \"adaptive\".\n\
         - Referenzbilder: höchstens {max_refs}.\n\
         - Bildauftrag: {min_p} bis {max_p} Zeichen.\n\
         - Nicht verfügbar: {unsupported}\n\
         Ein Shot, der eine dieser Grenzen verletzt, wird abgelehnt und kostet eine Planungsrunde \
         ohne Bild. Plane innerhalb dieser Grenzen.",
        model = caps.provider.model_label,
        vendor = caps.provider.model_vendor,
        min_dur = caps.min_duration_secs,
        max_dur = caps.max_duration_secs,
        resolutions = resolutions.join(", "),
        ratios = ratios.join(", "),
        max_refs = caps.max_reference_images,
        min_p = caps.min_prompt_chars,
        max_p = caps.max_prompt_chars,
        unsupported = unsupported.join("; "),
    )
}

/// The shared preamble: who the agent is, what it may not do, and that it
/// speaks JSON.
fn preamble(kind: AgentKind, caps: &ModelCapabilities) -> String {
    format!(
        "Du bist der '{label}' in Milo Studios, einem Produktionssystem für autonome \
         Filmherstellung.\n\n\
         DEINE AUFGABE: {description}\n\n\
         WAS DU NICHT TUST:\n\
         - Du rufst keine Video-API auf. Du planst; erzeugt wird in einem späteren Schritt.\n\
         - Du erfindest keine Auflösung, Dauer oder ein Format außerhalb dieser Liste.\n\
         - Du gibst kein Budget frei und versprichst keine Kosten.\n\
         - Du versprichst keine unbegrenzte kommerzielle Nutzung; die Rechte liegen beim \
           Anbieter ({reseller}), nicht bei dir.\n\n\
         {bounds}\n\n\
         ANTWORTFORMAT:\n\
         Antworte AUSSCHLIESSLICH mit einem JSON-Objekt, ohne Text davor oder danach, ohne \
         Markdown-Codeblock. Die erste {{ und die letzte }} begrenzen deine Antwort.\n\
         Deutsch für alle Felder, die ein Mensch liest. Englisch für Felder, die später als \
         Bildauftrag an ein Video-Modell gehen.",
        label = kind.label(),
        description = kind.description(),
        reseller = caps.provider.reseller,
        bounds = generation_bounds(caps),
    )
}

// ============================================================================
// 1. EXECUTIVE PRODUCER
// ============================================================================

/// What the Executive Producer decided.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProductionPlan {
    pub logline: String,
    pub genre: String,
    pub tone: String,
    pub audience: String,
    /// Whole seconds of target running time.
    pub target_duration_secs: u32,
    /// How many shots that implies.
    pub planned_shots: u32,
    pub deliverables: Vec<String>,
    pub risks: Vec<String>,
    /// The single question that must be answered before generation, or an
    /// empty string when there is none.
    pub blocking_question: String,
}

impl Validate for ProductionPlan {
    fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if self.logline.trim().is_empty() {
            errs.push("Die Logline fehlt.".into());
        }
        if self.logline.chars().count() > 400 {
            errs.push("Die Logline ist länger als 400 Zeichen.".into());
        }
        if self.planned_shots == 0 {
            errs.push("Die geplante Shotzahl ist 0.".into());
        }
        if self.planned_shots > MAX_SHOTS_PER_PROJECT {
            errs.push(format!(
                "{} Shots geplant; erlaubt sind höchstens {MAX_SHOTS_PER_PROJECT}.",
                self.planned_shots
            ));
        }
        if self.target_duration_secs > MAX_TARGET_DURATION_SECS {
            errs.push(format!(
                "Die Ziellänge von {} s überschreitet das Maximum von {MAX_TARGET_DURATION_SECS} s.",
                self.target_duration_secs
            ));
        }
        // The plan has to be internally consistent, not merely plausible.
        // A producer that says 300 seconds and 3 shots is describing two
        // different films, and only one of them gets built.
        if self.planned_shots > 0 && self.target_duration_secs > 0 {
            let mean = f64::from(self.target_duration_secs) / f64::from(self.planned_shots);
            if mean > 30.0 {
                errs.push(format!(
                    "{} Shots auf {} Sekunden ergeben {mean:.1} s je Shot. Das Modell kann höchstens \
                     30 s am Stück. Erhöhe die Shotzahl oder senke die Länge.",
                    self.planned_shots, self.target_duration_secs
                ));
            }
            if mean < 1.0 {
                errs.push(format!(
                    "{} Shots auf {} Sekunden ergeben {mean:.1} s je Shot. Das ist kürzer als die \
                     kleinste erlaubte Einstellung.",
                    self.planned_shots, self.target_duration_secs
                ));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join(" "))
        }
    }
}

/// The Executive Producer: scope, deliverables, budget shape, risks.
pub async fn executive_producer(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    caps: &ModelCapabilities,
    budget_micros: i64,
) -> Result<AgentReply<ProductionPlan>, AgentError> {
    let system = format!(
        "{}\n\n\
         FUEHRE AUS: Lese den Creative Brief. Leite daraus Logline, Genre, Ton, Publikum, eine \
         realistische Ziellänge in Sekunden, die daraus folgende Shotzahl, die Lieferobjekte und \
         die Risiken ab.\n\n\
         Das Budget ist {budget_micros} Mikro-Euro. Es ist eine OBERGRENZE fuer die gesamte \
         Produktion. Du darfst nichts darueber hinaus planen und du gibst es nicht frei. Wenn \
         der Brief mit diesem Budget nicht in der geplanten Laenge machbar ist, senkst du die \
         Shotzahl oder die Laenge und sagst es in \"risks\".\n\n\
         JSON:\n\
         {{\n\
         \"logline\": \"ein Satz\",\n\
         \"genre\": \"\", \"tone\": \"\", \"audience\": \"\",\n\
         \"target_duration_secs\": 90,\n\
         \"planned_shots\": 18,\n\
         \"deliverables\": [\"...\"],\n\
         \"risks\": [\"...\"],\n\
         \"blocking_question\": \"\" oder genau EINE Frage, die wirklich blockiert\n\
         }}",
        preamble(AgentKind::ExecutiveProducer, caps),
        budget_micros = budget_micros,
    );

    run::<ProductionPlan>(provider, system, brief.render(), "Executive Producer").await
}

// ============================================================================
// 2. DIRECTOR
// ============================================================================

/// One scene, as the director wrote it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ScenePlan {
    pub title: String,
    pub synopsis: String,
    pub location: String,
    pub time_of_day: String,
    pub objective: String,
    pub duration_secs: u32,
    pub characters: Vec<String>,
}

/// What the director produced.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoryPackage {
    pub logline: String,
    /// Prose treatment. Shown to the user, never sent to the video model.
    pub treatment: String,
    pub scenes: Vec<ScenePlan>,
    /// Character sheets. A shot may only reference a name from here.
    pub characters: Vec<CharacterSheet>,
    pub locations: Vec<LocationSheet>,
    pub beats: Vec<String>,
    pub palette: String,
    pub lighting: String,
    pub camera_language: String,
    pub sound: String,
    pub dialogue: String,
}

impl Validate for StoryPackage {
    fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if self.scenes.is_empty() {
            errs.push("Die Szeneübersicht ist leer.".into());
        }
        if self.scenes.len() > MAX_SCENES_PER_PROJECT as usize {
            errs.push(format!(
                "{} Szenen; erlaubt sind höchstens {MAX_SCENES_PER_PROJECT}.",
                self.scenes.len()
            ));
        }
        for (i, s) in self.scenes.iter().enumerate() {
            if s.title.trim().is_empty() {
                errs.push(format!("Szene {} hat keinen Titel.", i + 1));
            }
            if s.synopsis.trim().is_empty() {
                errs.push(format!("Szene {} hat keine Handlung.", i + 1));
            }
            if s.location.trim().is_empty() {
                errs.push(format!("Szene '{}' hat keinen Ort.", s.title));
            }
            if s.duration_secs == 0 {
                errs.push(format!("Szene '{}' hat Dauer 0.", s.title));
            }
        }
        for c in &self.characters {
            if c.name.trim().is_empty() {
                errs.push("Eine Figur hat keinen Namen.".into());
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.into_iter().take(12).collect::<Vec<_>>().join(" "))
        }
    }

    }

/// INHERENT method on `StoryPackage`, not part of the `Validate` trait. It
/// used to sit inside `impl Validate for StoryPackage`, where a trait impl
/// admits only that trait's own items - so the method existed for nobody and
/// every call site failed to resolve. Nothing about it is validation; it is
/// a projection of this package into a production bible.
impl StoryPackage {
    pub fn into_bible(self, version: i64, format: String) -> ProductionBible {
        ProductionBible {
            version,
            logline: self.logline.clone(),
            synopsis: self.treatment.clone(),
            themes: self.beats.clone(),
            characters: self.characters.clone(),
            locations: self.locations.clone(),
            timeline: self
                .scenes
                .iter()
                .map(|s| format!("{} — {}", s.title, s.location))
                .collect(),
            relationships: Vec::new(),
            palette: self.palette.clone(),
            lighting: self.lighting.clone(),
            camera_language: self.camera_language.clone(),
            sound: self.sound.clone(),
            dialogue: self.dialogue.clone(),
            prohibitions: Vec::new(),
            format,
        }
    }
}

/// The Director and Story agent.
pub async fn director(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    plan: &ProductionPlan,
    caps: &ModelCapabilities,
) -> Result<AgentReply<StoryPackage>, AgentError> {
    let system = format!(
        "{}\n\n\
         FUEHRE AUS: Schreibe die Geschichte. Aus dem Creative Brief und dem Produktionsplan \
         entstehen eine Logline, ein Treatment, die Szeneuebersicht, die Figuren mit einem konkret \
         beschreibbaren Aussehen, die Orte, die Farbpalette, die Lichtregel, die Kamerasprache, die \
         Tonrichtung und die Dialogsprache.\n\n\
         REGELN:\n\
         - Jede Figur braucht ein Erscheinungsbild, das ein Bildmodell zeichnen kann: Haare, \
           Alter, Gesicht, Statur, Kleidung. \"Interessant\" ist kein Erscheinungsbild.\n\
         - Die Summe der Szenendauern muss {target} Sekunden ergeben, mit einer Spanne von +/- 20%%.\n\
         - Farbpalette, Licht und Kamerasprache gelten fuer JEDES Bild des Films. Schreibe sie \
           einmal, als Regeln, nicht pro Szene.\n\
         - Ein Treatment ist Prosa fuer den Menschen, kein Bildauftrag. Es wird nie an ein \
           Video-Modell geschickt.\n\n\
         JSON:\n\
         {{\n\
         \"logline\": \"\", \"treatment\": \"3 bis 6 Absaetze Prosa\",\n\
         \"scenes\": [{{\"title\": \"\", \"synopsis\": \"\", \"location\": \"\", \
         \"time_of_day\": \"\", \"objective\": \"\", \"duration_secs\": 8, \"characters\": [\"...\"]}}],\n\
         \"characters\": [{{\"name\": \"\", \"appearance\": \"\", \"wardrobe\": \"\", \"props\": \"\", \
         \"voice\": \"\", \"reference_assets\": []}}],\n\
         \"locations\": [{{\"name\": \"\", \"description\": \"\", \"time_of_day\": \"\", \
         \"weather\": \"\", \"reference_assets\": []}}],\n\
         \"beats\": [\"...\"],\n\
         \"palette\": \"\", \"lighting\": \"\", \"camera_language\": \"\", \"sound\": \"\", \"dialogue\": \"\"\n\
         }}",
        preamble(AgentKind::Director, caps),
        target = plan.target_duration_secs.max(8),
    );

    let user = format!(
        "{}\nPRODUKTIONSPLAN:\nLogline: {}\nGenre: {}\nTon: {}\nPublikum: {}\nZieldauer: {} s\nRisiken: {}\n",
        brief.render(),
        plan.logline,
        plan.genre,
        plan.tone,
        plan.audience,
        plan.target_duration_secs,
        plan.risks.join("; ")
    );

    run::<StoryPackage>(provider, system, user, "Regie & Story").await
}

// ============================================================================
// 3. CINEMATOGRAPHER
// ============================================================================

/// What the cinematography agent produced for one scene.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SceneShotPlan {
    pub shots: Vec<AgentShotPlan>,
}

impl Validate for SceneShotPlan {
    fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if self.shots.is_empty() {
            errs.push("Keine Shots für diese Szene.".into());
        }
        for (i, s) in self.shots.iter().enumerate() {
            let shape = s.validate_shape();
            if !shape.is_empty() {
                errs.push(format!("Shot {}: {shape}", i + 1));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.into_iter().take(8).collect::<Vec<_>>().join(" "))
        }
    }
}

/// One shot as the agent wrote it, before the project settings are applied.
///
/// `resolution`, `aspect_ratio` and `generate_audio` are deliberately NOT
/// agent decisions — they are project settings, and a film does not change
/// aspect ratio mid-story.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentShotPlan {
    pub purpose: String,
    pub subject: String,
    pub action: String,
    pub shot_size: String,
    pub camera_move: String,
    pub composition: String,
    pub lighting: String,
    pub atmosphere: String,
    pub ends_on: String,
    pub duration_secs: u32,
    pub dialogue: String,
    pub audio_intent: String,
    pub characters: Vec<String>,
    pub continuity_in: String,
    pub negative: Vec<String>,
    pub acceptance: String,
}

impl AgentShotPlan {
    /// Cheap structural check, applied before the expensive parse.
    pub fn validate_shape(&self) -> String {
        if self.shot_size.trim().is_empty() {
            return "Bildgröße fehlt.".into();
        }
        if self.ends_on.trim().is_empty() {
            return "Endzustand fehlt.".into();
        }
        if self.duration_secs == 0 {
            return "Dauer ist 0.".into();
        }
        String::new()
    }

    /// Turn the agent's words into typed values, refusing rather than
    /// coercing.
    ///
    /// An unknown `shot_size` becomes an ERROR, not a default. A default
    /// here would silently turn "close-up" spelled differently into a wide
    /// shot, and the user would approve a film they did not direct.
    pub fn into_plan(
        &self,
        resolution: &str,
        aspect_ratio: &str,
        generate_audio: bool,
    ) -> Result<ShotPlan, String> {
        let size = ShotSize::parse(&self.shot_size).ok_or_else(|| {
            format!(
                "'{}' ist keine bekannte Bildgröße. Erlaubt: {}.",
                self.shot_size,
                ShotSize::ALL
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        let move_ = match self.camera_move.trim() {
            "" => None,
            m => Some(CameraMove::parse(m).ok_or_else(|| {
                format!(
                    "'{m}' ist keine bekannte Kamerabewegung. Erlaubt: {}.",
                    CameraMove::ALL
                        .iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?),
        };
        let end = ShotEnd::parse(&self.ends_on).ok_or_else(|| {
            format!(
                "'{}' ist kein bekannter Endzustand. Erlaubt: {}.",
                self.ends_on,
                ShotEnd::ALL
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;

        let plan = ShotPlan {
            spec: ShotSpec {
                purpose: self.purpose.trim().to_string(),
                subject: self.subject.trim().to_string(),
                action: self.action.trim().to_string(),
                // Filled by the caller from the SCENE. An agent that writes
                // a location per shot will eventually write two locations
                // into one scene.
                environment: String::new(),
                shot_size: Some(size),
                camera_move: move_,
                composition: self.composition.trim().to_string(),
                lighting: self.lighting.trim().to_string(),
                atmosphere: self.atmosphere.trim().to_string(),
                ends_on: Some(end),
                dialogue: self.dialogue.trim().to_string(),
                audio_intent: self.audio_intent.trim().to_string(),
                characters: self
                    .characters
                    .iter()
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect(),
                reference_assets: Vec::new(),
                continuity_in: self.continuity_in.trim().to_string(),
                negative: self
                    .negative
                    .iter()
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty())
                    .collect(),
                acceptance: self.acceptance.trim().to_string(),
            },
            duration_secs: self.duration_secs,
            resolution: resolution.to_string(),
            aspect_ratio: aspect_ratio.to_string(),
            generate_audio,
        };
        let shape = plan.validate_shape();
        if shape.is_empty() {
            Ok(plan)
        } else {
            Err(shape)
        }
    }
}

/// The Cinematography and Storyboard agent.
#[allow(clippy::too_many_arguments)]
pub async fn cinematographer(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    bible: &ProductionBible,
    scene: &SceneRecord,
    target_shots: u32,
    caps: &ModelCapabilities,
) -> Result<AgentReply<SceneShotPlan>, AgentError> {
    let known: Vec<String> = bible.characters.iter().map(|c| c.name.clone()).collect();
    let system = format!(
        "{}\n\n\
         FUEHRE AUS: Zerlege EINE Szene in genau {target_shots} Shots. Jeder Shot ist ein \
         eigenstaendiges, schneidbares Stueck Film von {min_dur} bis {max_dur} Sekunden.\n\n\
         SZENE:\n{scene}\n\n\
         FIGUREN (nur diese Namen sind erlaubt): {characters}\n\n\
         REGELN:\n\
         - Ein Shot ist EIN Moment. Zwei Handlungen in einem Shot ergeben ein unbrauchbares Bild.\n\
         - Jeder Shot ENDET: \"hold\", \"exit\", \"motion\" oder \"dissolve\". Ohne Endzustand ist \
           der Shot nicht schneidbar und wird abgelehnt.\n\
         - \"shot_size\": {sizes}\n\
         - \"camera_move\": {moves}\n\
         - Der Schauplatz jeder Shot ist diese Szene. Schreibe ihn in \"subject\" mit hinein.\n\
         - Licht, Palette und Figurenbeschreibungen kommen aus der Production Bible. Wiederhole \
           sie nicht woertlich; sie werden automatisch angehaengt. Beschreibe stattdessen, was in \
           DIESEM Shot anders ist.\n\
         - \"acceptance\" ist dein Abnahmekriterium: woran merkt ein Mensch, dass dieser Shot \
           funktioniert. Ein Satz, konkret.\n\
         - \"negative\" sind Dinge, die in diesem Shot NICHT vorkommen duerfen.\n\n\
         JSON:\n\
         {{\"shots\": [{{\n\
         \"purpose\": \"\", \"subject\": \"\", \"action\": \"\",\n\
         \"shot_size\": \"medium\", \"camera_move\": \"static\", \"composition\": \"\",\n\
         \"lighting\": \"\", \"atmosphere\": \"\", \"ends_on\": \"hold\",\n\
         \"duration_secs\": 6, \"dialogue\": \"\", \"audio_intent\": \"\",\n\
         \"characters\": [], \"continuity_in\": \"\", \"negative\": [], \"acceptance\": \"\"\n\
         }}]}}",
        preamble(AgentKind::Cinematographer, caps),
        target_shots = target_shots,
        min_dur = caps.min_duration_secs,
        max_dur = caps.max_duration_secs,
        scene = render_scene(scene),
        characters = if known.is_empty() {
            "(keine)".into()
        } else {
            known.join(", ")
        },
        sizes = ShotSize::ALL
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        moves = CameraMove::ALL
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    );

    let user = format!(
        "{}\nPRODUCTION BIBLE v{}:\n{}\n\nSCENE {}:\n{}",
        brief.render(),
        bible.version,
        bible.continuity_block(),
        scene.ordinal,
        render_scene(scene)
    );

    run::<SceneShotPlan>(provider, system, user, "Kamera & Storyboard").await
}

fn render_scene(s: &SceneRecord) -> String {
    format!(
        "{}. Ort: {} ({})\nZweck: {}\nDauer: {} s\nHandlung: {}",
        s.title, s.location, s.time_of_day, s.objective, s.duration_secs, s.synopsis
    )
}

// ============================================================================
// 4. CONTINUITY
// ============================================================================

/// What the continuity agent found.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContinuityReport {
    pub conflicts: Vec<Conflict>,
    pub warnings: Vec<String>,
    pub fixes: Vec<ProposedFix>,
}

impl Validate for ContinuityReport {
    fn validate(&self) -> Result<(), String> {
        // An agent that invents a conflict for every shot is as useless as
        // one that invents none. A report longer than the shot list is a
        // report that will make a user stop reading it.
        if self.conflicts.len() > 64 {
            return Err(format!(
                "{} Konflikte gemeldet. Das ist mehr als die Shots im Film; melde nur echte \
                 Widersprüche.",
                self.conflicts.len()
            ));
        }
        Ok(())
    }
}

/// One contradiction.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Conflict {
    pub shots: Vec<u32>,
    pub kind: String,
    pub detail: String,
    /// "blocking" stops generation; "advisory" does not.
    pub severity: String,
}

/// One proposed prompt correction.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProposedFix {
    pub shot_ordinal: u32,
    pub add_negative: String,
    pub add_continuity: String,
}

/// The Character and Continuity agent.
///
/// Split in two on purpose: [`structural_continuity`] runs the checks that
/// must NOT be delegated to a language model, and this function asks the
/// model only for what genuinely needs judgement.
pub async fn continuity(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    bible: &ProductionBible,
    scene: &SceneRecord,
    plans: &[ShotPlan],
    caps: &ModelCapabilities,
) -> Result<AgentReply<ContinuityReport>, AgentError> {
    let listing = plans
        .iter()
        .enumerate()
        .map(|(i, p)| format!("SHOT {}:\n{}", i + 1, p.spec.render()))
        .collect::<Vec<_>>()
        .join("\n\n");

    let system = format!(
        "{}\n\n\
         FUEHRE AUS: Pruefe, ob die Shots dieser Szene zusammenpassen. Suche nach echten \
         Widerspruechen: eine Figur traegt in Shot 3 etwas, das sie in Shot 7 nicht mehr tragen \
         kann; ein Ort wechselt die Tageszeit; eine Figur erscheint in einer Szene, in der sie \
         nicht sein kann; der Endzustand eines Shots passt nicht zum Anfang des naechsten.\n\n\
         REGELN:\n\
         - Melde nur Widersprueche, die sich aus dem TEXT ergeben. Rate nicht, was gemeint sein \
           koennte.\n\
         - \"severity\" ist \"blocking\" oder \"advisory\".\n\
         - Eine leere Liste ist eine gueltige Antwort. Sie ist die haeufigste und die beste.\n\
         - \"fixes\" sind konkrete Zusaetze, keine generischen Ratschlaege.\n\n\
         JSON:\n\
         {{\"conflicts\": [{{\"shots\": [1, 2], \"kind\": \"wardrobe\", \"detail\": \"\", \
         \"severity\": \"blocking\"}}],\n\
         \"warnings\": [],\n\
         \"fixes\": [{{\"shot_ordinal\": 1, \"add_negative\": \"\", \"add_continuity\": \"\"}}]}}",
        preamble(AgentKind::Continuity, caps),
    );

    let user = format!(
        "{}\nPRODUCTION BIBLE v{}:\n{}\n\nSZENE {}:\n{}\n\n{}\n",
        brief.render(),
        bible.version,
        bible.continuity_block(),
        scene.ordinal,
        render_scene(scene),
        listing
    );

    run::<ContinuityReport>(provider, system, user, "Kontinuität").await
}

/// The checks that do not need a language model.
///
/// Deterministic and cheap, and run BEFORE the model is asked — because a
/// model asked to check its own work returns "looks fine", and because a
/// scene list with a character who has no appearance is a fact, not an
/// opinion.
pub fn structural_continuity(
    bible: &ProductionBible,
    scenes: &[(String, String)],
    shots: &[(u32, ShotSpec)],
) -> Vec<String> {
    let mut issues = bible.structural_conflicts(scenes);
    for (ordinal, spec) in shots {
        for who in &spec.characters {
            let known = bible
                .characters
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(who));
            if !known {
                issues.push(format!(
                    "Shot {ordinal} nennt die Figur '{who}', die es in der Production Bible nicht gibt."
                ));
            }
        }
        if let Some(prev) = shots
            .iter()
            .filter(|(o, _)| *o < *ordinal)
            .map(|(_, s)| s)
            .next_back()
        {
            let same_place = spec
                .environment
                .split_whitespace()
                .next()
                .eq(prev.environment.split_whitespace().next());
            if same_place
                && !spec.characters.is_empty()
                && spec
                    .characters
                    .iter()
                    .all(|c| !prev.characters.iter().any(|p| p.eq_ignore_ascii_case(c)))
                && prev.ends_on == Some(ShotEnd::Motion)
            {
                issues.push(format!(
                    "Shot {ordinal} folgt einem Shot, der mit \"motion\" endet, zeigt aber eine \
                     andere Figur an demselben Ort. Der Schnitt wird hart."
                ));
            }
        }
    }
    issues
}

// ============================================================================
// 5. QUALITY
// ============================================================================

/// What the QA agent concluded about one shot.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QualityAssessment {
    /// "pass" | "minor_defect" | "fail" | "unknown"
    pub verdict: String,
    /// 0.0 .. 1.0.
    pub score: f64,
    pub findings: Vec<String>,
    pub recommendation: String,
}

impl Validate for QualityAssessment {
    fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if QaVerdict::parse(&self.verdict).is_none() {
            errs.push(format!(
                "'{}' ist kein gültiges Urteil. Erlaubt: pending, pass, minor_defect, fail, unknown.",
                self.verdict
            ));
        }
        if !self.score.is_finite() || !(0.0..=1.0).contains(&self.score) {
            errs.push("Der Score muss eine Zahl zwischen 0 und 1 sein.".into());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join(" "))
        }
    }
}

/// INHERENT method on `QualityAssessment`, for the same reason
/// `StoryPackage::into_bible` is: it lived inside `impl Validate`, where a
/// trait impl admits only that trait's items. `Validate` has exactly one
/// method, `validate`, and this is not it.
impl QualityAssessment {
    pub fn as_verdict(&self) -> QaVerdict {
        QaVerdict::parse(&self.verdict).unwrap_or(QaVerdict::Unknown)
    }
}

/// The Quality Assurance agent.
///
/// IMPORTANT AND DELIBERATE: this agent is given the TEXT of the shot — the
/// specification, the compiled prompt and the brief — NOT the rendered clip.
///
/// A language model in this product cannot see a video file. Sending it a
/// file it cannot read produces a confident opinion about something it never
/// looked at, and that opinion would end up labelled "Pass" next to a clip
/// that is a grey rectangle. So:
///   * the DETERMINISTIC checks in `technical_checks` are what actually look
///     at the file;
///   * this agent judges whether the INTENT is achievable;
///   * `unknown` is a first-class answer, and it never allows assembly.
///
/// A human still decides. Nothing here approves a clip.
pub async fn quality(
    provider: crate::llm::Provider,
    brief: &CreativeBrief,
    bible: &ProductionBible,
    shot: &crate::autofilm::store::ShotRecord,
    caps: &ModelCapabilities,
) -> Result<AgentReply<QualityAssessment>, AgentError> {
    let system = format!(
        "{}\n\n\
         FUEHRE AUS: Beurteile, ob dieser Shot als Bildauftrag richtig ist. Du siehst den \
         Bildauftrag, NICHT das Ergebnis. Pruefe: Deckt er die Szene ab? Ist die Kamera \
         brauchbar? Widerspricht er der Production Bible? Ist der Endzustand schneidbar? Passt \
         die Dauer zur Szenendauer?\n\n\
         Du darfst NICHT sagen, ob das fertige Video gut aussieht. Du hast es nicht gesehen. \
         Wenn du das nicht beurteilen kannst, ist \"unknown\" die richtige Antwort, und sie ist \
         keine Niederlage.\n\n\
         JSON:\n\
         {{\"verdict\": \"pass|minor_defect|fail|unknown\", \"score\": 0.0,\n\
         \"findings\": [\"...\"], \"recommendation\": \"\"}}",
        preamble(AgentKind::Quality, caps),
    );

    let user = format!(
        "{}\nPRODUCTION BIBLE v{}:\n{}\n\nSHOT {} (Zustand {}, {} Versuche, {} s):\n\n\
         SPEZIFIKATION:\n{}\n\nZUSAMMENGESETZTER BILDENAUFTRAG:\n{}\n",
        brief.render(),
        bible.version,
        bible.continuity_block(),
        shot.ordinal,
        shot.state.label(),
        shot.attempts,
        shot.duration_secs,
        shot.spec.render(),
        shot.prompt,
    );

    run::<QualityAssessment>(provider, system, user, "Qualitätssicherung").await
}

/// The checks that actually look at the file.
///
/// Deterministic, and the only part of QA with the authority to say "this
/// clip does not exist" or "this clip is not playable".
pub fn technical_checks(
    asset_present: bool,
    file_exists: bool,
    byte_size: u64,
    expected_secs: u32,
    media_type: &str,
) -> (Vec<String>, bool) {
    let mut findings = Vec::new();
    let mut usable = true;

    if !asset_present {
        findings.push("Dem Shot ist kein Asset zugeordnet.".into());
        return (findings, false);
    }
    if !file_exists {
        findings.push("Die Videodatei liegt nicht im Medienspeicher.".into());
        return (findings, false);
    }
    if byte_size == 0 {
        findings.push("Die Videodatei ist 0 Byte groß.".into());
        usable = false;
    } else if byte_size < 16 * 1024 {
        findings.push(format!(
            "Die Videodatei ist nur {byte_size} Byte groß — das ist kein brauchbares Video."
        ));
        usable = false;
    }
    if !media_type.starts_with("video/") {
        findings.push(format!("Der Medientyp ist '{media_type}', nicht video/*."));
        usable = false;
    }
    if byte_size > 0 && expected_secs >= 4 && byte_size < u64::from(expected_secs) * 4_000 {
        findings.push(format!(
            "Die Datei ist für {} s verdächtig klein ({byte_size} Byte).",
            expected_secs
        ));
        usable = false;
    }
    if findings.is_empty() {
        findings.push("Datei vorhanden, lesbar, plausible Größe und Medientyp.".into());
    }
    (findings, usable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prose_reply_is_refused_rather_than_scraped() {
        assert!(extract_object("Ich würde 1080p vorschlagen, sonst passt das.").is_none());
    }

    #[test]
    fn a_fenced_object_is_accepted() {
        let v = extract_object("```json\n{\"a\": 1}\n```").expect("fence tolerated");
        assert!(v.contains("\"a\""));
    }

    #[test]
    fn an_unknown_shot_size_is_an_error_not_a_default() {
        let raw = AgentShotPlan {
            shot_size: "medium-ish".into(),
            ends_on: "hold".into(),
            duration_secs: 5,
            subject: "x".into(),
            action: "y".into(),
            ..Default::default()
        };
        let e = raw.into_plan("720p", "16:9", true).expect_err("unknown size");
        assert!(e.contains("medium-ish"));
    }

    #[test]
    fn an_unknown_end_state_is_refused() {
        let raw = AgentShotPlan {
            shot_size: "medium".into(),
            ends_on: "explode".into(),
            duration_secs: 5,
            ..Default::default()
        };
        assert!(raw.into_plan("720p", "16:9", true).is_err());
    }

    #[test]
    fn an_inconsistent_plan_is_refused() {
        let p = ProductionPlan {
            logline: "x".into(),
            target_duration_secs: 300,
            planned_shots: 3,
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn a_plan_with_zero_shots_is_refused() {
        let p = ProductionPlan {
            logline: "x".into(),
            planned_shots: 0,
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn technical_checks_reject_a_missing_asset() {
        let (f, ok) = technical_checks(false, false, 0, 5, "video/mp4");
        assert!(!ok);
        assert!(f.iter().any(|x| x.contains("kein Asset")));
    }

    #[test]
    fn technical_checks_reject_a_tiny_file() {
        let (_f, ok) = technical_checks(true, true, 900, 6, "video/mp4");
        assert!(!ok);
    }

    #[test]
    fn technical_checks_reject_a_non_video_type() {
        let (_f, ok) = technical_checks(true, true, 5_000_000, 6, "image/png");
        assert!(!ok);
    }

    #[test]
    fn technical_checks_accept_a_plausible_clip() {
        let (f, ok) = technical_checks(true, true, 4_000_000, 6, "video/mp4");
        assert!(ok);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn structural_continuity_flags_an_unknown_character() {
        let bible = ProductionBible::new(1);
        let spec = ShotSpec {
            characters: vec!["GHOST".into()],
            ..Default::default()
        };
        let issues = structural_continuity(&bible, &[("sz1".into(), "text".into())], &[(1, spec)]);
        assert!(issues.iter().any(|i| i.contains("GHOST")));
    }

    #[test]
    fn structural_continuity_flags_a_character_without_an_appearance() {
        let mut bible = ProductionBible::new(1);
        bible.characters = vec![CharacterSheet {
            name: "MAREN".into(),
            ..Default::default()
        }];
        let issues = structural_continuity(&bible, &[("sz1".into(), "MAREN geht.".into())], &[]);
        assert!(issues.iter().any(|i| i.contains("Erscheinungsbild")));
    }

    #[test]
    fn a_quality_assessment_with_a_bad_verdict_is_refused() {
        let q = QualityAssessment {
            verdict: "brilliant".into(),
            score: 0.9,
            ..Default::default()
        };
        assert!(q.validate().is_err());
    }

    #[test]
    fn unknown_is_a_valid_quality_answer() {
        let q = QualityAssessment {
            verdict: "unknown".into(),
            score: 0.0,
            ..Default::default()
        };
        assert!(q.validate().is_ok());
        assert_eq!(q.as_verdict(), QaVerdict::Unknown);
        assert!(!q.as_verdict().allows_assembly());
    }
}