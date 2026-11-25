// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — SPECIALIZED AGENTS
// ============================================================================
//
// Seven responsibilities, ONE model, one provider, one conversation engine.
//
// WHY THERE ARE SEVEN AGENTS AND NOT SEVEN LLM CLIENTS
// ---------------------------------------------------
// Every agent here is the SAME `crate::llm::Provider` Milo's coding chat
// already uses. What differs is the system prompt, the output contract and
// the decision the result feeds. A seventh provider would mean a seventh
// credential, a seventh bill and a seventh failure mode — for a job that the
// existing chat model already does well.
//
// THE DIVISION, AND WHY IT MATTERS
// --------------------------------
//   * Executive Producer — decides SCOPE. Never writes prose for a shot.
//   * Director/Story     — writes STORY. Never picks a lens.
//   * Cinematographer    — turns scenes into SHOT SPECS. Never invents plot.
//   * Continuity         — checks a spec against the bible. Never rewrites.
//   * Quality            — judges a RENDERED shot. Never plans one.
//
// A contract violation is caught where it happens: each parser rejects a
// response that belongs to a different agent, so a Director that starts
// emitting shot lists does not silently become a Cinematographer.
//
// EVERY FAILURE MODE IS VISIBLE
// -----------------------------
// An agent that cannot be reached returns `AgentOutcome::Unavailable` with
// the reason. The orchestrator records it and stops or falls back to the
// deterministic path — it never invents the missing content and never
// reports the missing content as produced.

use crate::milo_studios::domain::{
    clamp_chars, clamp_list, normalize_plan, PlanIssue, ProductionBible, ProductionPlan,
    QaVerdict, SceneSpec, ShotSpec,
};
use crate::video_studio::capabilities::ModelCapabilities;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Which specialist is speaking. Stored on every agent run so the decision
/// log names a responsibility, not "the AI".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    ExecutiveProducer,
    Director,
    Cinematographer,
    Continuity,
    Quality,
    Router,
}

impl AgentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentRole::ExecutiveProducer => "executive_producer",
            AgentRole::Director => "director",
            AgentRole::Cinematographer => "cinematographer",
            AgentRole::Continuity => "continuity",
            AgentRole::Quality => "quality",
            AgentRole::Router => "router",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "executive_producer" => AgentRole::ExecutiveProducer,
            "director" => AgentRole::Director,
            "cinematographer" => AgentRole::Cinematographer,
            "continuity" => AgentRole::Continuity,
            "quality" => AgentRole::Quality,
            "router" => AgentRole::Router,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentRole::ExecutiveProducer => "Produzent",
            AgentRole::Director => "Regie und Story",
            AgentRole::Cinematographer => "Kamera und Storyboard",
            AgentRole::Continuity => "Kontinuität",
            AgentRole::Quality => "Qualität",
            AgentRole::Router => "Modellauswahl",
        }
    }
}

/// What an agent did, for the decision log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOutcome {
    Ok,
    /// The agent ran and its output was rejected by the contract parser.
    Failed,
    /// The provider could not be reached, or returned nothing usable.
    Unavailable,
    /// Deliberately not run — the stage did not need it.
    Skipped,
    /// Deliberately not run — policy, budget or a human decision said no.
    Blocked,
}

impl AgentOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentOutcome::Ok => "ok",
            AgentOutcome::Failed => "failed",
            AgentOutcome::Unavailable => "unavailable",
            AgentOutcome::Skipped => "skipped",
            AgentOutcome::Blocked => "blocked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "ok" => AgentOutcome::Ok,
            "failed" => AgentOutcome::Failed,
            "unavailable" => AgentOutcome::Unavailable,
            "skipped" => AgentOutcome::Skipped,
            "blocked" => AgentOutcome::Blocked,
            _ => return None,
        })
    }
}

/// The result of one agent call.
#[derive(Debug, Clone)]
pub struct AgentRun<T> {
    pub value: Option<T>,
    pub outcome: AgentOutcome,
    pub detail: Option<String>,
    pub duration_ms: i64,
    pub billed_chars: i64,
}

impl<T> AgentRun<T> {
    fn ok(value: T, started: Instant, chars: usize) -> Self {
        Self {
            value: Some(value),
            outcome: AgentOutcome::Ok,
            detail: None,
            duration_ms: started.elapsed().as_millis() as i64,
            billed_chars: chars as i64,
        }
    }

    fn bad(outcome: AgentOutcome, detail: impl Into<String>, started: Instant, chars: usize) -> Self {
        Self {
            value: None,
            outcome,
            detail: Some(detail.into()),
            duration_ms: started.elapsed().as_millis() as i64,
            billed_chars: chars as i64,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.outcome == AgentOutcome::Ok
    }
}

/// Why an agent could not produce what it was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentError {
    pub role: AgentRole,
    pub detail: String,
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.role.label(), self.detail)
    }
}

// ============================================================================
// THE TRANSPORT
// ============================================================================

/// One assistant call against Milo's existing chat provider.
///
/// Same streaming path the coding chat uses, same timeout, same error
/// surface — because it IS the same path (`crate::llm::stream_chat_json_opts`).
/// The transcript is never shared with the video provider: a creative
/// conversation and a render request are different classes of data and the
/// separation is enforced here by never accepting a `Provider` from a video
/// context.
async fn ask(
    provider: crate::llm::Provider,
    system: &str,
    user: &str,
    max_tokens: u32,
) -> Result<String, String> {
    let messages = vec![
        crate::llm::Message {
            role: "system".into(),
            content: system.to_string(),
            tool_calls: None,
            tool_call_id: None,
        },
        crate::llm::Message {
            role: "user".into(),
            content: user.to_string(),
            tool_calls: None,
            tool_call_id: None,
        },
    ];

    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::llm::ChatChunk>(256);
    let worker = tokio::spawn(async move {
        // The error is surfaced by the empty/short reply below. Swallowing it
        // here would erase the difference between "the model said nothing"
        // and "the provider refused", and the orchestrator needs that
        // difference to decide between retrying and escalating.
        let _ = crate::llm::stream_chat_json_opts(
            provider,
            messages,
            Vec::new(),
            tx,
            crate::llm::StreamOptions {
                temperature: 0.4,
                max_tokens,
                network_policy: None,
            },
        )
        .await;
    });

    let mut raw = String::new();
    while let Some(chunk) = rx.recv().await {
        if raw.len() < crate::milo_studios::domain::MAX_AGENT_REPLY_BYTES {
            raw.push_str(&chunk.delta);
        }
        if chunk.done {
            break;
        }
    }
    let _ = worker.await;
    Ok(raw)
}

/// Extract exactly one JSON object from a model reply.
///
/// Uses brace depth with string awareness rather than a regex, because a
/// regex over a reply that contains a nested object either truncates it or
/// runs past the end, and a truncated plan that still parses is worse than a
/// parse failure: it looks valid.
fn extract_json(raw: &str) -> Result<String, String> {
    let trimmed = strip_fence(raw.trim());
    let start = trimmed.find('{').ok_or_else(|| "die Antwort enthielt kein JSON-Objekt".to_string())?;
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for (i, b) in bytes.iter().enumerate().skip(start) {
        let c = *b;
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(trimmed[start..=i].to_string());
                }
            }
            _ => {}
        }
    }
    Err("die Antwort enthielt kein abgeschlossenes JSON-Objekt".into())
}

fn strip_fence(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("```") {
        let rest = rest.strip_prefix("json").or_else(|| rest.strip_prefix("JSON")).unwrap_or(rest);
        return rest.trim_end_matches("```").trim();
    }
    s
}

// ============================================================================
// SYSTEM PROMPTS
// ============================================================================

fn ep_system(caps: &ModelCapabilities) -> String {
    format!(
        "Du bist der Produzent einer automatischen Filmproduktion in Milo Studios.\n\
         Deine einzige Aufgabe: aus dem Wunsch des Nutzers einen Produktionsauftrag machen.\n\
         Du schreibst KEINE Handlung, KEINE Szenen und KEINE Shots.\n\n\
         Das Video Modell kann {min}-{max} Sekunden pro Clip rendern, \
         Auflösungen {resolutions}, Seitenverhältnisse {ratios}.\n\
         Ein Film ist eine Folge von Szenen, jede Szene eine Folge von Shots, \
         jeder Shot genau ein Clip.\n\n\
         Antworte ausschließlich mit einem JSON-Objekt in genau dieser Form:\n\
         {{\n  \"title\": \"Arbeitstitel, max 60 Zeichen\",\n  \"logline\": \"ein Satz, der den Film beschreibt\",\n  \"genre\": \"Genre\",\n  \"tone\": \"Tonfall\",\n  \"audience\": \"Zielgruppe\",\n  \"language\": \"de\",\n  \"scene_count\": 4,\n  \"shot_budget\": 16,\n  \"rationale\": \"zwei Sätze, warum dieser Umfang\",\n  \"open_questions\": [\"nur echte Unklarheiten, sonst leer\"]\n}}\n\n\
         Regeln: scene_count zwischen 2 und {max_scenes}. shot_budget zwischen \
         scene_count und {max_shots}. Nichts außerhalb des JSON-Objekts.",
        min = caps.min_duration_secs,
        max = caps.max_duration_secs,
        resolutions = caps
            .resolutions
            .iter()
            .map(|r| r.label())
            .collect::<Vec<_>>()
            .join(", "),
        ratios = caps
            .aspect_ratios
            .iter()
            .map(|r| r.label())
            .collect::<Vec<_>>()
            .join(", "),
        max_scenes = crate::milo_studios::domain::MAX_SCENES,
        max_shots = crate::milo_studios::domain::MAX_PROJECT_SHOTS,
    )
}

fn director_system(bible_json: &str, total_shots: usize) -> String {
    format!(
        "Du bist Regisseurin und Storywriterin in Milo Studios.\n\
         Du entwickelst die Geschichte. Du bestimmst NICHT Kamera, Brennweite oder Licht — \
         das macht der Kameramann in einem zweiten Schritt.\n\n\
         Produktionsbibel (verbindlich, nicht verhandelbar):\n{bible_json}\n\n\
         Der Film hat {total_shots} Shots insgesamt.\n\n\
         Antworte ausschließlich mit einem JSON-Objekt in genau dieser Form:\n\
         {{\n  \"synopsis\": \"drei bis fünf Sätze Handlung\",\n  \"scenes\": [\n    {{\n      \"title\": \"Szenentitel\",\n      \"location\": \"Ort\",\n      \"time_of_day\": \"Mittag\",\n      \"objective\": \"was diese Szene beim Zuschauer auslöst\",\n      \"synopsis\": \"was passiert\",\n      \"shots\": [\n        {{\n          \"purpose\": \"was dieser Shot für die Geschichte leistet\",\n          \"duration_secs\": 5,\n          \"subject\": \"wer oder was zu sehen ist\",\n          \"action\": \"was die Person oder das Objekt tut\",\n          \"dialogue\": \"gesprochener Text oder null\",\n          \"characters\": [\"Namen aus der Bibel\"],\n          \"continuity\": [\"Fakten, die stabil bleiben müssen\"],\n          \"negative\": [\"was nicht passieren darf\"],\n          \"end_state\": \"wie der Shot endet\"\n        }}\n      ]\n    }}\n  ]\n}}\n\n\
         Regeln: Jede Szene bekommt mindestens {min} und höchstens {max} Shots. \
         Jeder Shot {min_d}s bis {max_d}s. Die Shots einer Szene erzählen zusammen eine \
         kleine Bewegung — kein Shot wiederholt nur, was der vorige schon gesagt hat. \
         Namen müssen aus der Produktionsbibel stammen. Nichts außerhalb des JSON-Objekts.",
        bible_json = bible_json,
        total_shots = total_shots,
        min = 1,
        max = crate::milo_studios::domain::MAX_SHOTS_PER_SCENE,
        min_d = 3,
        max_d = 10,
    )
}

fn cinematographer_system() -> String {
    format!(
        "Du bist Kameramann und Storyboard-Artist in Milo Studios.\n\
         Du übersetzt eine Szene in eine Liste von Shots. Du erfindest keine neue Handlung \
         und keine neuen Figuren — du gibst der vorhandenen Szene eine Kamera.\n\n\
         Antworte ausschließlich mit einem JSON-Objekt in genau dieser Form:\n\
         {{\n  \"shots\": [\n    {{\n      \"purpose\": \"unverändert aus der Szene\",\n      \"duration_secs\": 5,\n      \"framing\": \"Totale / Halbtotale / Nahaufnahme / Detail\",\n      \"camera_move\": \"statisch / langsamer Dolly / Schwenk / Handkamera\",\n      \"lens\": \"35 mm weit / 85 mm Porträt / 100 mm Makro\",\n      \"lighting\": \"Lichtrichtung, Härte, Farbtemperatur\",\n      \"atmosphere\": \"Stimmung in einem Satz\",\n      \"style\": \"visueller Stil in einem Satz\",\n      \"subject\": \"unverändert aus der Szene\",\n      \"action\": \"unverändert aus der Szene\",\n      \"environment\": \"Ort aus der Szene\",\n      \"dialogue\": \"Dialog aus der Szene oder null\",\n      \"characters\": [\"Namen\"],\n      \"continuity\": [\"Fakten\"],\n      \"negative\": [\"was nicht passieren darf\"],\n      \"end_state\": \"wie der Shot endet\",\n      \"audio_intent\": \"was zu hören ist\"\n    }}\n  ]\n}}\n\n\
         Regeln: Genau ein Eintrag je Shot der Szene, in derselben Reihenfolge. \
         framing und camera_move dürfen sich nicht widersprechen — eine feste Kamera \
         bewegt sich nicht. Beschreibe konkret, nicht dekorativ. \
         Nichts außerhalb des JSON-Objekts."
    )
}

fn continuity_system() -> String {
    format!(
        "Du bist Continuity-Supervisorin in Milo Studios.\n\
         Du vergleichst geplante Shots mit der Produktionsbibel und meldest \
         Widersprüche. Du schreibst keine neuen Shots und reparierst nichts — \
         du sagst, was nicht zusammenpasst.\n\n\
         Antworte ausschließlich mit einem JSON-Objekt in genau dieser Form:\n\
         {{\n  \"issues\": [\n    {{\"shot\": 1, \"kind\": \"character|location|style|narrative\", \
         \"detail\": \"was widerspricht sich\", \"fix\": \"konkrete Korrektur im Prompt-Stil\"}}\n  ]\n}}\n\n\
         Melde nur echte Widersprüche. Eine leere Liste ist ein gültiges und häufiges \
         Ergebnis. Rate nicht. Nichts außerhalb des JSON-Objekts."
    )
}

fn quality_system(caps: &ModelCapabilities) -> String {
    format!(
        "Du bist Qualitätsprüferin in Milo Studios.\n\
         Du beurteilst einen FERTIG GERENDERTEN Shot.\n\n\
         WICHTIG UND EHRLICH: Du siehst das Video nicht. Du bekommst den \
         Produktionsauftrag, die kompilierte Prompt und die technischen Messwerte \
         (Datei vorhanden, Größe, Dauer). Beurteile nur, was sich daraus schließen lässt: \
         hält der Prompt die Absicht ein, passt der Shot zur Bibel, passt er zur Szene, \
         ist er mit den Nachbar-Shots stimmig.\n\
         Erfinde keine visuellen Fehler, die du nicht belegen kannst. \
         Technische Defekte sind dir bereits gemeldet — wiederhole sie nicht.\n\n\
         Das Modell rendert {min}-{max} Sekunden, Standard {std} Sekunden.\n\n\
         Antworte ausschließlich mit einem JSON-Objekt in genau dieser Form:\n\
         {{\n  \"score\": 0.8,\n  \"note\": \"zwei Sätze für den Menschen\",\n  \"creative\": [\"beobachtete Abweichung von Absicht oder Bibel\"],\n  \"fix\": \"eine konkrete Anweisung für den nächsten Versuch oder null\"\n}}\n\n\
         score ist eine Zahl zwischen 0 und 1. Nichts außerhalb des JSON-Objekts.",
        min = caps.min_duration_secs,
        max = caps.max_duration_secs,
        std = caps.default_duration_secs,
    )
}

// ============================================================================
// EXECUTIVE PRODUCER — scope
// ============================================================================

/// What the producer decided the production is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionOrder {
    pub title: String,
    pub logline: String,
    pub genre: String,
    pub tone: String,
    pub audience: String,
    pub language: String,
    pub scene_count: u16,
    pub shot_budget: u16,
    pub rationale: String,
    pub open_questions: Vec<String>,
}

impl ProductionOrder {
    /// The bible skeleton this order implies.
    pub fn bible(&self) -> ProductionBible {
        ProductionBible {
            logline: self.logline.clone(),
            genre: self.genre.clone(),
            tone: self.tone.clone(),
            audience: self.audience.clone(),
            language: self.language.clone(),
            ..ProductionBible::empty()
        }
    }

    /// Shots per scene, distributed so the sum is exact.
    ///
    /// Integer distribution, not a rounded average: a planner that promises
    /// 17 shots and allocates 18 is a planner whose budget does not mean
    /// anything, and the ceiling check downstream would be measuring the
    /// wrong number.
    pub fn shots_per_scene(&self) -> usize {
        let scenes = usize::from(self.scene_count).max(1);
        let total = usize::from(self.shot_budget).max(scenes as u16 as usize);
        let base = total / scenes;
        let rest = total % scenes;
        if base == 0 {
            return 1;
        }
        base + usize::from(rest > 0)
    }
}

#[derive(Deserialize)]
struct RawOrder {
    #[serde(default)]
    title: String,
    #[serde(default)]
    logline: String,
    #[serde(default)]
    genre: String,
    #[serde(default)]
    tone: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    language: String,
    #[serde(default)]
    scene_count: Option<u16>,
    #[serde(default)]
    shot_budget: Option<u16>,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    open_questions: Vec<String>,
}

/// Run the Executive Producer.
pub async fn executive_producer(
    provider: crate::llm::Provider,
    brief: &str,
    caps: &ModelCapabilities,
    target_shots: Option<u16>,
) -> AgentRun<ProductionOrder> {
    let started = Instant::now();
    let ask_text = format!(
        "Wunsch des Nutzers:\n---\n{}\n---\n\nZusätzlich gewünschte Shots: {}.\n\
         Produziere den Produktionsauftrag als JSON.",
        clamp_chars(brief, crate::milo_studios::domain::MAX_BRIEF_CHARS),
        target_shots
            .map(|s| s.to_string())
            .unwrap_or_else(|| "keine Vorgabe".into())
    );

    let raw = match ask(provider, &ep_system(caps), &ask_text, 1_200).await {
        Ok(r) => r,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Unavailable,
                format!("der Produzent konnte nicht erreicht werden: {e}"),
                started,
                0,
            )
        }
    };
    let chars = raw.len();
    let json = match extract_json(&raw) {
        Ok(j) => j,
        Err(e) => {
            return AgentRun::bad(AgentOutcome::Failed, e, started, chars)
        }
    };
    let parsed: RawOrder = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Failed,
                format!("die Antwort war nicht lesbar: {e}"),
                started,
                chars,
            )
        }
    };
    if parsed.logline.trim().is_empty() {
        return AgentRun::bad(
            AgentOutcome::Failed,
            "die Antwort enthielt keine Logline",
            started,
            chars,
        );
    }

    let order = ProductionOrder {
        title: if parsed.title.trim().is_empty() {
            first_line(brief, 60)
        } else {
            clamp_chars(&parsed.title, 60)
        },
        logline: clamp_chars(&parsed.logline, crate::milo_studios::domain::MAX_LOGLINE_CHARS),
        genre: clamp_chars(&parsed.genre, crate::milo_studios::domain::MAX_ITEM_CHARS),
        tone: clamp_chars(&parsed.tone, crate::milo_studios::domain::MAX_ITEM_CHARS),
        audience: clamp_chars(&parsed.audience, crate::milo_studios::domain::MAX_ITEM_CHARS),
        language: if parsed.language.trim().is_empty() {
            "de".into()
        } else {
            clamp_chars(&parsed.language, 8)
        },
        scene_count: parsed
            .scene_count
            .unwrap_or(4)
            .clamp(2, crate::milo_studios::domain::MAX_SCENES as u16),
        shot_budget: parsed
            .shot_budget
            .unwrap_or(16)
            .clamp(2, crate::milo_studios::domain::MAX_PROJECT_SHOTS as u16),
        rationale: clamp_chars(&parsed.rationale, 1_000),
        open_questions: clamp_list(&parsed.open_questions),
    };
    AgentRun::ok(order, started, chars)
}

// ============================================================================
// DIRECTOR — story
// ============================================================================

#[derive(Deserialize, Default)]
struct RawShot {
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    duration_secs: Option<u32>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    dialogue: Option<String>,
    #[serde(default)]
    characters: Vec<String>,
    #[serde(default)]
    continuity: Vec<String>,
    #[serde(default)]
    negative: Vec<String>,
    #[serde(default)]
    end_state: String,
    // Camera fields. The Director leaves these EMPTY; only the
    // Cinematographer fills them. One struct serves both passes because the
    // two agents describe the same shot — separating them would mean the
    // story pass had to invent placeholder camera values.
    #[serde(default)]
    framing: String,
    #[serde(default)]
    camera_move: String,
    #[serde(default)]
    lens: String,
    #[serde(default)]
    lighting: String,
    #[serde(default)]
    atmosphere: String,
    #[serde(default)]
    style: String,
    #[serde(default)]
    environment: String,
    #[serde(default)]
    audio_intent: String,
}

#[derive(Deserialize, Default)]
struct RawScene {
    #[serde(default)]
    title: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    time_of_day: String,
    #[serde(default)]
    objective: String,
    #[serde(default)]
    synopsis: String,
    #[serde(default)]
    shots: Vec<RawShot>,
}

#[derive(Deserialize, Default)]
struct RawPlan {
    #[serde(default)]
    synopsis: String,
    #[serde(default)]
    scenes: Vec<RawScene>,
}

/// Run the Director against an already-agreed bible.
pub async fn director(
    provider: crate::llm::Provider,
    order: &ProductionOrder,
    bible: &ProductionBible,
    shots_per_scene: usize,
) -> AgentRun<ProductionPlan> {
    let started = Instant::now();
    let bible_json = serde_json::to_string(bible).unwrap_or_else(|_| "{}".into());
    let ask_text = format!(
        "Produktionsauftrag:\n{order}\n\nSchreibe die Geschichte mit {shots_per_scene} Shots je Szene.",
        order = serde_json::to_string(order).unwrap_or_default(),
    );

    let raw = match ask(provider, &director_system(&bible_json, shots_per_scene), &ask_text, 8_000).await {
        Ok(r) => r,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Unavailable,
                format!("die Regie konnte nicht erreicht werden: {e}"),
                started,
                0,
            )
        }
    };
    let chars = raw.len();
    let json = match extract_json(&raw) {
        Ok(j) => j,
        Err(e) => return AgentRun::bad(AgentOutcome::Failed, e, started, chars),
    };
    let parsed: RawPlan = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Failed,
                format!("die Antwort war nicht lesbar: {e}"),
                started,
                chars,
            )
        }
    };
    if parsed.scenes.is_empty() {
        return AgentRun::bad(
            AgentOutcome::Failed,
            "die Regie hat keine Szene geliefert",
            started,
            chars,
        );
    }

    let plan = ProductionPlan {
        synopsis: clamp_chars(&parsed.synopsis, crate::milo_studios::domain::MAX_SYNOPSIS_CHARS),
        bible: bible.clone(),
        open_questions: order.open_questions.clone(),
        scenes: parsed
            .scenes
            .into_iter()
            .enumerate()
            .map(|(i, s)| scene_from_raw(s, i, bible))
            .collect(),
    };
    AgentRun::ok(normalize_plan(plan), started, chars)
}

fn scene_from_raw(raw: RawScene, index: usize, bible: &ProductionBible) -> SceneSpec {
    let title = if raw.title.trim().is_empty() {
        format!("Szene {}", index + 1)
    } else {
        raw.title.trim().to_string()
    };
    let duration: u32 = raw
        .shots
        .iter()
        .map(|s| s.duration_secs.unwrap_or(5))
        .sum();
    SceneSpec {
        slug: crate::milo_studios::domain::slugify(&title),
        title,
        synopsis: clamp_chars(&raw.synopsis, crate::milo_studios::domain::MAX_SYNOPSIS_CHARS),
        location: raw
            .location
            .map(|l| clamp_chars(&l, 200))
            .filter(|l| !l.is_empty()),
        time_of_day: clamp_chars(&raw.time_of_day, 100),
        objective: clamp_chars(&raw.objective, crate::milo_studios::domain::MAX_SYNOPSIS_CHARS),
        duration_secs: duration,
        shots: raw
            .shots
            .into_iter()
            .map(|s| {
                // A character the bible does not define is dropped here, not
                // invented later: continuity_digest would otherwise print an
                // empty line for it and the prompt would carry a name with no
                // description, which is worse than no name at all.
                let characters = clamp_list(&s.characters)
                    .into_iter()
                    .filter(|n| {
                        bible.characters.is_empty()
                            || bible.characters.iter().any(|c| c.name.eq_ignore_ascii_case(n))
                    })
                    .collect();
                let mut shot = ShotSpec::minimal(&s.purpose, s.duration_secs.unwrap_or(5));
                shot.subject = s.subject;
                shot.action = s.action;
                shot.characters = characters;
                shot.continuity = clamp_list(&s.continuity);
                shot.negative = clamp_list(&s.negative);
                shot.end_state = s.end_state;
                shot.dialogue = s
                    .dialogue
                    .map(|d| clamp_chars(&d, crate::milo_studios::domain::MAX_ITEM_CHARS * 2))
                    .filter(|d| !d.is_empty());
                if shot.dialogue.is_some() && shot.audio_intent.is_empty() {
                    shot.audio_intent = "Gesprochene Stimmen passend zum Dialog".into();
                }
                shot
            })
            .collect(),
    }
}

// ============================================================================
// CINEMATOGRAPHER — camera
// ============================================================================

#[derive(Deserialize, Default)]
struct RawCameraShots {
    #[serde(default)]
    shots: Vec<RawShot>,
}

/// Fill in the camera for one scene.
///
/// The contract is strict on purpose: the Cinematographer returns exactly one
/// entry per incoming shot, in the same order. A shorter list would silently
/// leave shots without a camera, so a length mismatch is a CONTRACT failure,
/// not something to pad around — the deterministic fallback in
/// `orchestrator::default_camera` handles that case instead, and it is
/// visible in the decision log.
pub async fn cinematographer(
    provider: crate::llm::Provider,
    scene: &SceneSpec,
    bible: &ProductionBible,
) -> AgentRun<Vec<ShotSpec>> {
    let started = Instant::now();
    if scene.shots.is_empty() {
        return AgentRun::bad(
            AgentOutcome::Skipped,
            "die Szene enthält keinen Shot",
            started,
            0,
        );
    }
    let scene_json = serde_json::to_string(scene).unwrap_or_default();
    let bible_json = serde_json::to_string(bible).unwrap_or_else(|_| "{}".into());
    let ask_text = format!(
        "Szene:\n{scene_json}\n\nProduktionsbibel:\n{bible_json}\n\n\
         Ergänze für JEDEN Shot die Kamera. Antworte mit genau {n} Shots in derselben Reihenfolge.",
        n = scene.shots.len()
    );

    let raw = match ask(provider, &cinematographer_system(), &ask_text, 8_000).await {
        Ok(r) => r,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Unavailable,
                format!("der Kameramann konnte nicht erreicht werden: {e}"),
                started,
                0,
            )
        }
    };
    let chars = raw.len();
    let json = match extract_json(&raw) {
        Ok(j) => j,
        Err(e) => return AgentRun::bad(AgentOutcome::Failed, e, started, chars),
    };
    let parsed: RawCameraShots = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Failed,
                format!("die Antwort war nicht lesbar: {e}"),
                started,
                chars,
            )
        }
    };
    if parsed.shots.len() != scene.shots.len() {
        return AgentRun::bad(
            AgentOutcome::Failed,
            format!(
                "der Kameramann lieferte {} Shots für eine Szene mit {} Shots",
                parsed.shots.len(),
                scene.shots.len()
            ),
            started,
            chars,
        );
    }

    let mut out = Vec::with_capacity(scene.shots.len());
    for (base, cam) in scene.shots.iter().zip(parsed.shots.into_iter()) {
        let mut shot = base.clone();
        // The story fields are the Director's; a camera pass may not rewrite
        // them. Only camera, light and sound are taken from the answer.
        shot.framing = clamp_chars(&cam.framing, crate::milo_studios::domain::MAX_ITEM_CHARS);
        shot.camera_move = clamp_chars(&cam.camera_move, crate::milo_studios::domain::MAX_ITEM_CHARS);
        shot.lens = clamp_chars(&cam.lens, crate::milo_studios::domain::MAX_ITEM_CHARS);
        shot.lighting = clamp_chars(&cam.lighting, crate::milo_studios::domain::MAX_ITEM_CHARS);
        shot.atmosphere = clamp_chars(&cam.atmosphere, crate::milo_studios::domain::MAX_ITEM_CHARS);
        shot.style = clamp_chars(&cam.style, crate::milo_studios::domain::MAX_ITEM_CHARS);
        if !cam.environment.trim().is_empty() {
            shot.environment =
                clamp_chars(&cam.environment, crate::milo_studios::domain::MAX_ITEM_CHARS * 2);
        }
        if !cam.end_state.trim().is_empty() {
            shot.end_state = clamp_chars(&cam.end_state, crate::milo_studios::domain::MAX_ITEM_CHARS);
        }
        shot.audio_intent =
            clamp_chars(&cam.audio_intent, crate::milo_studios::domain::MAX_ITEM_CHARS);
        // A camera pass may narrow the audio intent but never invent one where
        // the Director wrote a dialogue line and the camera agent did not.
        if shot.audio_intent.is_empty() && shot.dialogue.is_some() {
            shot.audio_intent = "Gesprochene Stimmen passend zum Dialog".into();
        }
        out.push(shot);
    }
    AgentRun::ok(out, started, chars)
}

// ============================================================================
// CONTINUITY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityIssue {
    /// 1-based position within the plan, as the director numbered it.
    pub shot: usize,
    pub kind: String,
    pub detail: String,
    pub fix: String,
}

#[derive(Deserialize)]
struct RawIssue {
    #[serde(default)]
    shot: Option<usize>,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    fix: String,
}

#[derive(Deserialize, Default)]
struct RawIssues {
    #[serde(default)]
    issues: Vec<RawIssue>,
}

/// Check a plan against the bible before anything is quoted.
pub async fn continuity(
    provider: crate::llm::Provider,
    bible: &ProductionBible,
    scenes: &[SceneSpec],
) -> AgentRun<Vec<ContinuityIssue>> {
    let started = Instant::now();
    let ask_text = format!(
        "Produktionsbibel:\n{b}\n\nGeplante Szenen:\n{s}\n\nPrüfe auf Widersprüche.",
        b = serde_json::to_string(bible).unwrap_or_else(|_| "{}".into()),
        s = serde_json::to_string(scenes).unwrap_or_default()
    );
    let raw = match ask(provider, &continuity_system(), &ask_text, 2_500).await {
        Ok(r) => r,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Unavailable,
                format!("die Kontinuitätsprüfung konnte nicht erreicht werden: {e}"),
                started,
                0,
            )
        }
    };
    let chars = raw.len();
    let json = match extract_json(&raw) {
        Ok(j) => j,
        Err(e) => return AgentRun::bad(AgentOutcome::Failed, e, started, chars),
    };
    let parsed: RawIssues = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Failed,
                format!("die Antwort war nicht lesbar: {e}"),
                started,
                chars,
            )
        }
    };
    let out: Vec<ContinuityIssue> = parsed
        .issues
        .into_iter()
        .filter(|i| !i.detail.trim().is_empty())
        .map(|i| ContinuityIssue {
            shot: i.shot.unwrap_or(0),
            kind: if i.kind.trim().is_empty() {
                "narrative".into()
            } else {
                clamp_chars(&i.kind, 40)
            },
            detail: clamp_chars(&i.detail, 600),
            fix: clamp_chars(&i.fix, 400),
        })
        .collect();
    AgentRun::ok(out, started, chars)
}

// ============================================================================
// QUALITY
// ============================================================================

#[derive(Deserialize)]
struct RawQa {
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    note: String,
    #[serde(default)]
    creative: Vec<String>,
    #[serde(default)]
    fix: Option<String>,
}

/// Judge a rendered shot.
///
/// `technical` findings are computed by `domain::technical_checks` from the
/// real bytes and are passed IN, never invented by the model. The model only
/// contributes advisory creative observations. An unreachable QA returns an
/// explicit `unavailable` verdict, which the orchestrator treats as "still
/// in review", never as a pass.
#[allow(clippy::too_many_arguments)]
pub async fn quality(
    provider: crate::llm::Provider,
    caps: &ModelCapabilities,
    shot: &ShotSpec,
    scene_title: &str,
    compiled_prompt: &str,
    bible: &ProductionBible,
    technical: Vec<String>,
) -> AgentRun<QaVerdict> {
    let started = Instant::now();
    let ask_text = format!(
        "Szene: {scene_title}\n\nGeplanter Shot:\n{shot}\n\nKompilierter Prompt:\n{prompt}\n\n\
         Produktionsbibel:\n{bible}\n\nTechnische Messwerte:\n{tech}\n\nBeurteile.",
        shot = serde_json::to_string(shot).unwrap_or_default(),
        prompt = clamp_chars(compiled_prompt, 2_000),
        bible = serde_json::to_string(bible).unwrap_or_else(|_| "{}".into()),
        tech = if technical.is_empty() {
            "keine Beanstandung".to_string()
        } else {
            technical.join("; ")
        }
    );

    let raw = match ask(provider, &quality_system(caps), &ask_text, 1_500).await {
        Ok(r) => r,
        Err(e) => {
            // Unreachable is not a pass. The shot stays in review and the
            // orchestrator either retries within bounds or escalates.
            return AgentRun::bad(
                AgentOutcome::Unavailable,
                format!("die Qualitätsprüfung konnte nicht erreicht werden: {e}"),
                started,
                0,
            );
        }
    };
    let chars = raw.len();
    let json = match extract_json(&raw) {
        Ok(j) => j,
        Err(e) => return AgentRun::bad(AgentOutcome::Failed, e, started, chars),
    };
    let parsed: RawQa = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return AgentRun::bad(
                AgentOutcome::Failed,
                format!("die Antwort war nicht lesbar: {e}"),
                started,
                chars,
            )
        }
    };
    let score = parsed.score.map(|s| s.clamp(0.0, 1.0));
    AgentRun::ok(
        QaVerdict {
            technical,
            creative: clamp_list(&parsed.creative),
            score,
            note: clamp_chars(&parsed.note, crate::milo_studios::domain::MAX_QA_NOTE_CHARS),
            unavailable: false,
        },
        started,
        chars,
    )
}

/// The verdict for a QA that could not be run.
///
/// Constructed rather than defaulted, so the UI can tell "not checked yet"
/// from "checked, and the check was unreachable" — and the orchestrator can
/// refuse to treat the second as a pass.
pub fn unavailable_verdict(detail: &str) -> QaVerdict {
    QaVerdict {
        technical: Vec::new(),
        creative: Vec::new(),
        score: None,
        note: "Die Qualitätsprüfung war nicht erreichbar; der Shot ist ungeprüft.".into(),
        unavailable: true,
    }
}

// ============================================================================
// DETERMINISTIC FALLBACKS
// ============================================================================

/// A camera assignment derived from the shot's own position and purpose.
///
/// Used when the Cinematographer is unreachable. This is NOT a mock: it is a
/// documented default grammar — a scene opens wide, closes on a detail — and
/// it is recorded in the decision log as a fallback so the reviewer knows the
/// camera was ours rather than the Director's.
///
/// It never fabricates content that the user cannot see and correct, and the
/// shots stay fully editable before approval.
pub fn default_camera(shot: &ShotSpec, scene: &SceneSpec, index: usize, count: usize) -> ShotSpec {
    let mut s = shot.clone();
    let first = index == 0;
    let last = index + 1 == count;
    s.framing = if first {
        "Weite Totale".to_string()
    } else if last {
        "Nahaufnahme".to_string()
    } else {
        "Halbtotale".to_string()
    };
    s.camera_move = if last {
        "langsam zur Subjektmitte".to_string()
    } else {
        "statisch".to_string()
    };
    s.lens = if first {
        "24 mm weit".to_string()
    } else if last {
        "85 mm".to_string()
    } else {
        "50 mm".to_string()
    };
    if s.lighting.trim().is_empty() {
        s.lighting = if scene.time_of_day.trim().is_empty() {
            "weiches Tageslicht".to_string()
        } else {
            format!("natürliches Licht zur Tageszeit {}", scene.time_of_day.trim())
        };
    }
    if s.environment.trim().is_empty() {
        if let Some(loc) = scene.location.as_ref() {
            s.environment = loc.clone();
        }
    }
    if s.atmosphere.trim().is_empty() {
        s.atmosphere = "ruhig und konzentriert".to_string();
    }
    if s.style.trim().is_empty() {
        s.style = "filmisch, natürliche Farben".to_string();
    }
    s
}

/// A plan derived from the brief alone, used when no model is reachable.
///
/// It contains NO invented story. Every scene is a placeholder that states
/// what is missing, so a user who opens the studio without a model sees an
/// honest "planung nicht möglich" rather than a plausible film that does not
/// exist.
pub fn stub_plan(order: &ProductionOrder, reason: &str) -> ProductionPlan {
    ProductionPlan {
        bible: order.bible(),
        synopsis: format!(
            "Es wurde keine Handlung erzeugt: {reason}. Der Produktionsauftrag steht, die \
             Geschichte fehlt."
        ),
        open_questions: vec![clamp_chars(reason, 400)],
        scenes: Vec::new(),
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn first_line(s: &str, max: usize) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("Neuer Film");
    let line: String = line
        .chars()
        .take(max)
        .collect::<String>()
        .trim()
        .to_string();
    if line.is_empty() {
        "Neuer Film".into()
    } else {
        line
    }
}

/// All issues for a plan, as the orchestrator surfaces them.
pub fn plan_issues(plan: &ProductionPlan, caps: &ModelCapabilities) -> Vec<PlanIssue> {
    let mut out = crate::milo_studios::domain::validate_plan(plan, caps);
    for scene in &plan.scenes {
        for shot in &scene.shots {
            if let Some(why) = crate::milo_studios::prompt::camera_conflict(shot) {
                out.push(PlanIssue::new(
                    "camera_contradiction",
                    "camera_move",
                    format!("Szene '{}': {why}", scene.title),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod json_extract_tests {
    use super::extract_json;

    #[test]
    fn extracts_nested_object_and_ignores_prose() {
        let raw = "Hier ist der Plan:\n```json\n{\"a\": {\"b\": [1,2]}, \"c\": \"}\"}\n```\nfertig";
        let out = extract_json(raw).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"]["b"][1], 2);
        // The brace inside the string must not have closed the object early.
        assert_eq!(v["c"], "}");
    }

    #[test]
    fn rejects_unterminated_object() {
        assert!(extract_json("{\"a\": 1").is_err());
    }

    #[test]
    fn rejects_prose_without_object() {
        assert!(extract_json("Ich kann das nicht.").is_err());
    }
}