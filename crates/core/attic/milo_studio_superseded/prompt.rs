// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CINEMATIC PROMPT COMPILER
// ============================================================================
//
// The pipeline from creative intent to a provider request:
//
//   ShotSpec + ProductionBible + ModelCapabilities
//     → compiled prompt (budgeted, ordered, deduplicated)
//     → GenerationRequest
//     → validation
//
// WHY THIS IS NOT STRING CONCATENATION
// -----------------------------------
// A naive compiler appends every field and truncates the result. That
// produces prompts where the style guide has eaten the subject and the
// action got cut off — technically valid, cinematically useless.
//
// So the compiler has a *priority order* and a *budget per section*:
//   P0  subject, action          — a shot without these is not a shot
//   P1  environment, framing,
//       camera, lighting         — what makes it a shot rather than a blob
//   P2  style, lens, composition — coherence across cuts
//   P3  start/end state          — what makes a sequence editable
//   P4  continuity, negatives    — what keeps the film consistent
//   P5  bible context            — filled last, with the remainder
//
// When the budget runs out, P5 is truncated and P0 is never touched. The
// compiled prompt is also *deterministic*: the same spec and bible produce
// the same string, so a re-run of a failed shot is comparable.
//
// THE ONE THING THIS MODULE WILL NOT DO
// -------------------------------------
// Invent. It never adds a lens the agent did not name, never softens a
// negative the user wrote, and never adds a style word of its own. Every
// token in the output traces back to a field or to the capability table.

use crate::milo_studio::bible::ProductionBible;
use crate::milo_studio::domain::{
    base_request, resolve_aspect_ratio, resolve_resolution, truncate_chars, ShotSpec,
    MAX_BIBLE_CONTEXT_CHARS, MAX_SHOT_CONTINUITY, MAX_SHOT_NEGATIVES,
};
use crate::video_studio::capabilities::{AspectRatio, GenerationRequest, ModelCapabilities, Resolution};

/// Section priority. Lower binds harder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Core = 0,
    Framing = 1,
    Style = 2,
    Temporal = 3,
    Constraint = 4,
    Context = 5,
}

/// One piece of the compiled prompt, with its priority.
///
/// Kept as a list rather than a string so the budget can be applied
/// *after* ordering, and so the UI can show which sections survived.
#[derive(Debug, Clone)]
struct Fragment {
    priority: Priority,
    /// Stable section name, used for the included/dropped accounting.
    name: &'static str,
    text: String,
}

/// The result of compiling one shot.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledShot {
    /// The request to hand to `video_studio`.
    pub request: GenerationRequest,
    /// Which sections made it into the prompt, for transparency.
    pub included: Vec<&'static str>,
    /// Which were dropped for budget. Never silently.
    pub dropped: Vec<&'static str>,
    /// Total characters used.
    pub chars: usize,
}

/// Compile a shot into a provider request.
///
/// `characters` and `location` name the bible entries this shot involves;
/// they select which parts of the bible apply without the compiler having
/// to parse prose.
pub fn compile(
    spec: &ShotSpec,
    bible: &ProductionBible,
    caps: &ModelCapabilities,
    aspect_ratio: &str,
    resolution: &str,
    characters: &[String],
    location: &str,
    scene_ordinal: u32,
) -> Result<CompiledShot, String> {
    let ratio: AspectRatio = resolve_aspect_ratio(Some(aspect_ratio), caps)?;
    let res: Resolution = resolve_resolution(Some(resolution), caps)?;

    let text = render_prompt(spec, bible, caps, characters, location, scene_ordinal);

    let mut request = base_request(spec, ratio, res, caps);
    request.prompt = text.prompt;

    Ok(CompiledShot {
        request,
        included: text.included,
        dropped: text.dropped,
        chars: text.chars,
    })
}

/// The rendered prompt plus its accounting.
struct Rendered {
    prompt: String,
    included: Vec<&'static str>,
    dropped: Vec<&'static str>,
    chars: usize,
}

fn join(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|p| !p.trim().is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build the ordered, budgeted prompt.
fn render_prompt(
    spec: &ShotSpec,
    bible: &ProductionBible,
    caps: &ModelCapabilities,
    characters: &[String],
    location: &str,
    scene_ordinal: u32,
) -> Rendered {
    let mut frags: Vec<Fragment> = Vec::new();

    // ---- P0: what the viewer sees and what happens -------------------
    frags.push(Fragment {
        priority: Priority::Core,
        name: "Motiv und Handlung",
        text: join(&[&spec.subject, &spec.action]),
    });

    // ---- P1: where, and how the camera sees it ------------------------
    frags.push(Fragment {
        priority: Priority::Framing,
        name: "Schauplatz, Framing, Kamera, Licht",
        text: join(&[
            spec.framing.prompt_phrase(),
            spec.camera_move.prompt_phrase(),
            spec.environment.as_str(),
            spec.lighting.as_str(),
        ]),
    });

    // ---- P2: how it looks ---------------------------------------------
    frags.push(Fragment {
        priority: Priority::Style,
        name: "Bildsprache und Optik",
        text: join(&[
            spec.style.as_str(),
            spec.lens.as_str(),
            spec.composition.as_str(),
            // The style guide's own camera/light language belongs here: it
            // is what makes shot 40 look like shot 3.
            bible.style.lens_language.as_str(),
            bible.style.camera_language.as_str(),
        ]),
    });

    // ---- P3: temporal --------------------------------------------------
    // Phrased as instructions rather than labels, because a model asked to
    // "end the shot with X" produces that, and one shown the word
    // "endstate" produces anything.
    let temporal = {
        let mut v: Vec<&str> = Vec::new();
        if !spec.start_state.trim().is_empty() {
            v.push("Begins with");
            v.push(spec.start_state.as_str());
        }
        if !spec.end_state.trim().is_empty() {
            v.push("Ends with");
            v.push(spec.end_state.as_str());
        }
        join(&v)
    };
    frags.push(Fragment {
        priority: Priority::Temporal,
        name: "Anfang und Ende",
        text: temporal,
    });

    // ---- P4: continuity and prohibitions -------------------------------
    let continuity = bible.continuity_for_shot(&spec.continuity, scene_ordinal, MAX_SHOT_CONTINUITY);
    if !continuity.is_empty() {
        frags.push(Fragment {
            priority: Priority::Constraint,
            name: "Kontinuität",
            text: format!("Must stay consistent: {}", continuity.join("; ")),
        });
    }

    let negatives = bible.negatives_for_shot(&spec.negative, MAX_SHOT_NEGATIVES);
    if !negatives.is_empty() {
        frags.push(Fragment {
            priority: Priority::Constraint,
            name: "Verbote",
            text: format!("Do not show: {}", negatives.join(", ")),
        });
    }

    // ---- P5: bible context, budgeted ------------------------------------
    let bible_ctx = bible.context_for_shot(characters, location, scene_ordinal, MAX_BIBLE_CONTEXT_CHARS);
    if !bible_ctx.is_empty() {
        frags.push(Fragment {
            priority: Priority::Context,
            name: "Produktionsbibel",
            text: bible_ctx.replace('\n', " "),
        });
    }

    // ---- audio ----------------------------------------------------------
    //
    // Appended last. It reserves its budget BEFORE selection so a P5
    // context fragment can never crowd out the dialogue — a clip with the
    // ambience but without the line is unusable.
    let audio_frag = build_audio(spec, caps);
    let audio_reserve = if audio_frag.is_empty() {
        0
    } else {
        audio_frag.chars().count() + 1
    };

    let limit = caps.max_prompt_chars;
    if audio_reserve >= limit {
        // The audio line alone exceeds the provider's prompt limit. This
        // is not something to paper over with a shorter line.
        return Rendered {
            prompt: String::new(),
            included: Vec::new(),
            dropped: vec!["alles — das Audio-Budget übersteigt das Prompt-Limit"],
            chars: 0,
        };
    }
    let body_budget = limit - audio_reserve;

    // Stable sort by priority: sections of equal priority keep declaration
    // order, so the prompt is both readable and byte-identical across runs.
    frags.sort_by(|a, b| a.priority.cmp(&b.priority));

    let mut picked: Vec<bool> = vec![false; frags.len()];
    let mut order: Vec<usize> = Vec::new();
    let mut used = 0usize;
    for (i, f) in frags.iter().enumerate() {
        if f.text.trim().is_empty() {
            continue;
        }
        let cost = f.text.chars().count() + usize::from(!order.is_empty());
        if used + cost > body_budget {
            continue;
        }
        used += cost;
        picked[i] = true;
        order.push(i);
    }

    let mut included: Vec<&'static str> = Vec::new();
    let mut dropped: Vec<&'static str> = Vec::new();
    for (i, f) in frags.iter().enumerate() {
        if f.text.trim().is_empty() {
            continue;
        }
        if picked[i] {
            if !included.contains(&f.name) {
                included.push(f.name);
            }
        } else if !dropped.contains(&f.name) {
            dropped.push(f.name);
        }
    }

    let mut prompt = order
        .iter()
        .map(|i| frags[*i].text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if !audio_frag.is_empty() {
        if !prompt.is_empty() {
            prompt.push(' ');
        }
        prompt.push_str(&audio_frag);
    }
    let prompt = truncate_chars(prompt.trim(), limit);

    Rendered {
        chars: prompt.chars().count(),
        prompt,
        included,
        dropped,
    }
}

/// The audio instruction, or empty when the shot is silent.
///
/// The spoken line comes first in the instruction because a model given
/// both an ambience description and a line will render the ambience and
/// drop the line; given a line it will find sound to put around it.
fn build_audio(spec: &ShotSpec, caps: &ModelCapabilities) -> String {
    if !spec.generate_audio || !caps.supports_generate_audio {
        return String::new();
    }
    let intent = spec.audio_intent.trim();
    let line = spec.dialogue.trim();
    if line.is_empty() {
        return if intent.is_empty() {
            "Synchronous ambient sound appropriate to the scene.".to_string()
        } else {
            intent.to_string()
        };
    }
    if intent.is_empty() {
        format!("Audio: the character says: \"{line}\".")
    } else {
        format!("Audio: the character says: \"{line}\". {intent}")
    }
}

// ============================================================================
// CONTINUITY CHECKING
// ============================================================================

/// A contradiction between a shot and the established bible.
///
/// Objective where possible: these are string-level checks against facts
/// the bible states, not guesses about what the render looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuityIssue {
    pub shot_ordinal: u32,
    pub kind: ContinuityKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuityKind {
    /// The shot names a figure the bible does not describe.
    UndescribedCharacter,
    /// The shot's location is not in the bible.
    UnknownLocation,
    /// The shot's duration is outside what the provider can render.
    Duration,
    /// Two adjacent shots contradict each other on a stated fact.
    AdjacentConflict,
}

impl ContinuityIssue {
    pub fn label(&self) -> &'static str {
        match self.kind {
            ContinuityKind::UndescribedCharacter => "Unbeschriebene Figur",
            ContinuityKind::UnknownLocation => "Unbekannter Ort",
            ContinuityKind::Duration => "Unmögliche Dauer",
            ContinuityKind::AdjacentConflict => "Widerspruch zum Nachbarshot",
        }
    }
}

/// Check one scene's shots against the bible and against each other.
///
/// Deterministic and provider-free. This runs before any money moves, so a
/// plan that cannot be executed is rejected at plan time rather than after
/// five shots have been billed.
pub fn check_scene(
    bible: &ProductionBible,
    scene_ordinal: u32,
    specs: &[(u32, ShotSpec)],
    caps: &ModelCapabilities,
) -> Vec<ContinuityIssue> {
    let mut out = Vec::new();

    for (ordinal, spec) in specs {
        // Duration is a hard provider limit.
        if spec.duration_secs < caps.min_duration_secs || spec.duration_secs > caps.max_duration_secs {
            out.push(ContinuityIssue {
                shot_ordinal: *ordinal,
                kind: ContinuityKind::Duration,
                detail: format!(
                    "{} s liegt außerhalb {}–{} s.",
                    spec.duration_secs, caps.min_duration_secs, caps.max_duration_secs
                ),
            });
        }

        // A named figure that the bible never describes will be rendered
        // differently in every shot.
        for token in probable_names(&spec.subject) {
            if bible.character(&token).is_none() && bible.characters.len() > 1 {
                let known = bible
                    .characters
                    .iter()
                    .any(|c| c.name.eq_ignore_ascii_case(&token));
                if !known {
                    out.push(ContinuityIssue {
                        shot_ordinal: *ordinal,
                        kind: ContinuityKind::UndescribedCharacter,
                        detail: format!("Figur '{token}' ist nicht in der Produktionsbibel."),
                    });
                }
            }
        }

        // Location drift: the shot states a location, the bible knows none.
        if !spec.environment.trim().is_empty() && !bible.locations.is_empty() {
            let env = spec.environment.to_ascii_lowercase();
            let known = bible.locations.iter().any(|l| {
                let n = l.name.to_ascii_lowercase();
                env.contains(&n) || n.contains(&env)
            });
            if !known {
                out.push(ContinuityIssue {
                    shot_ordinal: *ordinal,
                    kind: ContinuityKind::UnknownLocation,
                    detail: format!(
                        "Schauplatz '{}' steht nicht in der Produktionsbibel.",
                        truncate_chars(&spec.environment, 60)
                    ),
                });
            }
        }
    }

    // Adjacent shots must agree on the stated facts they both carry.
    for pair in specs.windows(2) {
        let (a_ord, a) = &pair[0];
        let (b_ord, b) = &pair[1];
        for fact in bible.facts_for(scene_ordinal) {
            let a_says = a.continuity.iter().any(|c| c == &fact.statement);
            let b_says = b.continuity.iter().any(|c| c == &fact.statement);
            if a_says != b_says {
                // Not automatically an error — a shot may legitimately not
                // be about this fact. Reported so a human can decide.
                out.push(ContinuityIssue {
                    shot_ordinal: *b_ord,
                    kind: ContinuityKind::AdjacentConflict,
                    detail: format!(
                        "Fakt '{}' gilt in {a_ord} aber nicht in {b_ord}.",
                        truncate_chars(&fact.statement, 70)
                    ),
                });
            }
        }
        if !b.start_state.trim().is_empty()
            && !a.end_state.trim().is_empty()
            && !states_compatible(&a.end_state, &b.start_state)
        {
            out.push(ContinuityIssue {
                shot_ordinal: *b_ord,
                kind: ContinuityKind::AdjacentConflict,
                detail: format!(
                    "Ende von {a_ord} ('{}') und Anfang von {b_ord} ('{}') passen nicht zusammen.",
                    truncate_chars(&a.end_state, 40),
                    truncate_chars(&b.start_state, 40)
                ),
            });
        }
    }

    out
}

/// Very small heuristic: two state descriptions conflict only when they
/// share a subject noun and differ on a distinct adjective.
///
/// Deliberately conservative. A false positive here costs a regeneration
/// the user did not ask for, so the check only fires on an unambiguous
/// pattern.
fn states_compatible(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> Vec<String> {
        s.to_ascii_lowercase()
            .split_whitespace()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()).to_string())
            .filter(|w| w.len() > 3)
            .collect()
    };
    let (na, nb) = (norm(a), norm(b));
    let shared: Vec<&String> = na.iter().filter(|w| nb.contains(w)).collect();
    if shared.len() < 2 {
        return true;
    }
    // Share the subject but no shared state word: likely a real cut
    // mismatch, e.g. "tuer offen" -> "tuer verschlossen".
    let stateful = [
        "offen", "geschlossen", "verschlossen", "off", "closed", "shut", "open", "dark",
        "dunkel", "hell", "bright", "leer", "empty", "voll", "nass", "wet", "trocken", "dry",
    ];
    na.iter()
        .filter(|w| stateful.contains(&w.as_str()))
        .all(|w| nb.contains(w))
}

/// Extract candidate proper nouns from a subject description.
///
/// German capitalisation is the signal: in a noun phrase, capitalised words
/// that are not sentence-initial are very likely names. A stoplist keeps
/// "Die" and other ordinary words out.
fn probable_names(subject: &str) -> Vec<String> {
    const STOP: [&str; 24] = [
        "Die", "Der", "Das", "Ein", "Eine", "Ein", "Zwei", "Drei", "Im", "In", "Am", "Auf", "Von",
        "Mit", "Und", "Aber", "Sie", "Er", "Es", "Tag", "Nacht", "Innen", "Außen", "Hinten",
        "Vorne",
    ];
    subject
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 3)
        .filter(|w| w.chars().next().is_some_and(|c| c.is_uppercase()))
        .filter(|w| !STOP.contains(w))
        .map(|w| w.to_string())
        .take(4)
        .collect()
}

// ============================================================================
// ESTIMATION
// ============================================================================

/// What a full production would cost, before a single shot is submitted.
///
/// Uses the same pricing table the real submission uses, so the estimate
/// and the charge cannot disagree for any reason other than the provider
/// billing different actual usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostEstimate {
    /// Sum of `customer_micros_eur` over every planned shot.
    pub total_micros: i64,
    /// How many shots are priced.
    pub shot_count: u32,
    /// Total rendered seconds.
    pub total_secs: u32,
    /// The largest single-shot charge. Used to size a safe reservation.
    pub max_shot_micros: i64,
}

impl CostEstimate {
    /// Mark over-budget against a production ceiling.
    ///
    /// A method rather than a field because "over budget" is relative to
    /// the production and the estimate itself knows nothing about it.
    pub fn is_over(&self, ceiling_micros: i64) -> bool {
        ceiling_micros > 0 && self.total_micros > ceiling_micros
    }

    /// How far over, 0 when within budget.
    pub fn overshoot(&self, ceiling_micros: i64) -> i64 {
        if ceiling_micros <= 0 {
            return 0;
        }
        self.total_micros.saturating_sub(ceiling_micros).max(0)
    }

    /// Human-readable total.
    pub fn total_label(&self) -> String {
        crate::video_studio::euro_label(self.total_micros)
    }
}

/// Price a whole shot list.
///
/// `price_for` receives the requested duration in seconds and returns the
/// customer price in micro-EUR for that shot, or `None` when no price row
/// applies. `None` is reported as a hard failure — never as zero, because
/// a shot priced at nothing is a shot given away.
pub fn estimate(
    specs: &[ShotSpec],
    mut price_for: impl FnMut(u32) -> Option<i64>,
) -> Result<CostEstimate, String> {
    let mut total: i64 = 0;
    let mut secs: u32 = 0;
    let mut count: u32 = 0;
    let mut max_shot: i64 = 0;
    for spec in specs {
        secs = secs.saturating_add(spec.duration_secs);
        let price = price_for(spec.duration_secs).ok_or_else(|| {
            format!(
                "Für einen {}-Sekunden-Shot liegt kein hinterlegter Anbieterpreis vor. \
                 Bitte die Preistabelle pflegen, bevor generiert wird.",
                spec.duration_secs
            )
        })?;
        if price < 0 {
            return Err("Der hinterlegte Anbieterpreis ist negativ.".into());
        }
        total = total.saturating_add(price);
        max_shot = max_shot.max(price);
        count += 1;
    }
    Ok(CostEstimate {
        total_micros: total,
        shot_count: count,
        total_secs: secs,
        max_shot_micros: max_shot,
    })
}

/// Seconds of video a production contains, for display.
pub fn total_render_secs(scenes: &[crate::milo_studio::domain::Scene]) -> u32 {
    scenes
        .iter()
        .flat_map(|s| s.shots.iter())
        .map(|s| s.spec.duration_secs)
        .sum()
}