//! Engine-level tests for the Milo Studios production machine.
//!
//! WHY THIS FILE EXISTS
//!
//! Every other test of this module is a unit test of a piece: the prompt
//! compiler (`promptc.rs` has nine of them), the price lookup, the store.
//! **Nothing ran a production.** The state machine that takes a brief to a
//! plan - intake, planning, bible, storyboard, estimate - had no test at all,
//! and the window harness proves the UI can start a production, not that the
//! production goes anywhere.
//!
//! So this file drives the engine itself, with a scripted model and no
//! network, no API key, no credits and no ffmpeg. What it proves, in order:
//!
//!   1. a brief under twelve characters is REFUSED at creation, with the
//!      reason, and no row is written;
//!   2. with no coding model the engine HALTS with `no_model` instead of
//!      inventing a plan - fail-closed, and it says which thing is missing;
//!   3. with a scripted model the engine writes a PLAN, a BIBLE and the SHOTS,
//!      prices the film from the provider's own rate card, and REFUSES to go
//!      over the production's budget;
//!   4. with a budget big enough for the estimate, the run reaches the
//!      approval gate and WAITS for a human.
//!
//! (3) and (4) are the spine of the whole product: a sentence in, a costed
//! film out, bounded by a number the user chose. They are the first time that
//! chain has been executed at all.
//!
//! Scope, stated plainly: this proves the ORCHESTRATION and the PRICE. The
//! render, the clip and the assembly need a key, a credit balance and ffmpeg,
//! and are not touched here.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::Vault;
use crate::llm::{MockTurn, Provider};

use super::domain::{PlannedScene, ProductionConfig, ProductionView, RunStatus, ShotSpec, Stage};
use super::engine::StudioRuntime;
use super::{NewProduction, StudioSession};
use crate::video_studio::{GenerationRequest, Quote};

/// A vault with a known key. The studio encrypts its documents with it, and
/// a test that used a random key per case could not read them back.
fn test_vault() -> Arc<Vault> {
    Arc::new(Vault::from_key_bytes([7u8; crate::crypto::KEY_LEN]))
}

/// A session over a fresh database in `dir`.
async fn session_in(dir: &Path, llm: Option<Provider>) -> StudioSession {
    let db = crate::db::Db::open(dir.join("milo.db"))
        .await
        .expect("the test database opens");
    super::session(
        "local",
        db.studios_pool(),
        dir,
        test_vault(),
        llm,
        Some(Arc::new(StudioRuntime::new())),
    )
}

/// The plan the director asks the model for.
///
/// The schema is the one in the prompt the director sends, so a scripted
/// answer has to match it - which is the point: the test asserts the REAL
/// parse accepts it.
const PLAN_JSON: &str = r#"{
  "logline": "Ein Fischer findet eine Laterne, die nicht ausgeht.",
  "treatment": "Sie kommt nach zehn Jahren zurueck, und der Hafen wartet.",
  "tone": "ruhig, kuehl",
  "themes": ["Heimkehr"],
  "beats": ["Die Laterne", "Die Heimkehr"],
  "scenes": [
    {
      "title": "Der Hafen im Morgengrauen",
      "synopsis": "Sie geht zum Steg, wo die Laterne noch steht.",
      "location": "Hafen",
      "time_of_day": "frueh morgens",
      "mood": "kalt",
      "purpose": "Etablierung",
      "duration_secs": 8
    }
  ]
}"#;

/// The bible the director asks the model for.
///
/// The schema is the one in the prompt, and every field is defaulted, so a
/// minimal answer is a valid one.
const BIBLE_JSON: &str = r#"{
  "visual_style": "photorealistic, weiches Tageslicht",
  "palette": ["grau", "bernstein"],
  "lighting_principles": ["Nebel streicht das Licht"],
  "camera_language": ["langsam", "statisch"],
  "sound_direction": "Hafen, Wind, ein einzelnes Geraeusch",
  "music_direction": "keine Musik",
  "dialogue_style": "knapp",
  "characters": [
    {
      "name": "Mara",
      "description": "Die Fischerin, die zurueckkommt",
      "wardrobe": "oeliger Mantel",
      "props": "die Laterne",
      "continuity_notes": ["Mantel ist nass"]
    }
  ],
  "locations": [
    {
      "name": "Hafen",
      "description": "Der Hafen im Morgengrauen",
      "lighting": "diffus",
      "palette": ["grau"]
    }
  ],
  "timeline_facts": ["Es ist frueh morgens"],
  "prohibits": ["Keine Sonne ueber dem Hafen"]
}"#;

/// The shots the director asks the model for, one per scene.
///
/// The schema is the one in the prompt. The shot is the scene the plan gave:
/// the same location, the character the bible gave, and the duration the
/// production asked for.
const STORYBOARD_JSON: &str = r#"{
  "shots": [
    {
      "purpose": "Etablierung",
      "subject": "Mara",
      "action": "geht zum Steg",
      "environment": "Nebel ueber dem Hafen",
      "shot_size": "Weit",
      "framing": "Mittel",
      "camera_move": "statisch",
      "lens": "35mm",
      "lighting": "diffuses Morgenlicht",
      "atmosphere": "kalt und still",
      "location": "Hafen",
      "characters": ["Mara"],
      "dialogue": "",
      "audio_intent": "Hafen, Wind",
      "continuity": ["Mantel ist nass"],
      "negative": ["Keine Sonne"],
      "end_state": "Mara steht am Steg",
      "duration_secs": 8
    }
  ]
}"#;

/// A model that answers the plan, the bible and the storyboard, in that order.
fn scripted_model() -> Provider {
    Provider::mock(vec![
        MockTurn::Text(PLAN_JSON.to_string()),
        MockTurn::Text(BIBLE_JSON.to_string()),
        MockTurn::Text(STORYBOARD_JSON.to_string()),
    ])
}

/// The brief the tests use. Long enough to plan from, short enough to read.
const BRIEF: &str = "Ein Fischer findet eine Laterne, die nicht ausgeht.";

/// Wait until the production satisfies `done`, or give up.
async fn settle(
    session: &StudioSession,
    id: i64,
    mut done: impl FnMut(&ProductionView) -> bool,
) -> ProductionView {
    for _ in 0..240 {
        let v = super::view(session, id).await.expect("the view reads");
        if done(&v) {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let v = super::view(session, id).await.expect("the view reads");
    panic!(
        "the engine never settled: stage={:?} status={:?} error={:?} detail={}",
        v.stage, v.status, v.error_code, v.stage_detail
    );
}

/// The shots of a production, flattened out of its scenes.
fn shots_of(v: &ProductionView) -> Vec<&super::domain::ShotView> {
    v.scenes.iter().flat_map(|s| s.shots.iter()).collect()
}

#[tokio::test]
async fn a_brief_under_twelve_characters_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_in(dir.path(), None).await;

    let err = super::create(
        &session,
        NewProduction {
            title: "Zu kurz".into(),
            brief: "kurz".into(),
            config: ProductionConfig::default(),
        },
    )
    .await
    .expect_err("a four-character brief cannot plan a film");

    let text = err.to_string();
    assert!(
        text.contains("knapp") || text.contains("12"),
        "the refusal has to say WHY, in words the user can act on: {}",
        text
    );

    // Nothing was written: a refused production leaves no row behind.
    let summaries = super::overview(&session).await.expect("the overview reads");
    assert!(
        summaries.projects.is_empty(),
        "a refused production left {} row(s) behind",
        summaries.projects.len()
    );
}

#[tokio::test]
async fn without_a_coding_model_the_engine_halts_instead_of_inventing_a_plan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_in(dir.path(), None).await;

    let view = super::create(
        &session,
        NewProduction {
            title: "Der Nebelhafen".into(),
            brief: BRIEF.into(),
            config: ProductionConfig::default(),
        },
    )
    .await
    .expect("a good brief creates a production");

    let runtime = session.runtime.clone().expect("the session has a runtime");
    assert!(
        super::start(&session, runtime, view.id)
            .await
            .expect("the run starts"),
        "the first start claims the slot"
    );

    let v = settle(&session, view.id, |v| v.error_code.is_some()).await;

    assert_eq!(
        v.error_code.as_deref(),
        Some("no_model"),
        "the engine must name what is missing, not invent a plan: {:?} / {:?}",
        v.error_code,
        v.error_message
    );
    assert!(
        v.plan.is_none(),
        "a production with no model must have NO plan"
    );
    assert_ne!(v.status, RunStatus::Running);
}

#[tokio::test]
async fn a_scripted_model_plans_the_film_and_the_budget_stops_it_going_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_in(dir.path(), Some(scripted_model())).await;

    let view = super::create(
        &session,
        NewProduction {
            title: "Der Nebelhafen".into(),
            brief: BRIEF.into(),
            // The DEFAULT budget: one euro. The estimate comes to more, and
            // the engine has to say so instead of spending past the ceiling.
            config: ProductionConfig::default(),
        },
    )
    .await
    .expect("a good brief creates a production");

    let runtime = session.runtime.clone().expect("the session has a runtime");
    super::start(&session, runtime, view.id)
        .await
        .expect("the run starts");

    let v = settle(&session, view.id, |v| {
        v.estimate.is_some() || v.error_code.is_some()
    })
    .await;

    // The chain ran: plan, bible, shots.
    assert!(
        v.plan.is_some(),
        "the engine must write a plan: {:?} / {:?}",
        v.error_code,
        v.error_message
    );
    assert!(
        v.bible.is_some(),
        "the engine must write a bible: {:?} / {:?}",
        v.error_code,
        v.error_message
    );
    let shots = shots_of(&v);
    assert_eq!(shots.len(), 1, "the shot the model gave was written");
    assert_eq!(
        shots[0].duration_secs, 8,
        "the shot is as long as was asked"
    );

    // The film was PRICED, from the provider's own rate card, which the
    // engine seeds on first use. A film nobody can cost is a film nobody can
    // start.
    let estimate = v.estimate.as_ref().expect("the film was costed");
    assert!(
        estimate.micros_eur > 0,
        "the estimate is a real number, not zero: {:?}",
        estimate.micros_eur
    );
    assert!(
        estimate.is_complete(),
        "every shot was priced, so the total is a total: {:?}",
        estimate.unpriced_reason
    );
    assert!(
        !estimate.fits_budget(),
        "the estimate is over the default budget, and the estimate knows it"
    );

    // And the budget held.
    assert_eq!(
        v.error_code.as_deref(),
        Some("over_budget"),
        "the estimate exceeds the default budget, and the engine has to say so: {:?} / {:?}",
        v.error_code,
        v.error_message
    );
    assert!(
        estimate.micros_eur > v.config.budget_micros_eur,
        "the estimate really is over the budget: {} over {}",
        estimate.micros_eur,
        v.config.budget_micros_eur
    );
}

#[tokio::test]
async fn a_budget_big_enough_takes_the_production_to_the_approval_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_in(dir.path(), Some(scripted_model())).await;

    let mut config = ProductionConfig::default();
    // Fifty euros: more than the estimate of the film the model just wrote.
    config.budget_micros_eur = 50_000_000;

    let view = super::create(
        &session,
        NewProduction {
            title: "Der Nebelhafen".into(),
            brief: BRIEF.into(),
            config,
        },
    )
    .await
    .expect("a good brief creates a production");

    let runtime = session.runtime.clone().expect("the session has a runtime");
    super::start(&session, runtime, view.id)
        .await
        .expect("the run starts");

    // The run stops where it is supposed to stop: at the approval, waiting
    // for a human. With `ApprovalPolicy::KeyStages` the plan has to be
    // approved before anything is rendered.
    let v = settle(&session, view.id, |v| {
        v.stage == Stage::AwaitingApproval || v.error_code.is_some()
    })
    .await;

    assert_eq!(
        v.error_code.as_deref(),
        None,
        "the engine must not fail once the model has answered: {:?} / {:?}",
        v.error_code,
        v.error_message
    );
    assert_eq!(
        v.stage,
        Stage::AwaitingApproval,
        "the production waits for a human before anything is rendered"
    );
    assert!(
        v.estimate.is_some(),
        "a production waiting for approval has been costed"
    );
    assert!(
        !v.plan_approved,
        "nothing approves itself: the plan waits for the human"
    );
    assert!(
        v.budget.remaining_micros() > 0,
        "the budget still has room: {:?}",
        v.budget.remaining_micros()
    );
}

/// The percentage the provider reports reaches the window.
///
/// The job driver writes the provider's own percentage on every poll, so
/// the number is in the database while a shot is rendering. The studio used
/// to drop it and always send `null`, and the window - which already knows
/// how to draw a real percentage - drew an indeterminate bar for the whole
/// render. The number was there the entire time.
///
/// The second half is the one that matters for honesty: a job the provider
/// sent NO percentage for must read as `None`, never as `Some(0)`. A zero
/// would be a claim that the provider said "0 percent", and it did not.
#[tokio::test]
async fn a_shot_carries_the_percentage_the_provider_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_in(dir.path(), None).await;
    let vault = test_vault();
    let owner = session.owner_id.clone();

    let view = super::create(
        &session,
        NewProduction {
            title: "Der Nebelhafen".into(),
            brief: BRIEF.into(),
            config: ProductionConfig::default(),
        },
    )
    .await
    .expect("a good brief creates a production");
    let video_project_id = view
        .video_project_id
        .expect("the production spends through a video project");

    // A scene and a shot for the render job to hang on.
    let scenes = session
        .store
        .replace_scenes(
            &owner,
            view.id,
            &[PlannedScene {
                key: "s1".into(),
                title: "Der Hafen".into(),
                synopsis: "Sie geht zum Steg.".into(),
                location: "Hafen".into(),
                time_of_day: "frueh morgens".into(),
                mood: "kalt".into(),
                purpose: "Etablierung".into(),
                duration_secs: 8,
            }],
            &vault,
        )
        .await
        .expect("the scene is written");
    let shot = session
        .store
        .add_shot(
            &owner,
            view.id,
            scenes[0].id,
            0,
            &ShotSpec::skeleton("s1", 0),
            "Ein Fischer geht zum Steg.",
            0,
            &vault,
        )
        .await
        .expect("the shot is written");

    // A render job, as the engine would create it.
    let quote = Quote {
        provider: "reapi".into(),
        model: "seedance-2.5".into(),
        variant: "1080p".into(),
        duration_secs: 8,
        provider_micros_usd: 1_000,
        provider_micros_usd_per_second: 125,
        price_source: "test".into(),
        price_age_secs: 0,
        price_stale: false,
        provider_micros_eur: 900,
        customer_micros_eur: 1_000,
        multiplier_bps: 11_111,
        fx_eur_per_usd_ppm: 900_000,
        gross_contribution_micros_eur: 100,
        provider_credit_cost: None,
    };
    let (job, _created) = session
        .video
        .store
        .insert_job_or_get(
            &owner,
            video_project_id,
            "studio-progress-job",
            &GenerationRequest::defaults(),
            &quote,
            1_000,
            &vault,
        )
        .await
        .expect("the render job is written");
    session
        .store
        .attach_job(&owner, shot.id, job.id, 1)
        .await
        .expect("the shot holds the job");

    // The provider says 42 percent.
    session
        .video
        .store
        .set_progress(&owner, job.id, Some(42))
        .await
        .expect("the progress is written");

    let v = super::engine::view(&session, view.id)
        .await
        .expect("the view is readable");
    let shots = shots_of(&v);
    assert_eq!(shots.len(), 1, "the shot is in the view");
    assert_eq!(
        shots[0].progress,
        Some(42),
        "the provider's own percentage reaches the window"
    );

    // And a job the provider sent no percentage for is NOT zero.
    session
        .video
        .store
        .set_progress(&owner, job.id, None)
        .await
        .expect("the progress is cleared");
    let v = super::engine::view(&session, view.id)
        .await
        .expect("the view is readable");
    let shots = shots_of(&v);
    assert_eq!(
        shots[0].progress, None,
        "no percentage is None, never a zero: the provider did not say 0 percent"
    );
}
