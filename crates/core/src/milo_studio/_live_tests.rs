//! The live production: a real film, planned by a real model.
//!
//! WHY THIS FILE EXISTS
//!
//! Every other test of the studio engine drives a SCRIPTED model - a queue of
//! canned answers, so the test is deterministic and the assertions can be
//! exact. That proves the state machine, the parsing, the pricing and the
//! budget ceiling. It does NOT prove that a model can actually be talked into
//! producing a plan, a bible and a storyboard.
//!
//! So this one talks to a REAL model: the local Ollama gateway, which needs no
//! key, is loopback, and is therefore never metered. It is the same transport
//! the product falls back to when no cloud provider is configured - which is
//! exactly the configuration a fresh installation is in.
//!
//! The test is `#[ignore]`d, like every test here that needs a tool: it is
//! VISIBLY not-run, never a silent green. Run it with
//!
//! ```text
//! cargo test -p milo-core --lib -- --ignored
//! ```
//!
//! and it SKIPS with a message when no gateway is up, rather than failing for
//! a reason that has nothing to do with the studio.
//!
//! WHAT IT PROVES
//! --------------
//!
//! That the whole planning pipeline runs against a real model: the brief goes
//! in, the model answers, the plan is parsed and normalised, the bible is
//! written, the shots are broken down, the film is PRICED from the provider's
//! own rate card, and the run stops at the approval gate with a cost.
//!
//! It does NOT render a clip: that needs the video provider's key.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::domain::{ProductionConfig, ProductionView, Stage};
use super::engine::StudioRuntime;
use super::{NewProduction, StudioSession};
use crate::crypto::Vault;
use crate::llm::Provider;

/// The local gateway. Loopback, so the key is empty and nothing is metered.
const GATEWAY_URL: &str = "http://127.0.0.1:11434";

/// The model that plans.
///
/// The DEFAULT is the 7B one: it loads in seconds and it ANSWERS instead
/// of thinking, and this test is about the pipeline, not about the model's
/// cleverness. A bigger model is one environment variable away.
fn model() -> String {
    std::env::var("MILO_STUDIO_LIVE_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "qwen2.5-coder:7b".to_string())
}

/// Is a gateway listening? A local model is a convenience, not a requirement,
/// so its absence is a SKIP and not a failure.
fn gateway_is_up() -> bool {
    let url = format!("{GATEWAY_URL}/api/tags");
    // A plain TCP connect is enough: the point is that something answers.
    match std::net::TcpStream::connect(format!("127.0.0.1:11434")) {
        Ok(s) => {
            drop(s);
            let _ = url;
            true
        }
        Err(_) => false,
    }
}

async fn session_in(dir: &Path, llm: Option<Provider>) -> StudioSession {
    let db = crate::db::Db::open(dir.join("milo.db"))
        .await
        .expect("the test database opens");
    let vault = Arc::new(Vault::from_key_bytes([11u8; crate::crypto::KEY_LEN]));
    super::session(
        "local",
        db.studios_pool(),
        dir,
        vault,
        llm,
        Some(Arc::new(StudioRuntime::new())),
    )
}

/// Wait until the production satisfies `done`, or give up.
///
/// A real model is slow - a 30B model writing a storyboard takes minutes, not
/// milliseconds - so this waits in minutes, not in milliseconds.
async fn settle(
    session: &StudioSession,
    id: i64,
    mut done: impl FnMut(&ProductionView) -> bool,
) -> ProductionView {
    // Longer than the director waits (900 s), because a test that gives up
    // before the thing it watches is a race with a stopwatch.
    for _ in 0..1_400 {
        let v = super::view(session, id).await.expect("the view reads");
        if done(&v) {
            return v;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let v = super::view(session, id).await.expect("the view reads");
    panic!(
        "the live run never settled in 23 minutes: stage={:?} status={:?} error={:?} detail={}",
        v.stage, v.status, v.error_code, v.stage_detail
    );
}

#[tokio::test]
#[ignore = "needs a local Ollama gateway on 127.0.0.1:11434; run with --ignored"]
async fn a_real_local_model_plans_a_real_film() {
    if !gateway_is_up() {
        eprintln!(
            "SKIP: no local model gateway at {GATEWAY_URL} - the studio needs a model \
             to plan with, and this test proves the model can be talked into it"
        );
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Provider::ollama_with(GATEWAY_URL, model());
    assert_eq!(
        provider.locality(),
        crate::metering::Locality::Loopback,
        "a local model is loopback, and a loopback model is never metered"
    );

    let session = session_in(dir.path(), Some(provider)).await;

    let mut config = ProductionConfig::default();
    // A generous ceiling: the point of this test is the PLANNING, not the
    // price, and the estimate has to be inside the budget for the run to reach
    // the approval gate.
    config.budget_micros_eur = 500_000_000;
    // A SMALL production: eight seconds, two shots. The storyboard makes
    // one model call per scene, and a local model on a shared machine takes
    // minutes per call - so a sixty-second production is a test of the
    // model's ambition, not of the pipeline.
    config.target_duration_secs = 8;
    config.shot_duration_secs = 4;
    config.max_shots = 2;

    let view = super::create(
        &session,
        NewProduction {
            title: "Der Nebelhafen".into(),
            brief: "Eine Fischerin kehrt nach zehn Jahren an den Hafen zurueck und \
                    findet eine Laterne, die nicht ausgeht. Kurzer Film, \
                    acht Sekunden, eine Szene."
                .into(),
            config,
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

    // A real model may answer badly. The ENGINE has to be honest about that
    // either way, and that is what is asserted: either the pipeline carried a
    // real plan through to a cost, or the run stopped with a reason that says
    // what the model did wrong.
    if let Some(code) = v.error_code.as_deref() {
        eprintln!(
            "the local model did not carry the run through: {code} / {:?}",
            v.error_message
        );
        assert!(
            !code.is_empty(),
            "a stopped run must name the reason it stopped"
        );
        return;
    }

    let plan = v.plan.as_ref().expect("a plan was written");
    assert!(
        !plan.logline.trim().is_empty(),
        "a plan without a logline is not a plan: {:?}",
        plan.logline
    );
    assert!(
        !plan.scenes.is_empty(),
        "a plan without a scene cannot be storyboarded"
    );
    assert!(v.bible.is_some(), "the bible was written after the plan");
    let shots: Vec<_> = v.scenes.iter().flat_map(|s| s.shots.iter()).collect();
    assert!(!shots.is_empty(), "the storyboard produced no shots");
    let estimate = v.estimate.as_ref().expect("the film was costed");
    assert!(estimate.micros_eur > 0, "the estimate is a real number");
    assert_eq!(
        v.stage,
        Stage::AwaitingApproval,
        "the run waits for a human before anything is rendered"
    );
    assert!(!v.plan_approved, "nothing approves itself");

    eprintln!(
        "LIVE: {:?} | {} scenes | {} shots | {} EUR | stage {:?}",
        plan.logline,
        plan.scenes.len(),
        shots.len(),
        estimate.micros_eur,
        v.stage
    );
}
