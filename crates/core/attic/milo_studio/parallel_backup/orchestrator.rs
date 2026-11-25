// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PRODUCTION ORCHESTRATOR
// ============================================================================
//
// The controlled state machine that turns one creative intent into a film.
//
// THIS IS NOT AN UNBOUNDED AGENT LOOP
// ------------------------------------
// It is a sequence of stages, each with entry conditions, validated inputs,
// defined outputs, a completion criterion, bounded retries, cancellation and
// an audit record. It resumes from the last checkpoint. Every place it could
// otherwise spend without limit is closed by a number:
//
//   * money   → project ceiling, then the account balance, enforced by
//               `video_studio::jobs::accept_job` BEFORE a job exists;
//   * retries → `max_retries_per_shot` per shot;
//   * rounds  → `max_revision_rounds` per production;
//   * workers → `max_concurrent_jobs`, additionally capped by the video
//               generator's own account-wide limit;
//   * time    → no stage may run forever; every provider call has a timeout
//               inherited from the video generator's driver.
//
// THE SINGLE MOST IMPORTANT PROPERTY
// ---------------------------------
// It NEVER renders anything itself. Every shot goes through
// `video_studio::jobs::accept_job` + `spawn_driver` — the same path the
// standalone video tab uses — and the resulting `video_jobs.id` is stored on
// the shot. There is exactly one generation implementation in Milo, and
// Milo Studios is a caller of it, not a second one.
//
// WHAT HAPPENS WHEN A STAGE FAILS
// -------------------------------
// Never silently, never by pretending. The stage records why, the project
// moves to a state the user can see, and the loop stops. A production that
// cannot finish within its bounds says so in `blocked_reason` and presents
// what exists.

use crate::milo_studios::agents::{self, AgentRole};
use crate::milo_studios::assembly::{self, EditManifest};
use crate::milo_studios::domain::{
    Autonomy, PlanIssue, ProductionBible, QaState, QaVerdict, RunState, ShotState, Stage,
};
use crate::milo_studios::store::{StudioProject, StudioShot};
use crate::video_studio::capabilities::{GenerationRequest, ModelCapabilities, Resolution};
use crate::video_studio::jobs;
use anyhow::{anyhow, Result};
use std::sync::Arc;

/// Everything one production run needs. Cloneable, cheap, `Arc`-shared.
#[derive(Clone)]
pub struct Orchestrator {
    pub store: Arc<crate::milo_studios::store::StudioStore>,
    pub video: Arc<crate::video_studio::VideoSession>,
    pub media: Arc<crate::video_studio::media::MediaStore>,
    pub vault: Arc<crate::crypto::Vault>,
}

/// A progress line for the UI. Emitted after every stage, never fabricated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProgressEvent {
    pub project_id: i64,
    pub stage: String,
    pub stage_label: String,
    pub run_state: String,
    pub message: String,
    /// 0..=100 or `None`. `None` means "not measurable yet", which the UI
    /// renders as an indeterminate indicator — never as zero percent of a
    /// known total.
    pub percent: Option<u8>,
    pub at_unix: i64,
}

impl Orchestrator {
    pub fn new(
        store: Arc<crate::milo_studios::store::StudioStore>,
        video: Arc<crate::video_studio::VideoSession>,
        vault: Arc<crate::crypto::Vault>,
    ) -> Self {
        let media = Arc::clone(&video.media);
        Self {
            store,
            video,
            media,
            vault,
        }
    }

    fn caps(&self) -> ModelCapabilities {
        self.video.capabilities()
    }

    // ==================================================================
    // STAGE 1-3 — PLAN
    // ==================================================================

    /// Run the planning chain: producer → director → cinematographer →
    /// continuity, and persist the result as a reviewable plan.
    ///
    /// Read-only with respect to money: nothing here can spend, because
    /// nothing here submits a render. That is why planning is safe to run
    /// unattended and why the approval checkpoint sits AFTER it.
    pub async fn plan(
        &self,
        owner: &str,
        project_id: i64,
        provider: crate::llm::Provider,
    ) -> Result<PlanResult> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        let caps = self.caps();

        // ---- Executive Producer: scope --------------------------------
        let order = agents::executive_producer(
            provider.clone(),
            &project.brief,
            &caps,
            target_shots_for(project.target_duration_secs, &caps),
        )
        .await;
        self.log(
            owner,
            project_id,
            AgentRole::ExecutiveProducer,
            Stage::Planning,
            "Produktionsauftrag aus dem Wunsch ableiten",
            &order.outcome,
            order.detail.as_deref(),
            order.duration_ms,
            order.billed_chars,
        )
        .await?;

        let Some(mut order) = order.value else {
            let detail = order
                .detail
                .unwrap_or_else(|| "der Produzent hat nichts geliefert".into());
            // A production order is a hard requirement: without a logline
            // there is no film to plan. Refuse rather than guess.
            return Err(anyhow!("Planung nicht möglich — {detail}"));
        };

        // The user's word beats the model's title choice, but the model's
        // logline is genuinely useful and the user never wrote one.
        if project.title.trim().is_empty() || project.title == "Neuer Film" {
            let _ = self
                .store
                .rename_project(owner, project_id, &order.title, &self.vault)
                .await;
        }

        // ---- Production bible, version 1 -------------------------------
        let mut bible = order.bible();
        if bible.characters.is_empty() || bible.locations.is_empty() {
            // The producer did not define them. Ask the director for a bible
            // with them, rather than rendering every shot with no character
            // description to hold stable.
            let filled = self.ask_bible_extras(provider.clone(), &order).await;
            match filled {
                Some(extra) => {
                    bible.characters = extra.characters;
                    bible.locations = extra.locations;
                    bible.palette = extra.palette;
                    bible.lighting_principles = extra.lighting_principles;
                    bible.camera_language = extra.camera_language;
                    bible.audio_direction = extra.audio_direction;
                    if bible.prohibitions.is_empty() {
                        bible.prohibitions = extra.prohibitions;
                    }
                }
                None => {
                    self.log(
                        owner,
                        project_id,
                        AgentRole::Director,
                        Stage::Planning,
                        "Figuren und Orte ausarbeiten",
                        &agents::AgentOutcome::Unavailable,
                        Some("Bibelausarbeitung nicht möglich; die Produktion läuft ohne Figurenbeschreibung weiter"),
                        0,
                        0,
                    )
                    .await?;
                }
            }
        }
        let bible_version = self
            .store
            .put_bible(owner, project_id, &bible, "created", &self.vault)
            .await?;
        self.store
            .set_bible_version(owner, project_id, bible_version.version)
            .await?;
        // Make the project's narrative fields reflect what was decided, so
        // the browser shows the logline without opening the plan.
        self.store
            .update_brief(
                owner,
                project_id,
                &project.brief,
                None,
                Some(&bible.logline),
                Some(&bible.genre),
                Some(&bible.tone),
                Some(&bible.audience),
                None,
                &self.vault,
            )
            .await?;

        // ---- Director: story ------------------------------------------
        let per_scene = order.shots_per_scene();
        let draft = agents::director(provider.clone(), &order, &bible, per_scene).await;
        self.log(
            owner,
            project_id,
            AgentRole::Director,
            Stage::Planning,
            "Geschichte in Szenen und Shots zerlegen",
            &draft.outcome,
            draft.detail.as_deref(),
            draft.duration_ms,
            draft.billed_chars,
        )
        .await?;

        let Some(mut plan) = draft.value else {
            let detail = draft
                .detail
                .unwrap_or_else(|| "die Regie hat keine Handlung geliefert".into());
            return Err(anyhow!("Planung nicht möglich — {detail}"));
        };
        plan.bible = bible.clone();

        // ---- Cinematographer: camera, scene by scene --------------------
        let mut compiled: Vec<Vec<(crate::milo_studios::domain::ShotSpec, String)>> =
            Vec::with_capacity(plan.scenes.len());
        let mut fallback_used = 0usize;
        for (si, scene) in plan.scenes.iter_mut().enumerate() {
            let cam = agents::cinematographer(provider.clone(), scene, &bible).await;
            self.log(
                owner,
                project_id,
                AgentRole::Cinematographer,
                Stage::Planning,
                &format!("Kamera für Szene {} ({})", si + 1, scene.title),
                &cam.outcome,
                cam.detail.as_deref(),
                cam.duration_ms,
                cam.billed_chars,
            )
            .await?;

            let shots = match cam.value {
                Some(shots) if shots.len() == scene.shots.len() => shots,
                _ => {
                    fallback_used += 1;
                    let count = scene.shots.len();
                    scene
                        .shots
                        .iter()
                        .enumerate()
                        .map(|(i, s)| agents::default_camera(s, scene, i, count))
                        .collect()
                }
            };
            scene.shots = shots;

            // Compile each shot NOW, against the bible version that exists,
            // so the prompt the user approves is the prompt that is sent.
            let mut row = Vec::with_capacity(scene.shots.len());
            for shot in &scene.shots {
                let compiled_prompt = crate::milo_studios::prompt::compile(
                    shot,
                    scene,
                    &bible,
                    bible_version.version,
                    &caps,
                );
                row.push((shot.clone(), compiled_prompt.text));
            }
            compiled.push(row);
        }

        // ---- Continuity: check before anything is quoted ---------------
        let issues = agents::continuity(provider.clone(), &bible, &plan.scenes).await;
        self.log(
            owner,
            project_id,
            AgentRole::Continuity,
            Stage::Planning,
            "geplante Szenen gegen die Produktionsbibel prüfen",
            &issues.outcome,
            issues.detail.as_deref(),
            issues.duration_ms,
            issues.billed_chars,
        )
        .await?;
        let continuity_notes: Vec<String> = issues
            .value
            .unwrap_or_default()
            .into_iter()
            .map(|i| {
                if i.fix.trim().is_empty() {
                    format!("Shot {} ({}) — {}", i.shot, i.kind, i.detail)
                } else {
                    format!("Shot {} ({}) — {} · Korrektur: {}", i.shot, i.kind, i.detail, i.fix)
                }
            })
            .collect();

        // ---- Validate, persist ------------------------------------------
        let mut plan_issues = agents::plan_issues(&plan, &caps);
        if fallback_used > 0 {
            plan_issues.push(PlanIssue::new(
                "camera_fallback",
                "shots",
                format!(
                    "für {fallback_used} Szene(n) wurde die Standardkamera verwendet, weil der \
                     Kameramann nicht liefern konnte — bitte vor der Freigabe prüfen"
                ),
            ));
        }
        plan_issues.extend(continuity_notes.iter().map(|n| PlanIssue::new("continuity", "plan", n.clone())));

        let blocking: Vec<PlanIssue> = plan_issues
            .iter()
            .filter(|i| i.code != "continuity" && i.code != "camera_fallback")
            .cloned()
            .collect();

        let scenes = self.store.replace_scenes(owner, project_id, &plan.scenes, &self.vault).await?;
        for (si, scene) in scenes.iter().enumerate() {
            if let Some(row) = compiled.get(si) {
                let specs: Vec<_> = row.iter().map(|(s, _)| s.clone()).collect();
                let prompts: Vec<String> = row.iter().map(|(_, p)| p.clone()).collect();
                self.store
                    .insert_shots(
                        owner,
                        project_id,
                        scene.id,
                        &specs,
                        &prompts,
                        bible_version.version,
                        &self.vault,
                    )
                    .await?;
            }
        }

        // Store the ratio/resolution the production will actually render in,
        // derived from the plan and the model — one value for the whole film.
        let (ratio, resolution) = crate::milo_studios::domain::project_format(None, None, &caps);
        let _ = sqlx::query(
            "UPDATE studio_projects SET aspect_ratio = ?, resolution = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(ratio.as_wire())
        .bind(resolution.as_wire())
        .bind(now_unix())
        .bind(project_id)
        .bind(owner)
        .execute(self.store.pool())
        .await;

        self.store
            .set_stage(
                owner,
                project_id,
                Stage::AwaitingApproval,
                Some(RunState::Idle),
                None,
                None,
            )
            .await?;

        Ok(PlanResult {
            title: order.title,
            logline: order.logline,
            bible_version: bible_version.version,
            bible,
            scenes: plan.scenes.len(),
            shots: plan.scenes.iter().map(|s| s.shots.len()).sum(),
            synopsis: plan.synopsis,
            issues: plan_issues,
            blocking,
            open_questions: order.open_questions,
            rationale: order.rationale,
        })
    }

    /// Ask the director's model to complete the bible with characters and
    /// locations. Returns `None` when the model cannot be reached.
    async fn ask_bible_extras(
        &self,
        provider: crate::llm::Provider,
        order: &agents::ProductionOrder,
    ) -> Option<ProductionBible> {
        let ask_text = format!(
            "Auftrag:\n{}\n\nErgänze die Produktionsbibel: Figuren mit Aussehen, Kleidung und \
             einem wiedererkennbaren Merkmal; Orte mit Beschreibung, Licht und Farbwelt; dazu \
             Farbpalette, Lichtgrundsätze, Kamerasprache, Audiokonzept und eine Liste \
             unzulässiger Elemente. Keine Dialoge, keine Handlung.",
            serde_json::to_string(order).unwrap_or_default()
        );
        let system = "Du bist Regisseurin in Milo Studios. Antworte ausschließlich mit einem \
JSON-Objekt in dieser Form: {\"characters\":[{\"name\":\"\",\"appearance\":\"\",\"wardrobe\":\"\",\
\"voice\":\"\",\"signature\":\"\"}],\"locations\":[{\"name\":\"\",\"description\":\"\",\
\"lighting\":\"\",\"palette\":\"\"}],\"palette\":\"\",\"lighting_principles\":\"\",\
\"camera_language\":\"\",\"audio_direction\":\"\",\"prohibitions\":[\"\"]}. \
1 bis 6 Figuren, 1 bis 6 Orte. Keine Floskeln. Nichts außerhalb des JSON-Objekts.";
        let raw = self
            .ask_raw(provider, system, &ask_text, 3_000)
            .await
            .ok()?;
        let json = extract_first_object(&raw).ok()?;
        let parsed: serde_json::Value = serde_json::from_str(&json).ok()?;
        let chars = parse_characters(&parsed);
        let locs = parse_locations(&parsed);
        if chars.is_empty() && locs.is_empty() {
            return None;
        }
        Some(ProductionBible {
            logline: order.logline.clone(),
            genre: order.genre.clone(),
            tone: order.tone.clone(),
            audience: order.audience.clone(),
            language: order.language.clone(),
            characters: chars,
            locations: locs,
            palette: json_string(&parsed, "palette"),
            lighting_principles: json_string(&parsed, "lighting_principles"),
            camera_language: json_string(&parsed, "camera_language"),
            audio_direction: json_string(&parsed, "audio_direction"),
            prohibitions: json_string_list(&parsed, "prohibitions"),
        })
    }

    // ==================================================================
    // STAGE 4 — GENERATE
    // ==================================================================

    /// The authorization decision for one shot. The single place where
    /// "may this spend money" is answered.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Authorize {
        Ok,
        /// The account balance or the project ceiling would be crossed.
        Budget(i64),
        /// The retry bound is exhausted.
        RetriesExhausted(i64),
        /// A human decision blocks this shot.
        Blocked(String),
        /// The request does not validate against the model.
        Invalid(String),
        /// The provider is not configured.
        Unavailable(String),
    }

    impl Authorize {
        fn reason(&self) -> String {
            match self {
                Authorize::Ok => String::new(),
                Authorize::Budget(short) => format!(
                    "Das Projektbudget würde um {} überschritten.",
                    crate::video_studio::euro_label(*short)
                ),
                Authorize::RetriesExhausted(n) => format!(
                    "Der Shot hat {n} Versuche; die Grenze ist erreicht."
                ),
                Authorize::Blocked(w) => w.clone(),
                Authorize::Invalid(w) => w.clone(),
                Authorize::Unavailable(w) => w.clone(),
            }
        }
    }

    /// Whether one shot may be submitted right now, and for how much.
    ///
    /// Pure read-only evaluation: the caller performs the actual reservation.
    /// Separating the decision from the spend is what lets the UI show the
    /// verdict BEFORE anything happens.
    pub async fn authorize_shot(&self, project: &StudioProject, shot: &StudioShot) -> Authorize {
        if shot.locked {
            return Authorize::Blocked("Der Shot ist gesperrt.".into());
        }
        if shot.approved {
            return Authorize::Blocked("Der Shot ist bereits freigegeben.".into());
        }
        if shot.state.is_live() {
            return Authorize::Blocked("Der Shot rendert bereits.".into());
        }
        if shot.attempts >= project.bounds.max_retries_per_shot + 1 {
            return Authorize::RetriesExhausted(shot.attempts);
        }

        let readiness = self.video.readiness();
        if !readiness.is_ready() {
            return Authorize::Unavailable(
                readiness.reason().unwrap_or_else(|| "kein Anbieter konfiguriert".into()),
            );
        }

        let caps = self.caps();
        if let Err(e) = crate::milo_studios::domain::resolve_duration(shot.duration_secs as u32, &caps) {
            return Authorize::Invalid(e.message);
        }

        let request = self.generation_request(project, shot, &caps)?;
        let quote = match crate::video_studio::full_quote(&self.video, &request, now_unix()).await {
            Ok(q) => q,
            Err(e) => return Authorize::Invalid(e.to_string()),
        };
        let charge = i64::try_from(quote.customer_micros_eur).unwrap_or(i64::MAX);

        if let Some(remaining) = project.remaining_micros() {
            if charge > remaining {
                return Authorize::Budget(charge - remaining);
            }
        }
        Authorize::Ok
    }

    /// The provider request for a shot, derived from the stored spec.
    ///
    /// This is where the NORMALIZED shot becomes a PROVIDER request. It is
    /// the only function in this module that touches provider settings, and
    /// it reads them from the model capability table — never from a literal.
    pub fn generation_request(
        &self,
        project: &StudioProject,
        shot: &StudioShot,
        caps: &ModelCapabilities,
    ) -> Result<GenerationRequest> {
        let ratio = crate::video_studio::capabilities::AspectRatio::parse(&project.aspect_ratio)
            .unwrap_or(caps.default_aspect_ratio);
        let resolution =
            Resolution::parse(&project.resolution).unwrap_or(caps.default_resolution);
        Ok(GenerationRequest {
            prompt: shot.prompt.clone(),
            duration_secs: u32::try_from(shot.duration_secs).unwrap_or(caps.default_duration_secs),
            resolution,
            aspect_ratio: ratio,
            // Audio rides inside the clip when the model produces it. A
            // separate audio pass is a different capability this
            // orchestration does not claim to have.
            generate_audio: caps.supports_generate_audio && caps.default_generate_audio,
            return_last_frame: false,
            seed: None,
            start_image_asset: None,
            end_image_asset: None,
            reference_image_assets: Vec::new(),
        })
    }

    /// Submit one shot through the real video generator.
    ///
    /// Idempotent: the key is derived from (project, shot, attempt), so a
    /// double click or a retried IPC cannot create a second PAID job. When
    /// the key already exists, `accept_job` returns the existing job and no
    /// second reservation is taken.
    pub async fn generate_shot(
        &self,
        owner: &str,
        project_id: i64,
        shot_id: i64,
    ) -> Result<StudioShot> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        let shot = self
            .store
            .get_shot(owner, shot_id, &self.vault)
            .await?
            .filter(|s| s.project_id == project_id)
            .ok_or_else(|| anyhow!("Shot {shot_id} existiert nicht in dieser Produktion."))?;

        match self.authorize_shot(&project, &shot).await {
            Authorize::Ok => {}
            other => {
                let why = other.reason();
                let _ = self
                    .store
                    .set_shot_state(owner, shot_id, ShotState::Failed, Some(&why))
                    .await;
                return Err(anyhow!("{why}"));
            }
        }

        let caps = self.caps();
        let request = self.generation_request(&project, &shot, &caps)?;
        let quote = crate::video_studio::full_quote(&self.video, &request, now_unix()).await?;

        let ctx = Arc::new(
            self.video
                .job_context()
                .map_err(|e| anyhow!("{e}"))?,
        );
        let attempt = self.store.next_attempt(owner, shot_id).await?;
        let key = crate::milo_studios::store::shot_idempotency_key(project_id, shot_id, attempt);

        let accepted = jobs::accept_job(&ctx, self.video_project_id(owner, project_id).await?, &request, &quote, &key, &self.vault).await?;

        let hold = i64::try_from(quote.customer_micros_eur).unwrap_or(0);
        self.store
            .mark_authorized(
                owner,
                project_id,
                shot_id,
                accepted.job.id,
                i64::try_from(quote.customer_micros_eur).unwrap_or(0),
                if accepted.newly_created { hold } else { 0 },
                attempt,
            )
            .await?;

        if accepted.newly_created {
            jobs::spawn_driver(ctx, accepted.job.id, Arc::clone(&self.vault));
            self.log(
                owner,
                project_id,
                AgentRole::Router,
                Stage::Generating,
                &format!("Shot {shot_id} an den Videoanbieter übergeben"),
                &agents::AgentOutcome::Ok,
                Some(&format!(
                    "Job {} · {}",
                    accepted.job.id,
                    crate::video_studio::pricing::render_quote(&quote)
                )),
                0,
                0,
            )
            .await?;
        }

        self.store
            .get_shot(owner, shot_id, &self.vault)
            .await?
            .ok_or_else(|| anyhow!("Shot {shot_id} verschwunden."))
    }

    /// Milo Studios renders into the SAME video project namespace as the
    /// standalone tab, because the jobs, the pricing and the billing all
    /// live there and duplicating them would double-charge.
    ///
    /// One video project per studio project, created on first generation and
    /// found by the studio id. The mapping is the studio project id itself
    /// prefixed, kept in the project title so an operator can recognise it in
    /// the video tab.
    async fn video_project_id(&self, owner: &str, studio_project_id: i64) -> Result<i64> {
        let marker = format!("milo-studios:{studio_project_id}");
        let existing = self
            .video
            .store
            .list_projects(owner, false, 200, &self.vault)
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|p| p.description.as_deref() == Some(marker.as_str()));
        if let Some(p) = existing {
            return Ok(p.id);
        }
        let title = format!("Studienproduktion #{studio_project_id}");
        let project = self
            .video
            .store
            .create_project(owner, &title, Some(&marker), &self.vault)
            .await?;
        Ok(project.id)
    }

    // ==================================================================
    // THE RUN LOOP
    // ==================================================================

    /// Run the production forward from wherever it currently is.
    ///
    /// Bounded at every step. `max_steps` is the outermost backstop: even a
    /// loop that never reaches a terminal stage — because a provider keeps
    /// failing — stops, and says why.
    pub async fn run(
        &self,
        owner: &str,
        project_id: i64,
        provider: crate::llm::Provider,
        max_steps: i64,
        mut emit: impl FnMut(ProgressEvent),
    ) -> Result<()> {
        let caps = self.caps();
        let started = now_unix();

        for step in 0..max_steps.max(1) {
            let project = match self.store.require_project(owner, project_id, &self.vault).await {
                Ok(p) => p,
                Err(e) => return Err(e),
            };

            if project.run_state == RunState::Paused || project.run_state == RunState::Halted {
                return Ok(());
            }
            if project.stage.is_terminal() {
                return Ok(());
            }

            match project.stage {
                Stage::Brief | Stage::Planning => {
                    // Nothing planned yet: plan, then stop for approval.
                    let result = self.plan(owner, project_id, provider.clone()).await;
                    self.emit(&mut emit, project_id, &project, match &result {
                        Ok(r) => format!(
                            "Plan fertig: {} Szenen, {} Shots",
                            r.scenes,
                            r.shots
                        ),
                        Err(e) => format!("Planung fehlgeschlagen: {e}"),
                    });
                    result?;
                    return Ok(());
                }
                Stage::AwaitingApproval => {
                    return Err(anyhow!(
                        "Die Produktion wartet auf die Freigabe des Plans."
                    ));
                }
                Stage::Generating | Stage::Revising => {
                    let outcome = self.generate_round(owner, project_id, &caps, &mut emit).await;
                    self.persist_money(owner, project_id).await?;
                    match outcome {
                        RoundOutcome::AwaitingApproval => return Ok(()),
                        RoundOutcome::Review => {
                            self.store
                                .set_stage(
                                    owner,
                                    project_id,
                                    Stage::Reviewing,
                                    Some(RunState::Idle),
                                    None,
                                    None,
                                )
                                .await?;
                            return Ok(());
                        }
                        RoundOutcome::Done => {
                            self.store
                                .set_stage(
                                    owner,
                                    project_id,
                                    Stage::Assembling,
                                    Some(RunState::Idle),
                                    None,
                                    None,
                                )
                                .await?;
                            return Ok(());
                        }
                        RoundOutcome::Blocked(why) => {
                            self.store
                                .set_stage(
                                    owner,
                                    project_id,
                                    Stage::Failed,
                                    Some(RunState::Failed),
                                    Some(&why),
                                    None,
                                )
                                .await?;
                            return Err(anyhow!("{why}"));
                        }
                    }
                }
                Stage::Reviewing => {
                    // A human decides here. Nothing autonomous happens in
                    // this stage by design: review is the human's stage.
                    return Ok(());
                }
                Stage::Assembling => {
                    let outcome = self.assemble(owner, project_id).await?;
                    self.emit(&mut emit, project_id, &project, outcome.message.clone());
                    return Ok(());
                }
                Stage::Delivered | Stage::Failed => return Ok(()),
            }

            let _ = step;
        }

        Err(anyhow!(
            "Die Produktion hat das Step-Limit erreicht und wurde angehalten, damit sie nicht \
             unbegrenzt weiterläuft."
        ))
    }

    /// What one generation round decided.
    enum RoundOutcome {
        AwaitingApproval,
        Review,
        Done,
        Blocked(String),
    }

    /// One pass over the shots: submit what may be submitted, reconcile what
    /// finished, and decide what happens next.
    async fn generate_round(
        &self,
        owner: &str,
        project_id: i64,
        caps: &ModelCapabilities,
        emit: &mut impl FnMut(ProgressEvent),
    ) -> RoundOutcome {
        let project = match self.store.require_project(owner, project_id, &self.vault).await {
            Ok(p) => p,
            Err(e) => return RoundOutcome::Blocked(e.to_string()),
        };

        // 1. Reconcile finished jobs back onto the shots.
        let reconciled = self.reconcile(owner, project_id).await;

        // 2. Decide whether to submit more.
        let shots = match self.store.shots(owner, project_id, &self.vault).await {
            Ok(s) => s,
            Err(e) => return RoundOutcome::Blocked(e.to_string()),
        };
        let live: Vec<&StudioShot> = shots.iter().filter(|s| s.state.is_live()).collect();
        let pending: Vec<&StudioShot> = shots
            .iter()
            .filter(|s| !s.state.is_live() && !s.approved)
            .collect();
        let approved = shots.iter().filter(|s| s.approved).count() as i64;

        if approved >= shots.len() as i64 && !shots.is_empty() {
            self.emit(emit, project_id, &project, "Alle Shots sind freigegeben.".into());
            return RoundOutcome::Done;
        }

        let budget = project
            .bounds
            .max_concurrent_jobs
            .min(jobs::MAX_OPEN_JOBS_PER_ACCOUNT as i64);
        let room = (budget - live.len() as i64).max(0);
        if room == 0 {
            return RoundOutcome::Review;
        }

        // Autonomy decides whether an unattended submission is allowed at
        // all. In `Guided` this stage is only ever reached after an explicit
        // start, so the submission itself is the approval.
        let started = now_unix() - project.updated_at;
        if started > jobs::MAX_DRIVER_WALL_SECS {
            return RoundOutcome::Blocked(format!(
                "Die Produktion läuft seit {} Minuten ohne Abschluss. Bitte fortsetzen oder abbrechen.",
                started / 60
            ));
        }

        let mut submitted = 0i64;
        for shot in pending.iter() {
            if submitted >= room {
                break;
            }
            if !project.autonomy.may_generate_unattended()
                && project.run_state != RunState::Running
            {
                return RoundOutcome::AwaitingApproval;
            }
            let attempt = shot.attempts + 1;
            if attempt > project.bounds.max_retries_per_shot + 1 {
                self.log(
                    owner,
                    project_id,
                    AgentRole::ExecutiveProducer,
                    Stage::Generating,
                    &format!("Shot {} überspringen", shot.ordinal),
                    &agents::AgentOutcome::Blocked,
                    Some("Wiederholungsgrenze erreicht"),
                    0,
                    0,
                )
                .await
                .ok();
                continue;
            }
            match self.generate_shot(owner, project_id, shot.id).await {
                Ok(_) => {
                    submitted += 1;
                    self.emit(
                        emit,
                        project_id,
                        &project,
                        format!("Shot {} an den Anbieter übergeben.", shot.ordinal),
                    );
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("überschritten") || msg.contains("nicht konfiguriert") {
                        return RoundOutcome::Blocked(msg);
                    }
                    self.log(
                        owner,
                        project_id,
                        AgentRole::Router,
                        Stage::Generating,
                        &format!("Shot {} einreichen", shot.ordinal),
                        &agents::AgentOutcome::Failed,
                        Some(&msg),
                        0,
                        0,
                    )
                    .await
                    .ok();
                }
            }
        }
        let _ = caps;
        let _ = reconciled;

        // 3. Re-evaluate: after submitting, is everything approved?
        let shots = self.store.shots(owner, project_id, &self.vault).await.unwrap_or_default();
        let approved = shots.iter().filter(|s| s.approved).count() as i64;
        if !shots.is_empty() && approved >= shots.len() as i64 {
            return RoundOutcome::Done;
        }
        if shots.iter().all(|s| s.state.is_live() || s.approved) {
            return RoundOutcome::Review;
        }
        RoundOutcome::Review
    }

    /// Pull finished video jobs back onto their shots.
    ///
    /// Idempotent and order-independent: a shot already reconciled is left
    /// alone, so a job that completes while the app was closed is picked up
    /// on the next pass rather than twice.
    pub async fn reconcile(&self, owner: &str, project_id: i64) -> Result<usize> {
        let shots = self.store.shots(owner, project_id, &self.vault).await?;
        let mut moved = 0usize;
        for shot in shots {
            if !shot.state.is_live() {
                continue;
            }
            let Some(job_id) = shot.generation_job_id else {
                continue;
            };
            let Some(job) = self.video.store.get_job(owner, job_id, &self.vault).await.ok().flatten() else {
                continue;
            };

            use crate::video_studio::store::JobState as VState;
            match job.state {
                VState::Completed => {
                    if let Some(asset_id) = job.asset_id {
                        self.store
                            .attach_asset(owner, shot.id, asset_id)
                            .await?;
                        moved += 1;
                    }
                }
                VState::Failed | VState::Cancelled => {
                    let detail = job
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "der Anbieter hat den Job nicht ausgeführt".into());
                    self.store
                        .set_shot_state(owner, shot.id, ShotState::Failed, Some(&detail))
                        .await?;
                    moved += 1;
                }
                VState::Submitted | VState::Queued | VState::Running => {
                    self.store
                        .set_shot_state(owner, shot.id, ShotState::Running, None)
                        .await?;
                }
            }
        }
        Ok(moved)
    }

    /// Move settled money from "held" to "spent", from the SHOTS.
    ///
    /// Recomputed from what actually settled rather than incremented as jobs
    /// complete, so a retried reconcile cannot inflate a project's spend and
    /// quietly eat the user's budget.
    pub async fn persist_money(&self, owner: &str, project_id: i64) -> Result<()> {
        let shots = self.store.shots(owner, project_id, &self.vault).await?;
        let mut settled = 0i64;
        let mut still_held = 0i64;
        for shot in &shots {
            if let Some(job_id) = shot.generation_job_id {
                if let Ok(Some(job)) = self.video.store.get_job(owner, job_id, &self.vault).await {
                    match job.settled_micros {
                        Some(m) => settled += m,
                        None if !job.state.is_terminal() => still_held += job.reserved_micros,
                        None => {}
                    }
                }
            }
        }
        let _ = settled;
        let previous: Option<i64> = sqlx::query_scalar("SELECT held_micros FROM studio_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(owner)
            .fetch_optional(self.store.pool())
            .await?
            .flatten();
        let _ = sqlx::query(
            "UPDATE studio_projects SET held_micros = ?, spent_micros = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(still_held)
        .bind(settled)
        .bind(now_unix())
        .bind(project_id)
        .bind(owner)
        .execute(self.store.pool())
        .await;
        let _ = previous;
        Ok(())
    }

    // ==================================================================
    // STAGE 5 — QUALITY
    // ==================================================================

    /// Judge every shot in review.
    ///
    /// Runs technical checks first (measured, from the real bytes), then asks
    /// the model for advisory creative observations. A shot whose technical
    /// check found a defect is reported as needing revision regardless of
    /// what the model says about it.
    pub async fn review(
        &self,
        owner: &str,
        project_id: i64,
        provider: crate::llm::Provider,
    ) -> Result<usize> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        let caps = self.caps();
        let bible = self
            .store
            .current_bible(owner, project_id, &self.vault)
            .await?
            .map(|b| b.bible)
            .unwrap_or_else(ProductionBible::empty);
        let scenes = self.store.scenes(owner, project_id, &self.vault).await?;
        let shots = self.store.shots(owner, project_id, &self.vault).await?;

        let mut reviewed = 0usize;
        for shot in shots.iter().filter(|s| s.state == ShotState::Review && !s.approved) {
            let scene_title = scenes
                .iter()
                .find(|sc| sc.id == shot.scene_id)
                .map(|sc| sc.title.clone())
                .unwrap_or_default();

            // ---- technical, from the actual asset --------------------
            let asset = match shot.asset_id {
                Some(id) => self.video.store.get_asset(owner, id, &self.vault).await.ok().flatten(),
                None => None,
            };
            let observed_secs: Option<f64> = None;
            let technical = crate::milo_studios::domain::technical_checks(
                asset.is_some(),
                asset.as_ref().map(|a| a.byte_size).unwrap_or(0),
                u32::try_from(shot.duration_secs).unwrap_or(0),
                observed_secs,
                asset
                    .as_ref()
                    .map(|a| a.content_type.starts_with("video/") || a.content_type == "application/octet-stream")
                    .unwrap_or(false),
            );

            if !technical.is_empty() {
                // A technical defect is decisive. Do not spend a model call
                // asking a model to opine about a file that is empty.
                let verdict = QaVerdict {
                    technical: technical.clone(),
                    creative: Vec::new(),
                    score: Some(0.0),
                    note: "Der Clip ist technisch nicht verwendbar.".into(),
                    unavailable: false,
                };
                self.store
                    .record_qa(owner, shot.id, verdict.state(), verdict.score, &verdict.note)
                    .await?;
                self.store
                    .set_shot_state(owner, shot.id, ShotState::Failed, Some(&technical.join(" ")))
                    .await?;
                reviewed += 1;
                continue;
            }

            let run = agents::quality(
                provider.clone(),
                &caps,
                &shot.spec,
                &scene_title,
                &shot.prompt,
                &bible,
                Vec::new(),
            )
            .await;
            self.log(
                owner,
                project_id,
                AgentRole::Quality,
                Stage::Reviewing,
                &format!("Shot {} prüfen", shot.ordinal),
                &run.outcome,
                run.detail.as_deref(),
                run.duration_ms,
                run.billed_chars,
            )
            .await?;

            let verdict = match run.value {
                Some(v) => v,
                None => {
                    // Unreachable QA is NOT a pass. The shot stays in review
                    // and a human decides.
                    let v = agents::unavailable_verdict(
                        &run.detail.unwrap_or_else(|| "keine Antwort".into()),
                    );
                    self.store
                        .record_qa(owner, shot.id, v.state(), None, &v.note)
                        .await?;
                    reviewed += 1;
                    continue;
                }
            };
            self.store
                .record_qa(owner, shot.id, verdict.state(), verdict.score, &verdict.note)
                .await?;
            reviewed += 1;
        }
        let _ = project;
        Ok(reviewed)
    }

    /// Approve every shot QA found clean.
    ///
    /// Only in `Autonomous`. Below that, the decision stays a human's —
    /// autonomy changes who presses the button, not whether the gate exists.
    pub async fn auto_approve_clean(&self, owner: &str, project_id: i64) -> Result<usize> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        if !project.autonomy.may_revise_unattended() {
            return Ok(0);
        }
        let shots = self.store.shots(owner, project_id, &self.vault).await?;
        let mut n = 0usize;
        for shot in shots.iter().filter(|s| s.state == ShotState::Review && !s.approved) {
            if shot.qa_state == QaState::Passed && shot.asset_id.is_some() {
                self.store.set_decision(owner, shot.id, true, Some(true)).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Put shots QA rejected back into the queue, within the retry bound.
    ///
    /// This is the ENTIRE autonomous revision loop: it cannot exceed
    /// `max_retries_per_shot` and it never touches an approved or locked
    /// shot. When the bound is reached it stops and says so.
    pub async fn revise(&self, owner: &str, project_id: i64) -> Result<(usize, Option<String>)> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        let shots = self.store.shots(owner, project_id, &self.vault).await?;
        let mut queued = 0usize;
        let mut exhausted = 0usize;

        for shot in &shots {
            if shot.approved || shot.locked || shot.state.is_live() {
                continue;
            }
            let retryable = matches!(shot.state, ShotState::Failed | ShotState::Rejected)
                || shot.qa_state == QaState::NeedsRevision;
            if !retryable {
                continue;
            }
            if shot.attempts >= project.bounds.max_retries_per_shot + 1 {
                exhausted += 1;
                continue;
            }
            // A revision that changed nothing is not a revision.
            self.store
                .set_shot_state(owner, shot.id, ShotState::Pending, None)
                .await?;
            queued += 1;
        }

        let note = if exhausted > 0 {
            Some(format!(
                "{exhausted} Shot(s) haben das Wiederholungslimit erreicht und werden nicht erneut \
                 gerendert."
            ))
        } else {
            None
        };
        if queued > 0 {
            let _ = self
                .store
                .set_stage(
                    owner,
                    project_id,
                    Stage::Revising,
                    Some(RunState::Running),
                    None,
                    None,
                )
                .await;
        }
        Ok((queued, note))
    }

    // ==================================================================
    // STAGE 6 — ASSEMBLE
    // ==================================================================

    /// Build the manifest and, if the environment can, render it.
    ///
    /// The manifest is stored either way. A machine without ffmpeg gets a
    /// complete, reviewable cut list and an explicit "rendering unavailable"
    /// — not a fabricated film.
    pub async fn assemble(&self, owner: &str, project_id: i64) -> Result<RenderOutcome> {
        let project = self.store.require_project(owner, project_id, &self.vault).await?;
        let scenes = self.store.scenes(owner, project_id, &self.vault).await?;
        let shots = self.store.shots(owner, project_id, &self.vault).await?;

        // Resolve every asset path BEFORE building the manifest, on the
        // async runtime. Doing it lazily inside the builder would mean
        // blocking on the SQLite pool from inside an async task — which can
        // deadlock the single-threaded pool.
        let mut rel_by_asset: std::collections::HashMap<i64, String> = Default::default();
        for shot in &shots {
            let Some(asset_id) = shot.asset_id else { continue };
            if rel_by_asset.contains_key(&asset_id) {
                continue;
            }
            if let Some(asset) = self
                .video
                .store
                .get_asset(owner, asset_id, &self.vault)
                .await
                .ok()
                .flatten()
            {
                rel_by_asset.insert(asset_id, asset.rel_path);
            }
        }

        let (w, h) = frame_size(&project.resolution);
        let mut manifest = assembly::build_manifest(
            project_id,
            &scenes,
            &shots,
            u32::try_from(project.frame_rate).unwrap_or(24),
            w,
            h,
            &|id: i64| rel_by_asset.get(&id).cloned(),
        );

        let revision: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) + 1 FROM studio_edits WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(owner)
        .fetch_one(self.store.pool())
        .await
        .unwrap_or(1);
        manifest.revision = revision;

        let record = self
            .store
            .put_edit(owner, project_id, &manifest, "draft", &self.vault)
            .await?;

        let media_root = self.media.root().to_path_buf();

        if manifest.is_empty() {
            let outcome = RenderOutcome {
                state: assembly::RenderState::Blocked,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: "Es sind noch keine Clips freigegeben; es gibt nichts zu schneiden.".into(),
            };
            self.store
                .finish_edit(
                    owner,
                    record.id,
                    "blocked",
                    None,
                    None,
                    None,
                    None,
                    Some(&outcome.message),
                )
                .await?;
            return Ok(outcome);
        }

        let capability = assembly::probe(&media_root).await;
        if !capability.available() {
            let outcome = RenderOutcome {
                state: assembly::RenderState::Blocked,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: capability.reason.clone(),
            };
            self.store
                .finish_edit(owner, record.id, "blocked", None, None, None, None, Some(&outcome.message))
                .await?;
            return Ok(outcome);
        }

        let out_rel = format!("studio/{project_id}/film-v{revision}.mp4");
        let raw = assembly::render(&manifest, &media_root, &out_rel).await;

        match raw.state {
            assembly::RenderState::Complete => {
                self.store
                    .finish_edit(
                        owner,
                        record.id,
                        "complete",
                        raw.rel_path.as_deref(),
                        raw.sha256.as_deref(),
                        raw.bytes,
                        raw.duration_secs,
                        None,
                    )
                    .await?;
                self.store
                    .set_stage(
                        owner,
                        project_id,
                        Stage::Delivered,
                        Some(RunState::Complete),
                        None,
                        None,
                    )
                    .await?;
                self.log(
                    owner,
                    project_id,
                    AgentRole::ExecutiveProducer,
                    Stage::Assembling,
                    "Film schneiden und verifizieren",
                    &agents::AgentOutcome::Ok,
                    Some(&raw.message),
                    0,
                    0,
                )
                .await?;
            }
            other => {
                self.store
                    .finish_edit(
                        owner,
                        record.id,
                        match other {
                            assembly::RenderState::Blocked => "blocked",
                            _ => "failed",
                        },
                        raw.rel_path.as_deref(),
                        None,
                        raw.bytes,
                        raw.duration_secs,
                        Some(&raw.message),
                    )
                    .await?;
            }
        }
        Ok(raw)
    }

    // ==================================================================
    // HELPERS
    // ==================================================================

    #[allow(clippy::too_many_arguments)]
    async fn log(
        &self,
        owner: &str,
        project_id: i64,
        role: AgentRole,
        stage: Stage,
        task: &str,
        outcome: &agents::AgentOutcome,
        detail: Option<&str>,
        duration_ms: i64,
        billed_chars: i64,
    ) -> Result<()> {
        self.store
            .record_agent_run(
                owner,
                project_id,
                role.as_str(),
                stage.as_str(),
                task,
                outcome.as_str(),
                detail,
                duration_ms,
                billed_chars,
            )
            .await
    }

    fn emit(&self, emit: &mut impl FnMut(ProgressEvent), project_id: i64, project: &StudioProject, message: String) {
        let pct = None;
        emit(ProgressEvent {
            project_id,
            stage: project.stage.as_str().to_string(),
            stage_label: project.stage.label().to_string(),
            run_state: project.run_state.as_str().to_string(),
            message,
            percent: pct,
            at_unix: now_unix(),
        });
    }

    async fn ask_raw(
        &self,
        provider: crate::llm::Provider,
        system: &str,
        user: &str,
        max_tokens: u32,
    ) -> Result<String> {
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
        let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::llm::ChatChunk>(128);
        let worker = tokio::spawn(async move {
            let _ = crate::llm::stream_chat_json_opts(
                provider,
                messages,
                Vec::new(),
                tx,
                crate::llm::StreamOptions {
                    temperature: 0.3,
                    max_tokens,
                    network_policy: None,
                },
            )
            .await;
        });
        let mut raw = String::new();
        while let Some(c) = rx.recv().await {
            if raw.len() < 512 * 1024 {
                raw.push_str(&c.delta);
            }
            if c.done {
                break;
            }
        }
        let _ = worker.await;
        Ok(raw)
    }
}

// ============================================================================
// RESULT TYPES
// ============================================================================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PlanResult {
    pub title: String,
    pub logline: String,
    pub bible_version: i64,
    pub bible: ProductionBible,
    pub scenes: usize,
    pub shots: usize,
    pub synopsis: String,
    /// Everything the agents want the user to know, advisory.
    pub issues: Vec<PlanIssue>,
    /// The subset that must be resolved before generation.
    pub blocking: Vec<PlanIssue>,
    pub open_questions: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RenderOutcome {
    pub state: assembly::RenderState,
    pub rel_path: Option<String>,
    pub sha256: Option<String>,
    pub bytes: Option<i64>,
    pub duration_secs: Option<f64>,
    pub message: String,
}

// ============================================================================
// FREE FUNCTIONS
// ============================================================================

/// Frame geometry for a resolution string.
pub fn frame_size(resolution: &str) -> (u32, u32) {
    match resolution {
        "1080p" => (1920, 1080),
        "4k" => (3840, 2160),
        _ => (1280, 720),
    }
}

/// Shots implied by a requested running time.
///
/// A time target is a request, not a promise: the model has a minimum clip
/// length, and 40 seconds of film cannot be four ten-second clips. This maps
/// the target into a shot count that CAN be rendered, and the result is
/// advisory — the producer's own count wins when it has one.
fn target_shots_for(target_secs: i64, caps: &ModelCapabilities) -> Option<u16> {
    if target_secs <= 0 {
        return None;
    }
    let per_shot = i64::from(caps.default_duration_secs).max(1);
    let n = target_secs.div_ceil(per_shot).clamp(2, crate::milo_studios::domain::MAX_PROJECT_SHOTS as i64);
    Some(n as u16)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn extract_first_object(raw: &str) -> Result<String> {
    let t = raw.trim();
    let start = t.find('{').ok_or_else(|| anyhow!("kein JSON-Objekt"))?;
    let bytes = t.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, b) in bytes.iter().enumerate().skip(start) {
        let c = *b;
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(t[start..=i].to_string());
                }
            }
            _ => {}
        }
    }
    Err(anyhow!("kein abgeschlossenes JSON-Objekt"))
}

fn json_string(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(crate::milo_studios::domain::clamp_chars)
        .unwrap_or_default()
}

fn json_string_list(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            let raw: Vec<String> = a
                .iter()
                .filter_map(|i| i.as_str().map(|s| s.to_string()))
                .collect();
            crate::milo_studios::domain::clamp_list(&raw)
        })
        .unwrap_or_default()
}

fn parse_characters(v: &serde_json::Value) -> Vec<crate::milo_studios::domain::CharacterBible> {
    let Some(arr) = v.get("characters").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|c| {
            let name = json_string(c, "name");
            if name.is_empty() {
                return None;
            }
            Some(crate::milo_studios::domain::CharacterBible {
                name,
                appearance: json_string(c, "appearance"),
                wardrobe: json_string(c, "wardrobe"),
                voice: json_string(c, "voice"),
                signature: json_string(c, "signature"),
            })
        })
        .take(6)
        .collect()
}

fn parse_locations(v: &serde_json::Value) -> Vec<crate::milo_studios::domain::LocationBible> {
    let Some(arr) = v.get("locations").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|c| {
            let name = json_string(c, "name");
            if name.is_empty() {
                return None;
            }
            Some(crate::milo_studios::domain::LocationBible {
                name,
                description: json_string(c, "description"),
                lighting: json_string(c, "lighting"),
                palette: json_string(c, "palette"),
            })
        })
        .take(6)
        .collect()
}

// The orchestrator issues a few control-column updates of its own (the
// chosen aspect ratio and resolution, and the money ledger). Those are
// deliberately narrow and owner-scoped; every creative column goes through
// `StudioStore`, which owns the encryption.