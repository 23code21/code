// sre_deployment_hook.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The concrete `DeploymentHook` implementation for the production
// SRE loop.
//
// `production_sre.rs` defines the extension point:
//
//     #[async_trait]
//     pub trait DeploymentHook: Send + Sync {
//         async fn deploy(&self, req: DeploymentRequest) -> Result<DeploymentOutcome>;
//         async fn rollback(&self, deployment_id: &str, reason: &str) -> Result<()>;
//         fn label(&self) -> &'static str;
//     }
//
// `deployment.rs` provides the real Deployment / Release /
// Environment Controller.
//
// This file is the adapter: it converts an SRE `DeploymentRequest`
// into a `DeploymentSpec`, calls `DeploymentEngine::deploy`, waits
// for the terminal state, and returns a `DeploymentOutcome`. On a
// failed deploy, the SRE engine calls `rollback`, which this adapter
// forwards to `DeploymentEngine::rollback` — but only when the
// deployment reached `Deployed`. A deployment that never reached
// `Deployed` has nothing to roll back; the adapter logs that fact
// and returns `Ok(())` rather than failing.
//
// ============================================================================
// DESIGN CONTRACT
// ============================================================================
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every field is bounded. Every string has a `MAX_*_BYTES`.
//   3. The adapter is stateless with respect to deployment records.
//      It looks up a record by id from the engine on every
//      `rollback`. There is no in-memory map to go stale.
//   4. `rollback` is idempotent. Rolling back a deployment that is
//      already `RolledBack` returns `Ok(())`.
//   5. `rollback` refuses only when the deployment id is unknown to
//      the engine. Every other terminal state returns `Ok(())` with
//      a warning, because there is nothing to roll back.
//   6. The adapter refuses an unknown environment string. A typo in
//      `req.environment` is a hard failure, not a silent default.
//   7. The spec built by `build_spec` is validated before the engine
//      is called. A bad spec is reported as a `DeploymentOutcome`
//      with `succeeded = false` and a precise error, not as a
//      propagated `Err`.
//   8. The deployment timeout is enforced by the adapter with a
//      wall-clock `tokio::time::timeout`. The engine also has its
//      own timeout; the adapter's is the upper bound the SRE engine
//      observes.
//   9. The artifact reference is templated with `{revision}` and
//      `{service}`. A reference without `{revision}` is refused at
//      construction time.
//  10. The spec always carries the SRE incident id as a label
//      (`milo.sre.incident=<id>`), so a post-mortem can correlate a
//      deployment back to the incident that triggered it.

use anyhow::{anyhow, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use crate::deployment::{
    DeploymentArtifact, DeploymentEngine, DeploymentEnvironment, DeploymentSpec, DeploymentStatus,
    HealthProbe, ProviderKind, RolloutStrategy,
};
use crate::production_sre::{DeploymentHook, DeploymentOutcome, DeploymentRequest};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Hard cap on the deployment timeout.
pub const HARD_DEPLOY_TIMEOUT_SECS: u64 = 86_400;

/// Maximum length of an artifact reference template.
pub const MAX_REFERENCE_TEMPLATE_BYTES: usize = 4_096;

/// Maximum length of a rollback reason.
pub const MAX_ROLLBACK_REASON_BYTES: usize = 1_024;

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SreDeploymentHookConfig {
    /// The provider used for every deployment the SRE engine
    /// initiates.
    ///
    /// `ProviderKind::Local` is accepted here; the *spec* validator
    /// refuses `Local` when the environment is `Production`. That
    /// means a test can use `Local` against a `Dev` or `Staging`
    /// request, and a production request with `Local` is reported as
    /// a failed deployment with a precise reason.
    pub provider: ProviderKind,
    /// The rollout strategy.
    pub strategy: RolloutStrategy,
    /// The artifact reference template.
    ///
    /// `{revision}` and `{service}` are substituted.
    ///
    /// Examples:
    ///   * `"ghcr.io/example/api:{revision}"`
    ///   * `"myregistry/{service}:{revision}"`
    ///   * `"registry.local/{service}/{revision}"`
    pub artifact_reference_template: String,
    /// The artifact name. Human-readable; goes into the deployment
    /// evidence.
    pub artifact_name: String,
    /// Health probes applied to every deployment.
    ///
    /// A production deployment requires at least one probe; the
    /// `deployment.rs` spec validator refuses a production spec with
    /// no probe. The adapter does not override that rule.
    pub health_probes: Vec<HealthProbe>,
    /// The namespace (Kubernetes namespace, CloudVm host, Docker
    /// project). `None` uses the engine's default.
    pub namespace: Option<String>,
    /// Wall-clock budget for a single deployment. The SRE stage
    /// waits at most this long for the deployment to reach a
    /// terminal state.
    pub deploy_timeout_secs: u64,
    /// Free-form labels applied to every deployment.
    pub labels: Vec<(String, String)>,
}

impl Default for SreDeploymentHookConfig {
    fn default() -> Self {
        Self {
            provider: ProviderKind::Kubernetes,
            strategy: RolloutStrategy::Rolling,
            artifact_reference_template: "registry.local/{service}:{revision}".into(),
            artifact_name: "app".into(),
            health_probes: vec![HealthProbe::http("http://127.0.0.1/health")],
            namespace: None,
            deploy_timeout_secs: 900,
            labels: Vec::new(),
        }
    }
}

impl SreDeploymentHookConfig {
    pub fn with_provider(mut self, p: ProviderKind) -> Self {
        self.provider = p;
        self
    }

    pub fn with_strategy(mut self, s: RolloutStrategy) -> Self {
        self.strategy = s;
        self
    }

    pub fn with_artifact_reference(mut self, template: impl Into<String>) -> Self {
        self.artifact_reference_template = template.into();
        self
    }

    pub fn with_artifact_name(mut self, name: impl Into<String>) -> Self {
        self.artifact_name = name.into();
        self
    }

    pub fn with_health_probe(mut self, p: HealthProbe) -> Self {
        self.health_probes.push(p);
        self
    }

    pub fn with_health_probes(mut self, ps: Vec<HealthProbe>) -> Self {
        self.health_probes = ps;
        self
    }

    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace = Some(ns.into());
        self
    }

    pub fn with_deploy_timeout(mut self, secs: u64) -> Self {
        self.deploy_timeout_secs = secs.clamp(1, HARD_DEPLOY_TIMEOUT_SECS);
        self
    }

    pub fn with_label(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.labels.len() >= 32 {
            return self;
        }
        let k = k.into();
        let v = v.into();
        if k.is_empty() || k.chars().any(char::is_control) {
            return self;
        }
        if v.chars().any(char::is_control) {
            return self;
        }
        self.labels.push((k, v));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.artifact_name.trim().is_empty() {
            return Err(anyhow!("artifact_name is empty"));
        }
        if self.artifact_name.len() > 253 {
            return Err(anyhow!("artifact_name too long"));
        }
        if self.artifact_reference_template.trim().is_empty() {
            return Err(anyhow!("artifact_reference_template is empty"));
        }
        if self.artifact_reference_template.len() > MAX_REFERENCE_TEMPLATE_BYTES {
            return Err(anyhow!(
                "artifact_reference_template exceeds {MAX_REFERENCE_TEMPLATE_BYTES} bytes"
            ));
        }
        if !self.artifact_reference_template.contains("{revision}") {
            return Err(anyhow!(
                "artifact_reference_template must contain '{{revision}}'"
            ));
        }
        if self.deploy_timeout_secs == 0 || self.deploy_timeout_secs > HARD_DEPLOY_TIMEOUT_SECS {
            return Err(anyhow!(
                "deploy_timeout_secs out of range [1, {HARD_DEPLOY_TIMEOUT_SECS}]: {}",
                self.deploy_timeout_secs
            ));
        }
        for p in &self.health_probes {
            p.validate()?;
        }
        Ok(())
    }
}

// ============================================================================
// HOOK
// ============================================================================

pub struct DeploymentEngineHook {
    engine: Arc<DeploymentEngine>,
    config: SreDeploymentHookConfig,
}

impl std::fmt::Debug for DeploymentEngineHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentEngineHook")
            .field("provider", &self.config.provider)
            .field("strategy", &self.config.strategy)
            .field("artifact_name", &self.config.artifact_name)
            .field("deploy_timeout_secs", &self.config.deploy_timeout_secs)
            .finish()
    }
}

impl DeploymentEngineHook {
    pub fn new(engine: Arc<DeploymentEngine>, config: SreDeploymentHookConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { engine, config })
    }

    pub fn engine(&self) -> &Arc<DeploymentEngine> {
        &self.engine
    }

    pub fn config(&self) -> &SreDeploymentHookConfig {
        &self.config
    }

    /// Build a `DeploymentSpec` from an SRE `DeploymentRequest`.
    ///
    /// The function is public so a caller can dry-run the
    /// translation (e.g. print the spec before the SRE engine is
    /// wired).
    pub fn build_spec(&self, req: &DeploymentRequest) -> Result<DeploymentSpec> {
        let environment = parse_environment(&req.environment)?;

        // Substitute `{revision}` and `{service}` in the template.
        let reference = self
            .config
            .artifact_reference_template
            .replace("{revision}", &req.revision)
            .replace("{service}", &req.service);
        if reference.len() > MAX_REFERENCE_TEMPLATE_BYTES {
            return Err(anyhow!(
                "artifact reference exceeds {MAX_REFERENCE_TEMPLATE_BYTES} bytes"
            ));
        }

        let artifact = DeploymentArtifact::new(self.config.artifact_name.clone(), reference);

        let mut spec = DeploymentSpec::new(
            req.service.clone(),
            environment,
            req.revision.clone(),
            self.config.provider,
        )
        .with_strategy(self.config.strategy)
        .with_artifact(artifact)
        .with_timeout(self.config.deploy_timeout_secs);

        if let Some(prev) = &req.previous_revision {
            spec = spec.with_previous_revision(prev.clone());
        }
        let ns = req.namespace.as_ref().or(self.config.namespace.as_ref());
        if let Some(ns) = ns {
            spec = spec.with_namespace(ns.clone());
        }
        for p in &self.config.health_probes {
            spec = spec.with_health_probe(p.clone());
        }
        for (k, v) in &self.config.labels {
            spec = spec.with_label(k.clone(), v.clone());
        }
        // Bind the deployment back to the incident that triggered it.
        spec = spec.with_label("milo.sre.incident", req.incident_id.clone());
        Ok(spec)
    }
}

#[async_trait::async_trait]
impl DeploymentHook for DeploymentEngineHook {
    async fn deploy(&self, req: DeploymentRequest) -> Result<DeploymentOutcome> {
        let started = Instant::now();

        // 1. Build the spec. A build failure is reported as a
        //    failed outcome, not as a propagated `Err`. The SRE
        //    engine's `handle_deploy_failure` handles both, but a
        //    `DeploymentOutcome` carries more context.
        let spec = match self.build_spec(&req) {
            Ok(s) => s,
            Err(e) => {
                return Ok(DeploymentOutcome {
                    deployment_id: String::new(),
                    succeeded: false,
                    error: Some(format!("build spec: {e:#}")),
                    elapsed_secs: started.elapsed().as_secs(),
                });
            }
        };

        // 2. Validate the spec. A production spec without a health
        //    probe is refused here, with a precise message.
        if let Err(e) = spec.validate() {
            return Ok(DeploymentOutcome {
                deployment_id: String::new(),
                succeeded: false,
                error: Some(format!("invalid spec: {e:#}")),
                elapsed_secs: started.elapsed().as_secs(),
            });
        }

        // 3. Submit to the engine.
        let handle = match self.engine.deploy(spec).await {
            Ok(h) => h,
            Err(e) => {
                return Ok(DeploymentOutcome {
                    deployment_id: String::new(),
                    succeeded: false,
                    error: Some(format!("engine deploy: {e:#}")),
                    elapsed_secs: started.elapsed().as_secs(),
                });
            }
        };
        let id = handle.id().to_string();
        info!(
            deployment_id = %id,
            service = %req.service,
            revision = %req.revision,
            incident = %req.incident_id,
            "sre deploy submitted to engine"
        );

        // 4. Wait for terminal, bounded by the adapter's timeout.
        let timeout = Duration::from_secs(self.config.deploy_timeout_secs);
        let record = match tokio::time::timeout(timeout, handle.wait_terminal()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Ok(DeploymentOutcome {
                    deployment_id: id,
                    succeeded: false,
                    error: Some(format!("wait_terminal: {e:#}")),
                    elapsed_secs: started.elapsed().as_secs(),
                });
            }
            Err(_) => {
                warn!(
                    deployment_id = %id,
                    "deployment timed out waiting for terminal state"
                );
                return Ok(DeploymentOutcome {
                    deployment_id: id,
                    succeeded: false,
                    error: Some(format!(
                        "deployment timed out after {}s",
                        self.config.deploy_timeout_secs
                    )),
                    elapsed_secs: started.elapsed().as_secs(),
                });
            }
        };

        // 5. Translate the terminal record into a DeploymentOutcome.
        let succeeded = record.succeeded();
        let error = if succeeded {
            None
        } else {
            Some(
                record
                    .last_error
                    .clone()
                    .unwrap_or_else(|| format!("terminal state: {}", record.status.label())),
            )
        };
        Ok(DeploymentOutcome {
            deployment_id: id,
            succeeded,
            error,
            elapsed_secs: started.elapsed().as_secs(),
        })
    }

    async fn rollback(&self, deployment_id: &str, reason: &str) -> Result<()> {
        // Look up the record. A missing id is the only hard error.
        let Some(record) = self.engine.get(deployment_id).await else {
            return Err(anyhow!("unknown deployment id '{deployment_id}'"));
        };

        match record.status {
            DeploymentStatus::Deployed => {
                let reason = truncate_utf8(reason, MAX_ROLLBACK_REASON_BYTES);
                info!(
                    deployment_id = %deployment_id,
                    reason = %reason,
                    "sre rollback requested"
                );
                self.engine
                    .rollback(deployment_id, &reason)
                    .await
                    .map_err(|e| anyhow!("engine rollback: {e:#}"))?;
                Ok(())
            }
            DeploymentStatus::RolledBack => {
                // Idempotent: already rolled back.
                debug!(
                    deployment_id = %deployment_id,
                    "rollback skipped: deployment already rolled back"
                );
                Ok(())
            }
            other @ DeploymentStatus::Pending
            | other @ DeploymentStatus::Preparing
            | other @ DeploymentStatus::Rolling
            | other @ DeploymentStatus::HealthChecking
            | other @ DeploymentStatus::SwitchingTraffic
            | other @ DeploymentStatus::Validating
            | other @ DeploymentStatus::RollingBack
            | other @ DeploymentStatus::Failed
            | other @ DeploymentStatus::Cancelled => {
                // Nothing to roll back: the rollout failed before the
                // traffic switch, so the previous version is still in
                // place.
                warn!(
                    deployment_id = %deployment_id,
                    state = %other.label(),
                    "rollback skipped: deployment never reached Deployed"
                );
                Ok(())
            }
        }
    }

    fn label(&self) -> &'static str {
        "deployment_engine"
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn parse_environment(s: &str) -> Result<DeploymentEnvironment> {
    match s.trim().to_ascii_lowercase().as_str() {
        "dev" | "development" => Ok(DeploymentEnvironment::Dev),
        "staging" | "stage" | "test" | "qa" | "preprod" | "pre-prod" => {
            Ok(DeploymentEnvironment::Staging)
        }
        "prod" | "production" | "live" => Ok(DeploymentEnvironment::Production),
        "" => Err(anyhow!("environment is empty")),
        other => Err(anyhow!(
            "unknown environment '{other}': expected one of dev, staging, production"
        )),
    }
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::deployment::DeploymentConfig;
    use tempfile::tempdir;

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    fn mock_engine() -> (tempfile::TempDir, Arc<DeploymentEngine>) {
        let scratch = tempdir().unwrap();
        let cfg = DeploymentConfig {
            scratch_dir: scratch.path().to_path_buf(),
            ..Default::default()
        };
        let engine = DeploymentEngine::with_default_providers(cfg).unwrap();
        (scratch, engine)
    }

    fn local_hook_config() -> SreDeploymentHookConfig {
        SreDeploymentHookConfig {
            provider: ProviderKind::Local,
            strategy: RolloutStrategy::Recreate,
            artifact_reference_template: "local/{service}:{revision}".into(),
            artifact_name: "app".into(),
            health_probes: Vec::new(), // Dev doesn't need probes
            namespace: None,
            deploy_timeout_secs: 60,
            labels: Vec::new(),
        }
    }

    fn req_for(env: &str) -> DeploymentRequest {
        DeploymentRequest {
            incident_id: "inc-1".into(),
            service: "svc".into(),
            environment: env.into(),
            revision: "v1".into(),
            previous_revision: None,
            namespace: None,
        }
    }

    // ---------------------------------------------------------------
    // Environment parser
    // ---------------------------------------------------------------

    #[test]
    fn parse_environment_dev() {
        assert_eq!(
            parse_environment("dev").unwrap(),
            DeploymentEnvironment::Dev
        );
        assert_eq!(
            parse_environment("development").unwrap(),
            DeploymentEnvironment::Dev
        );
        assert_eq!(
            parse_environment("DEV").unwrap(),
            DeploymentEnvironment::Dev
        );
    }

    #[test]
    fn parse_environment_staging() {
        for s in ["staging", "stage", "test", "qa", "preprod", "pre-prod"] {
            assert_eq!(
                parse_environment(s).unwrap(),
                DeploymentEnvironment::Staging,
                "{s}"
            );
        }
    }

    #[test]
    fn parse_environment_production() {
        for s in ["prod", "production", "live", "PROD"] {
            assert_eq!(
                parse_environment(s).unwrap(),
                DeploymentEnvironment::Production,
                "{s}"
            );
        }
    }

    #[test]
    fn parse_environment_rejects_unknown() {
        assert!(parse_environment("").is_err());
        assert!(parse_environment("stg").is_err());
        assert!(parse_environment("xyz").is_err());
    }

    // ---------------------------------------------------------------
    // Config validation
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(SreDeploymentHookConfig::default().validate().is_ok());
    }

    #[test]
    fn config_requires_revision_placeholder() {
        let c = SreDeploymentHookConfig {
            artifact_reference_template: "registry/{service}:latest".into(),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_empty_artifact_name() {
        let c = SreDeploymentHookConfig {
            artifact_name: "".into(),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_oversized_template() {
        let c = SreDeploymentHookConfig {
            artifact_reference_template: format!(
                "{}{{revision}}",
                "x".repeat(MAX_REFERENCE_TEMPLATE_BYTES)
            ),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let c = SreDeploymentHookConfig {
            deploy_timeout_secs: 0,
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps_deploy_timeout() {
        let c = SreDeploymentHookConfig::default().with_deploy_timeout(0);
        assert_eq!(c.deploy_timeout_secs, 1);
        let c = SreDeploymentHookConfig::default().with_deploy_timeout(u64::MAX);
        assert!(c.deploy_timeout_secs <= HARD_DEPLOY_TIMEOUT_SECS);
    }

    #[test]
    fn config_builders_work() {
        let c = SreDeploymentHookConfig::default()
            .with_provider(ProviderKind::Docker)
            .with_strategy(RolloutStrategy::BlueGreen)
            .with_artifact_name("api")
            .with_artifact_reference("ghcr.io/x/api:{revision}")
            .with_namespace("prod")
            .with_label("team", "core");
        assert_eq!(c.provider, ProviderKind::Docker);
        assert_eq!(c.strategy, RolloutStrategy::BlueGreen);
        assert_eq!(c.artifact_name, "api");
        assert_eq!(c.artifact_reference_template, "ghcr.io/x/api:{revision}");
        assert_eq!(c.namespace.as_deref(), Some("prod"));
        assert_eq!(c.labels.len(), 1);
    }

    // ---------------------------------------------------------------
    // build_spec
    // ---------------------------------------------------------------

    #[test]
    fn build_spec_substitutes_revision() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let spec = hook.build_spec(&req_for("dev")).unwrap();
        let refs: Vec<&str> = spec
            .artifacts
            .iter()
            .map(|a| a.reference.as_str())
            .collect();
        assert_eq!(refs, vec!["local/svc:v1"]);
    }

    #[test]
    fn build_spec_substitutes_service() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(
            engine,
            SreDeploymentHookConfig {
                artifact_reference_template: "reg/{service}:{revision}".into(),
                ..local_hook_config()
            },
        )
        .unwrap();
        let spec = hook.build_spec(&req_for("dev")).unwrap();
        assert_eq!(spec.artifacts[0].reference, "reg/svc:v1");
    }

    #[test]
    fn build_spec_adds_incident_label() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let spec = hook.build_spec(&req_for("dev")).unwrap();
        assert_eq!(
            spec.labels.get("milo.sre.incident").map(|s| s.as_str()),
            Some("inc-1")
        );
    }

    #[test]
    fn build_spec_carries_previous_revision() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let mut req = req_for("dev");
        req.previous_revision = Some("v0".into());
        let spec = hook.build_spec(&req).unwrap();
        assert_eq!(spec.previous_revision.as_deref(), Some("v0"));
    }

    #[test]
    fn build_spec_uses_config_namespace_as_fallback() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(
            engine,
            SreDeploymentHookConfig {
                namespace: Some("from-config".into()),
                ..local_hook_config()
            },
        )
        .unwrap();
        let spec = hook.build_spec(&req_for("dev")).unwrap();
        assert_eq!(spec.namespace.as_deref(), Some("from-config"));
    }

    #[test]
    fn build_spec_request_namespace_overrides_config() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(
            engine,
            SreDeploymentHookConfig {
                namespace: Some("from-config".into()),
                ..local_hook_config()
            },
        )
        .unwrap();
        let mut req = req_for("dev");
        req.namespace = Some("from-request".into());
        let spec = hook.build_spec(&req).unwrap();
        assert_eq!(spec.namespace.as_deref(), Some("from-request"));
    }

    #[test]
    fn build_spec_carries_probes() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(
            engine,
            SreDeploymentHookConfig {
                health_probes: vec![
                    HealthProbe::http("https://x/health"),
                    HealthProbe::tcp("127.0.0.1", 8080),
                ],
                ..local_hook_config()
            },
        )
        .unwrap();
        let spec = hook.build_spec(&req_for("dev")).unwrap();
        assert_eq!(spec.health_probes.len(), 2);
    }

    #[test]
    fn build_spec_rejects_unknown_environment() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        assert!(hook.build_spec(&req_for("stg")).is_err());
    }

    #[test]
    fn build_spec_production_requires_probes() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        // local_hook_config has no probes; a production request
        // should fail spec validation.
        let spec = hook.build_spec(&req_for("production")).unwrap();
        assert!(spec.validate().is_err());
    }

    // ---------------------------------------------------------------
    // deploy (Dev environment)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn deploy_succeeds_for_dev_local() {
        let _g = crate::kill_switch::test_guard();
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let req = req_for("dev");
        let outcome = hook.deploy(req).await.unwrap();
        assert!(outcome.succeeded, "{:?}", outcome.error);
        assert!(!outcome.deployment_id.is_empty());
    }

    #[tokio::test]
    async fn deploy_reports_bad_spec_as_failed_outcome() {
        let _g = crate::kill_switch::test_guard();
        let (_d, engine) = mock_engine();
        // A production request with no probes; the spec validator
        // refuses it. The adapter must return a failed
        // `DeploymentOutcome`, not a propagated `Err`.
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let req = req_for("production");
        let outcome = hook.deploy(req).await.unwrap();
        assert!(!outcome.succeeded);
        assert!(outcome.error.is_some());
        assert!(outcome.error.unwrap().contains("invalid spec"));
    }

    #[tokio::test]
    async fn deploy_reports_unknown_environment_as_failed_outcome() {
        let _g = crate::kill_switch::test_guard();
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let req = req_for("bogus");
        let outcome = hook.deploy(req).await.unwrap();
        assert!(!outcome.succeeded);
        assert!(outcome.error.unwrap().contains("unknown environment"));
    }

    // ---------------------------------------------------------------
    // rollback
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn rollback_unknown_id_is_error() {
        let _g = crate::kill_switch::test_guard();
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let r = hook.rollback("nonexistent", "test").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn rollback_after_successful_deploy_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let mut req = req_for("dev");
        req.previous_revision = Some("v0".into());
        let outcome = hook.deploy(req).await.unwrap();
        assert!(outcome.succeeded, "{:?}", outcome.error);
        // First rollback: real.
        hook.rollback(&outcome.deployment_id, "test").await.unwrap();
        // Second rollback: idempotent, must not error.
        hook.rollback(&outcome.deployment_id, "test again")
            .await
            .unwrap();
    }

    // ---------------------------------------------------------------
    // label
    // ---------------------------------------------------------------

    #[test]
    fn hook_label_is_stable() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        assert_eq!(hook.label(), "deployment_engine");
    }

    // ---------------------------------------------------------------
    // Debug output
    // ---------------------------------------------------------------

    #[test]
    fn hook_debug_output() {
        let (_d, engine) = mock_engine();
        let hook = DeploymentEngineHook::new(engine, local_hook_config()).unwrap();
        let s = format!("{hook:?}");
        assert!(s.contains("DeploymentEngineHook"));
        assert!(s.contains("Local") || s.contains("provider"));
    }

    // ---------------------------------------------------------------
    // truncate_utf8
    // ---------------------------------------------------------------

    #[test]
    fn truncate_respects_utf8_boundary() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
