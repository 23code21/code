// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
// Model catalog: the model selection surface.
//
// Contract:
//   - DeepSeek Flash v4.1 is the main model. It is free with daily
//     limits and metered from credits once the limits are reached or a
//     subscriber spends their balance.
//   - The paid catalog contains only current DeepSeek models. No
//     retired third-party models and no invented benchmarks.
//   - Every cloud model is marked as cloud in the picker. The badge is
//     a fact about where inference runs, not a preference.
//   - Video generation models (Seedance 2.5) are cloud-only and marked.
//   - Custom models are honest profiles on top of DeepSeek Flash v4.1:
    //     a name, a system instruction, and conservative generation
    //     settings. They are usable immediately in code. They are not a
    //     fine-tune and the UI never claims they are.
//   - Custom model creation requires the +++ tier (5000€/mo).
//   - Pure data plus one small JSON store: no network, no key storage.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where a model's inference runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelDeployment {
    /// Runs fully on this machine. No data leaves the device.
    Local,
    /// Runs on a provider's infrastructure. Marked "Cloud" in the UI;
    /// metered in credits.
    Cloud,
}

impl ModelDeployment {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Cloud => "Cloud",
        }
    }
}

/// Cost per million tokens, micro-USD (the model fabric's pricing unit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCost {
    pub input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
}

impl TokenCost {
    pub fn label(self) -> String {
        format!(
            "in {} / out {} µUSD per 1M tok",
            self.input_micros_per_mtok, self.output_micros_per_mtok
        )
    }
}

/// Free tier limits for DeepSeek Flash v4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeTierLimits {
    pub requests_per_day: u32,
    pub tokens_per_request: u32,
    pub tokens_per_day: u32,
}

impl FreeTierLimits {
    pub fn deepseek_flash_v4_1() -> Self {
        Self {
            requests_per_day: 50,
            tokens_per_day: 200_000,
            tokens_per_request: 8_000,
        }
    }

    pub fn local_unlimited() -> Self {
        Self {
            requests_per_day: 10_000,
            tokens_per_day: 1_000_000_000,
            tokens_per_request: 128_000,
        }
    }

    pub fn for_tier(tier: crate::billing::SubscriptionTier) -> Self {
        use crate::billing::SubscriptionTier as T;
        match tier {
            T::Free => Self::deepseek_flash_v4_1(),
            T::Starter => Self {
                requests_per_day: 200,
                tokens_per_day: 800_000,
                tokens_per_request: 16_000,
            },
            T::Pro => Self {
                requests_per_day: 500,
                tokens_per_day: 2_000_000,
                tokens_per_request: 32_000,
            },
            T::Power => Self {
                requests_per_day: 1_000,
                tokens_per_day: 4_000_000,
                tokens_per_request: 48_000,
            },
            T::Builder => Self {
                requests_per_day: 5_000,
                tokens_per_day: 20_000_000,
                tokens_per_request: 64_000,
            },
            T::Enterprise => Self {
                requests_per_day: 10_000,
                tokens_per_day: 40_000_000,
                tokens_per_request: 96_000,
            },
            T::Ultimate => Self {
                requests_per_day: 25_000,
                tokens_per_day: 100_000_000,
                tokens_per_request: 128_000,
            },
            T::PlusPlusPlus => Self {
                requests_per_day: 50_000,
                tokens_per_day: 200_000_000,
                tokens_per_request: 192_000,
            },
            T::PlusPlus => Self {
                requests_per_day: 100_000,
                tokens_per_day: 400_000_000,
                tokens_per_request: 256_000,
            },
            T::Plus => Self {
                requests_per_day: 250_000,
                tokens_per_day: 1_000_000_000,
                tokens_per_request: 512_000,
            },
        }
    }
}

/// One catalog entry, wire-ready for the model picker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogModel {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub deployment: ModelDeployment,
    pub cloud: bool,
    pub cost: TokenCost,
    /// True when DeepSeek Flash v4.1 is the base model.
    pub base_deepseek_flash: bool,
    /// True when this is a paid subscriber model.
    pub subscriber_only: bool,
    /// Free tier limits (only for DeepSeek Flash v4.1).
    pub free_tier_limits: Option<FreeTierLimits>,
    /// Human note shown under the name.
    pub note: String,
}

/// The canonical catalog: current DeepSeek models + video generation.
/// 1. DeepSeek Flash v4.1 — main model, free with daily limits.
/// 2. DeepSeek V4.1-Flash-1017 — new model, paid, stronger sibling for heavy work.
/// 3. DeepSeek V4.1 — paid, stronger sibling for heavy work.
/// 4. Seedance 2.5 (Eco) — cloud video generation, marked as Cloud.
pub fn catalog() -> Vec<CatalogModel> {
    vec![
        CatalogModel {
            id: "deepseek-v4-flash".into(),
            name: "DeepSeek Flash v4.1".into(),
            provider: "deepseek".into(),
            deployment: ModelDeployment::Cloud,
            cloud: true,
            cost: TokenCost {
                input_micros_per_mtok: 70_000,
                output_micros_per_mtok: 280_000,
            },
            base_deepseek_flash: true,
            subscriber_only: false,
            free_tier_limits: Some(FreeTierLimits::deepseek_flash_v4_1()),
            note: "Main model — free with daily limits (50 requests / 200k tokens)".into(),
        },
        CatalogModel {
            id: "deepseek-v4-flash-1017".into(),
            name: "DeepSeek V4.1-Flash-1017".into(),
            provider: "deepseek".into(),
            deployment: ModelDeployment::Cloud,
            cloud: true,
            cost: TokenCost {
                input_micros_per_mtok: 140_000,
                output_micros_per_mtok: 560_000,
            },
            base_deepseek_flash: false,
            subscriber_only: true,
            free_tier_limits: None,
            note: "New model — enhanced Flash for complex coding tasks".into(),
        },
        CatalogModel {
            id: "deepseek-v4".into(),
            name: "DeepSeek V4.1".into(),
            provider: "deepseek".into(),
            deployment: ModelDeployment::Cloud,
            cloud: true,
            cost: TokenCost {
                input_micros_per_mtok: 140_000,
                output_micros_per_mtok: 560_000,
            },
            base_deepseek_flash: false,
            subscriber_only: true,
            free_tier_limits: None,
            note: "Subscriber model — deeper reasoning for long coding runs".into(),
        },
        CatalogModel {
            id: "seedance-2.5-eco".into(),
            name: "Seedance 2.5 (Eco)".into(),
            provider: "doubao".into(),
            deployment: ModelDeployment::Cloud,
            cloud: true,
            cost: TokenCost {
                input_micros_per_mtok: 0,
                output_micros_per_mtok: 0,
            },
            base_deepseek_flash: false,
            subscriber_only: true,
            free_tier_limits: None,
            note: "Cloud video generation — 720p/1080p, marked as Cloud (non-local)".into(),
        },
        CatalogModel {
            id: "nemotron3:8b".into(),
            name: "Nemotron 3 Ultra 8B (local)".into(),
            provider: "ollama".into(),
            deployment: ModelDeployment::Local,
            cloud: false,
            cost: TokenCost { input_micros_per_mtok: 0, output_micros_per_mtok: 0 },
            base_deepseek_flash: false,
            subscriber_only: false,
            free_tier_limits: Some(FreeTierLimits::local_unlimited()),
            note: "NVIDIA's best open model — strong reasoning & coding, runs locally free".into(),
        },
        CatalogModel {
            id: "nemotron3:flint".into(),
            name: "Nemotron Flint 8B (local)".into(),
            provider: "ollama".into(),
            deployment: ModelDeployment::Local,
            cloud: false,
            cost: TokenCost { input_micros_per_mtok: 0, output_micros_per_mtok: 0 },
            base_deepseek_flash: false,
            subscriber_only: false,
            free_tier_limits: Some(FreeTierLimits::local_unlimited()),
            note: "Nemotron fine-tune — optimized for chat & coding, free local".into(),
        },
        CatalogModel {
            id: "muse:ember".into(),
            name: "Muse Ember 8B (local)".into(),
            provider: "ollama".into(),
            deployment: ModelDeployment::Local,
            cloud: false,
            cost: TokenCost { input_micros_per_mtok: 0, output_micros_per_mtok: 0 },
            base_deepseek_flash: false,
            subscriber_only: false,
            free_tier_limits: Some(FreeTierLimits::local_unlimited()),
            note: "Muse fine-tune — balanced reasoning & creativity, free local".into(),
        },
        CatalogModel {
            id: "iceman:8b".into(),
            name: "Iceman 8B (local)".into(),
            provider: "ollama".into(),
            deployment: ModelDeployment::Local,
            cloud: false,
            cost: TokenCost { input_micros_per_mtok: 0, output_micros_per_mtok: 0 },
            base_deepseek_flash: false,
            subscriber_only: false,
            free_tier_limits: Some(FreeTierLimits::local_unlimited()),
            note: "Iceman fine-tune — strong coding & instruction following, free local".into(),
        },
    ]
}

/// Find one catalog entry by id.
pub fn find(id: &str) -> Option<CatalogModel> {
    catalog().into_iter().find(|m| m.id == id)
}

/// Whether creating a custom model requires the €500+/month tier.
pub fn custom_model_allowed(tier: crate::billing::SubscriptionTier) -> bool {
    tier.allows_custom_models()
}

/// A custom model profile on DeepSeek Flash v4.1.
///
/// This is a profile, not a weight update: code prepends the profile's
/// system instruction and applies conservative generation settings. The
/// customer gets a named, reusable specialist immediately, and the app
/// never claims a fine-tune that did not happen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomModelProfile {
    pub id: String,
    pub name: String,
    /// Always `deepseek-v4-flash`.
    pub base: String,
    pub system_prompt: String,
    pub temperature: f32,
    pub max_tokens: u32,
    pub tier_required: String,
    pub created_at_unix: i64,
}

/// Persisted custom model store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomModelStore {
    #[serde(default)]
    pub models: Vec<CustomModelProfile>,
}

pub const CUSTOM_MODELS_FILE_NAME: &str = "custom_models.json";
pub const MAX_CUSTOM_MODELS: usize = 32;
pub const MAX_CUSTOM_NAME_BYTES: usize = 64;
pub const MAX_CUSTOM_PROMPT_BYTES: usize = 4_000;

fn store_path(dir: &Path) -> PathBuf {
    dir.join(CUSTOM_MODELS_FILE_NAME)
}

fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "model".into()
    } else {
        out
    }
}

/// Load the custom model store. A missing or corrupt file is an empty
/// store, never a fabricated model.
pub async fn load_custom_models(dir: &Path) -> CustomModelStore {
    let Ok(raw) = tokio::fs::read(store_path(dir)).await else {
        return CustomModelStore::default();
    };
    if raw.len() > 256 * 1024 {
        return CustomModelStore::default();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// Persist the custom model store atomically.
pub async fn save_custom_models(dir: &Path, store: &CustomModelStore) -> Result<()> {
    let raw = serde_json::to_vec_pretty(store)?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    let path = store_path(dir);
    let tmp = path.with_extension("json.tmp");
    tokio::fs::write(&tmp, &raw)
        .await
        .map_err(|e| anyhow!("write custom models tmp: {e}"))?;
    tokio::fs::rename(&tmp, &path)
        .await
        .map_err(|e| anyhow!("publish custom models: {e}"))?;
    Ok(())
}

/// Build a validated custom model profile. Pure: the caller persists it.
pub fn create_custom_model(
    name: String,
    tier: crate::billing::SubscriptionTier,
    system_prompt: Option<String>,
    base_model: Option<String>,
) -> std::result::Result<CustomModelProfile, String> {
    if !custom_model_allowed(tier) {
        return Err(format!(
            "Custom models require the €500/month tier or higher. Current tier: {}",
            tier.label()
        ));
    }
    let name = name.trim().to_string();
    if name.is_empty() || name.len() > MAX_CUSTOM_NAME_BYTES {
        return Err(format!(
            "Custom model name must be 1-{MAX_CUSTOM_NAME_BYTES} characters"
        ));
    }
    let base = base_model.unwrap_or_else(|| "deepseek-v4-flash".into());
    if base != "deepseek-v4-flash" {
        return Err("Custom models must be based on DeepSeek Flash v4.1".into());
    }
    let prompt = system_prompt
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| {
            format!(
                "You are {name}, a specialized coding assistant inside code. \
                 Be precise, use the workspace, and verify your changes before reporting."
            )
        });
    if prompt.len() > MAX_CUSTOM_PROMPT_BYTES {
        return Err(format!(
            "Custom model instruction exceeds {MAX_CUSTOM_PROMPT_BYTES} bytes"
        ));
    }
    let created_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let digest = crate::billing::chain_entry_hash(created_at_unix, 0, &name, &prompt);
    // digest is hex, so 8 chars = 4 bytes, safe to slice
    #[allow(clippy::string_slice)]
    let id = format!("custom-{}-{}", slug(&name), &digest[..8]);
    Ok(CustomModelProfile {
        id,
        name,
        base,
        system_prompt: prompt,
        // Conservative defaults: a profile must not turn a normal run
        // into an unbounded one on a machine that is already busy.
        temperature: 0.3,
        max_tokens: 8_192,
        tier_required: tier.label().into(),
        created_at_unix,
    })
}

/// Find one custom model by id.
pub fn find_custom_model(store: &CustomModelStore, id: &str) -> Option<CustomModelProfile> {
    store.models.iter().find(|m| m.id == id).cloned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn catalog_leads_with_deepseek_flash() {
        let c = catalog();
        assert!(!c.is_empty());
        assert_eq!(c[0].id, "deepseek-v4-flash");
        assert!(c[0].cloud);
        assert!(c[0].base_deepseek_flash);
        assert!(!c[0].subscriber_only);
    }

    #[test]
    fn every_cloud_model_is_badged_cloud() {
        for m in catalog() {
            assert_eq!(m.cloud, m.deployment == ModelDeployment::Cloud);
            if m.deployment == ModelDeployment::Cloud {
                assert_eq!(m.deployment.badge(), "Cloud");
            }
        }
    }

    #[test]
    fn custom_model_gated_to_pro_and_above() {
        use crate::billing::SubscriptionTier::*;
        assert!(!custom_model_allowed(Free));
        assert!(custom_model_allowed(Pro));
        assert!(custom_model_allowed(Power));
        assert!(custom_model_allowed(Builder));
        assert!(custom_model_allowed(Enterprise));
        assert!(custom_model_allowed(Ultimate));
        assert!(custom_model_allowed(PlusPlusPlus));
        assert!(custom_model_allowed(PlusPlus));
        assert!(custom_model_allowed(Plus));
    }

    #[test]
    fn find_round_trips() {
        assert!(find("deepseek-v4-flash").is_some());
        assert!(find("deepseek-v4").is_some());
        assert!(find("nope").is_none());
    }

    #[test]
    fn custom_profile_shape() {
        let r = create_custom_model(
            "My Reviewer".into(),
            crate::billing::SubscriptionTier::Pro,
            None,
            None,
        )
        .unwrap();
        assert_eq!(r.base, "deepseek-v4-flash");
        assert_eq!(
            r.tier_required,
            crate::billing::SubscriptionTier::Pro.label()
        );
        assert!(r.id.starts_with("custom-my-reviewer-"));
        assert!(r.system_prompt.contains("My Reviewer"));
        assert!(r.max_tokens <= 8_192);
    }

    #[test]
    fn custom_profile_refuses_below_pro() {
        let r = create_custom_model(
            "Too Soon".into(),
            crate::billing::SubscriptionTier::Free,
            None,
            None,
        );
        assert!(r.is_err());
    }
}
