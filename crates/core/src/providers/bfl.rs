// BFL (Black Forest Labs) Flux API Client
// Best ultra-realistic image generation: Flux 1.1 Pro Ultra

use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const BFL_BASE_URL: &str = "https://api.bfl.ml/v1";
const FLUX_ULTRA_MODEL: &str = "flux-1.1-pro-ultra";
const FLUX_PRO_MODEL: &str = "flux-1.1-pro";

/// Image generation request to BFL
#[derive(Debug, Clone, Serialize)]
pub struct BflImageRequest {
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    #[serde(rename = "model")]
    pub model_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(rename = "safety_tolerance")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safety_tolerance: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_upsampling: Option<bool>,
}

/// BFL async task response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BflTaskResponse {
    id: String,
    status: String,
}

/// BFL result response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BflResultResponse {
    id: String,
    status: String,
    result: Option<BflResult>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BflResult {
    sample: String,
    #[serde(rename = "nsfw_score")]
    nsfw_score: Option<f32>,
}

/// Generated image result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedImage {
    pub url: String,
    pub prompt: String,
    pub model: String,
    pub width: u32,
    pub height: u32,
    pub seed: i64,
    pub cost_micros: u64,
    pub idempotency_key: String,
}

/// BFL client
#[derive(Debug)]
pub struct BflClient {
    client: Client,
    api_key: String,
    base_url: String,
}

impl BflClient {
    pub fn new(api_key: String, base_url: Option<String>) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .context("Failed to create HTTP client")?;
        
        Ok(Self {
            client,
            api_key,
            base_url: base_url.unwrap_or_else(|| BFL_BASE_URL.to_string()),
        })
    }

    /// Generate image with Flux 1.1 Pro Ultra (best quality)
    pub async fn generate_ultra(&self, request: ImageGenerationRequest) -> Result<GeneratedImage> {
        self.generate(request, FLUX_ULTRA_MODEL).await
    }

    /// Generate image with Flux 1.1 Pro (faster, slightly lower quality)
    pub async fn generate_pro(&self, request: ImageGenerationRequest) -> Result<GeneratedImage> {
        self.generate(request, FLUX_PRO_MODEL).await
    }

    async fn generate(&self, request: ImageGenerationRequest, model: &str) -> Result<GeneratedImage> {
        let idempotency_key = request.idempotency_key.clone()
            .unwrap_or_else(|| format!("img-{}-{}", uuid::Uuid::new_v4(), chrono::Utc::now().timestamp()));

        let bfl_request = BflImageRequest {
            prompt: request.prompt,
            negative_prompt: request.negative_prompt,
            model_name: model.to_string(),
            width: Some(request.width.unwrap_or(1024)),
            height: Some(request.height.unwrap_or(1024)),
            steps: request.steps.or(Some(28)),
            guidance: request.guidance.or(Some(3.5)),
            seed: request.seed,
            safety_tolerance: Some(2),
            prompt_upsampling: Some(true),
        };

        // Submit task
        let task = self.submit_task(&bfl_request, &idempotency_key).await?;
        
        // Poll for result
        let result = self.poll_result(&task.id).await?;
        
        Ok(GeneratedImage {
            url: result.sample,
            prompt: bfl_request.prompt,
            model: model.to_string(),
            width: bfl_request.width.unwrap_or(1024),
            height: bfl_request.height.unwrap_or(1024),
            seed: bfl_request.seed.unwrap_or(0),
            cost_micros: calculate_image_cost_micros(model, bfl_request.width.unwrap_or(1024), bfl_request.height.unwrap_or(1024)),
            idempotency_key,
        })
    }

    async fn submit_task(&self, request: &BflImageRequest, idempotency_key: &str) -> Result<BflTaskResponse> {
        let url = format!("{}/generate", self.base_url);
        
        let response = self.client
            .post(&url)
            .header("X-Key", &self.api_key)
            .header("Idempotency-Key", idempotency_key)
            .header("Content-Type", "application/json")
            .json(request)
            .send()
            .await
            .context("Failed to send request to BFL")?;

        if !response.status().is_success() {
            let err = response.text().await.unwrap_or_default();
            return Err(anyhow!("BFL API error: {err}"));
        }

        response.json().await.context("Failed to parse BFL task response")
    }

    async fn poll_result(&self, task_id: &str) -> Result<BflResult> {
        let url = format!("{}/result/{}", self.base_url, task_id);
        let mut attempts = 0;
        #[allow(clippy::items_after_statements)]
        const MAX_ATTEMPTS: u32 = 60; // 60 * 2s = 120s max

        loop {
            let response = self.client
                .get(&url)
                .header("X-Key", &self.api_key)
                .send()
                .await
                .context("Failed to poll BFL result")?;

            if !response.status().is_success() {
                let err = response.text().await.unwrap_or_default();
                return Err(anyhow!("BFL result error: {err}"));
            }

            let result: BflResultResponse = response.json().await
                .context("Failed to parse BFL result response")?;

            match result.status.as_str() {
                "Ready" => {
                    if let Some(result_data) = result.result {
                        if result_data.nsfw_score.unwrap_or(0.0) > 0.85 {
                            return Err(anyhow!("Generated content flagged as NSFW"));
                        }
                        return Ok(result_data);
                    }
                    return Err(anyhow!("Task ready but no result data"));
                }
                "Pending" | "Processing" => {
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        return Err(anyhow!("Generation timeout after 120s"));
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                "Error" | "Failed" => {
                    return Err(anyhow!("Generation failed: {}", result.error.unwrap_or_else(|| "Unknown error".to_string())));
                }
                _ => {
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        return Err(anyhow!("Unknown status: {}", result.status));
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }
}

/// User-facing request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageGenerationRequest {
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub quality: ImageQuality,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImageQuality {
    #[default]
    Ultra,  // Flux 1.1 Pro Ultra (best)
    Pro,    // Flux 1.1 Pro (faster)
}

/// Calculate cost in micro-EUR based on model and resolution
pub fn calculate_image_cost_micros(model: &str, width: u32, height: u32) -> u64 {
    let megapixels = (width as f64 * height as f64) / 1_000_000.0;
    
    // BFL pricing (approximate, in USD per megapixel)
    let usd_per_mp = match model {
        "flux-1.1-pro-ultra" => 0.055,
        "flux-1.1-pro" => 0.04,
        _ => 0.055,
    };
    
    // Convert to EUR (assume 1 USD = 0.93 EUR) + 25% platform margin
    let usd_cost = usd_per_mp * megapixels;
    let eur_cost = usd_cost * 0.93;
    let eur_with_margin = eur_cost * 1.25;
    
    // Convert to micro-EUR
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let v = (eur_with_margin * 1_000_000.0).round() as u64;
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cost_calculation_ultra_1mp() {
        // 1024x1024 = 1.05 MP
        let cost = calculate_image_cost_micros("flux-1.1-pro-ultra", 1024, 1024);
        // ~€0.064 = 64,000 micros
        assert!((60_000..=70_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_cost_calculation_pro_1mp() {
        let cost = calculate_image_cost_micros("flux-1.1-pro", 1024, 1024);
        // ~€0.047 = 47,000 micros
        assert!((42_000..=52_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_cost_scales_with_resolution() {
        let cost_1k = calculate_image_cost_micros("flux-1.1-pro-ultra", 1024, 1024);
        let cost_2k = calculate_image_cost_micros("flux-1.1-pro-ultra", 2048, 2048);
        // 4x pixels ≈ 4x cost
        assert!((cost_2k as f64 / cost_1k as f64 - 4.0).abs() < 0.5);
    }
}