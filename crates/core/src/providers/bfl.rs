// BFL (Black Forest Labs) Flux API Client
// Best ultra-realistic image generation: Flux 1.1 Pro Ultra (benchmark SOTA)

use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const BFL_BASE_URL: &str = "https://api.bfl.ai/v1";
const FLUX_ULTRA_MODEL: &str = "flux-pro-1.1-ultra";
const FLUX_PRO_MODEL: &str = "flux-pro-1.1";

/// Image generation request to BFL (api.bfl.ai format)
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
    #[serde(rename = "aspect_ratio")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>,
}

/// BFL async task response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BflTaskResponse {
    id: String,
    status: String,
    polling_url: String,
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

    /// Generate image with Flux 1.1 Pro Ultra (best quality, benchmark SOTA)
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

        let (width, height) = match request.quality {
            ImageQuality::Ultra => (request.width.unwrap_or(1024), request.height.unwrap_or(1024)),
            ImageQuality::Pro => (request.width.unwrap_or(1024), request.height.unwrap_or(1024)),
        };

        let bfl_request = BflImageRequest {
            prompt: request.prompt,
            negative_prompt: request.negative_prompt,
            model_name: model.to_string(),
            width: Some(width),
            height: Some(height),
            steps: request.steps.or(Some(28)),
            guidance: request.guidance.or(Some(3.5)),
            seed: request.seed,
            safety_tolerance: Some(2),
            prompt_upsampling: Some(true),
            aspect_ratio: None, // Use width/height instead
        };

        // Submit task
        let task = self.submit_task(&bfl_request, &idempotency_key).await?;
        
        // Poll for result using polling_url from response
        let result = self.poll_result(&task.polling_url).await?;
        
        Ok(GeneratedImage {
            url: result.sample,
            prompt: bfl_request.prompt,
            model: model.to_string(),
            width,
            height,
            seed: bfl_request.seed.unwrap_or(0),
            cost_micros: calculate_image_cost_micros(model, width, height),
            idempotency_key,
        })
    }

    async fn submit_task(&self, request: &BflImageRequest, idempotency_key: &str) -> Result<BflTaskResponse> {
        let url = format!("{}/{}", self.base_url, match request.model_name.as_str() {
            "flux-pro-1.1-ultra" => "flux-pro-1.1-ultra",
            "flux-pro-1.1" => "flux-pro-1.1",
            _ => "flux-pro-1.1-ultra",
        });
        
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

    async fn poll_result(&self, polling_url: &str) -> Result<BflResult> {
        let mut attempts = 0;
        #[allow(clippy::items_after_statements)]
        const MAX_ATTEMPTS: u32 = 60; // 60 * 2s = 120s max

        loop {
            let response = self.client
                .get(polling_url)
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
    Ultra,  // Flux 1.1 Pro Ultra (best, benchmark SOTA)
    Pro,    // Flux 1.1 Pro (faster)
}

/// Calculate cost in micro-EUR based on model and resolution
/// BFL pricing: Flux 1.1 Pro Ultra = $0.06/MP, Flux 1.1 Pro = $0.04/MP
/// 1 MP = 1024x1024, 4 MP = 2048x2048 (Ultra max)
/// Platform margin: 33.3% (5000 bps markup = 1.5x)
pub fn calculate_image_cost_micros(model: &str, width: u32, height: u32) -> u64 {
    let megapixels = (width as f64 * height as f64) / 1_000_000.0;
    
    // BFL pricing in USD per megapixel
    let usd_per_mp = match model {
        "flux-pro-1.1-ultra" => 0.06,   // $0.06/MP (4 MP max = $0.24)
        "flux-pro-1.1" => 0.04,         // $0.04/MP
        _ => 0.06,
    };
    
    let usd_cost = usd_per_mp * megapixels;
    // Convert to EUR (1 USD = 0.93 EUR) + 33.3% platform margin (1.5x)
    let eur_with_margin = usd_cost * 0.93 * 1.5;
    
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
        // 1024x1024 = 1.05 MP * $0.06 = $0.063 * 0.93 * 1.5 = ~€0.088 = 88,000 micros
        let cost = calculate_image_cost_micros("flux-pro-1.1-ultra", 1024, 1024);
        assert!((80_000..=95_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_cost_calculation_ultra_4mp() {
        // 2048x2048 = 4.19 MP * $0.06 = $0.25 * 0.93 * 1.5 = ~€0.35 = 350,000 micros
        let cost = calculate_image_cost_micros("flux-pro-1.1-ultra", 2048, 2048);
        assert!((320_000..=380_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_cost_calculation_pro_1mp() {
        // 1024x1024 = 1.05 MP * $0.04 = $0.042 * 0.93 * 1.5 = ~€0.058 = 58,000 micros
        let cost = calculate_image_cost_micros("flux-pro-1.1", 1024, 1024);
        assert!((52_000..=65_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_cost_scales_with_resolution() {
        let cost_1k = calculate_image_cost_micros("flux-pro-1.1-ultra", 1024, 1024);
        let cost_2k = calculate_image_cost_micros("flux-pro-1.1-ultra", 2048, 2048);
        // 4x pixels ≈ 4x cost
        assert!((cost_2k as f64 / cost_1k as f64 - 4.0).abs() < 0.5);
    }
}