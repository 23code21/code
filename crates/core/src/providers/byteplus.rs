// BytePlus (VolcEngine) Seedance 2.5 Video Generation Client
// Cheapest SOTA video generation API

use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const BYTEPLUS_BASE_URL: &str = "https://ark.cn-beijing.volces.com/api/v3";
const SEEDANCE_MODEL: &str = "doubao-seedance-2-5-lite"; // or "doubao-seedance-2-5"

/// Video generation request to BytePlus (OpenAI-compatible)
#[derive(Debug, Clone, Serialize)]
pub struct BytePlusVideoRequest {
    pub model: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<u8>,      // 5 or 10 seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>, // "480p", "720p", "1080p"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>, // "16:9", "9:16", "1:1"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<bool>,
}

/// BytePlus async task response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BytePlusTaskResponse {
    id: String,
    status: String,
}

/// BytePlus result response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BytePlusResultResponse {
    id: String,
    status: String,
    video_url: Option<String>,
    cover_url: Option<String>,
    error: Option<BytePlusError>,
}

#[derive(Debug, Deserialize)]
struct BytePlusError {
    code: String,
    message: String,
}

/// Generated video result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedVideo {
    pub url: String,
    pub cover_url: Option<String>,
    pub prompt: String,
    pub model: String,
    pub duration_seconds: u8,
    pub resolution: String,
    pub aspect_ratio: String,
    pub seed: i64,
    pub cost_micros: u64,
    pub idempotency_key: String,
}

/// BytePlus client
#[derive(Debug)]
pub struct BytePlusClient {
    client: Client,
    api_key: String,
    base_url: String,
}

impl BytePlusClient {
    pub fn new(api_key: String, base_url: Option<String>) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(300)) // Video can take longer
            .build()
            .context("Failed to create HTTP client")?;
        
        Ok(Self {
            client,
            api_key,
            base_url: base_url.unwrap_or_else(|| BYTEPLUS_BASE_URL.to_string()),
        })
    }

    /// Generate video with Seedance 2.5
    pub async fn generate(&self, request: VideoGenerationRequest) -> Result<GeneratedVideo> {
        let idempotency_key = request.idempotency_key.clone()
            .unwrap_or_else(|| format!("vid-{}-{}", uuid::Uuid::new_v4(), chrono::Utc::now().timestamp()));

        let byteplus_request = BytePlusVideoRequest {
            model: SEEDANCE_MODEL.to_string(),
            prompt: request.prompt,
            negative_prompt: request.negative_prompt,
            duration: Some(request.duration_seconds.unwrap_or(5).clamp(5, 10)),
            resolution: Some(request.resolution.unwrap_or_else(|| "720p".to_string())),
            aspect_ratio: Some(request.aspect_ratio.unwrap_or_else(|| "16:9".to_string())),
            seed: request.seed,
            watermark: Some(false),
        };

        // Submit task
        let task = self.submit_task(&byteplus_request, &idempotency_key).await?;
        
        // Poll for result
        let result = self.poll_result(&task.id).await?;
        
        let video_url = result.video_url
            .ok_or_else(|| anyhow!("Video generation succeeded but no URL returned"))?;

        Ok(GeneratedVideo {
            url: video_url,
            cover_url: result.cover_url,
            prompt: byteplus_request.prompt,
            model: SEEDANCE_MODEL.to_string(),
            duration_seconds: byteplus_request.duration.unwrap_or(5),
            resolution: byteplus_request.resolution.clone().unwrap_or_else(|| "720p".to_string()),
            aspect_ratio: byteplus_request.aspect_ratio.clone().unwrap_or_else(|| "16:9".to_string()),
            seed: byteplus_request.seed.unwrap_or(0),
            cost_micros: calculate_video_cost_micros(
                byteplus_request.duration.unwrap_or(5),
                byteplus_request.resolution.as_deref().unwrap_or("720p")
            ),
            idempotency_key,
        })
    }

    async fn submit_task(&self, request: &BytePlusVideoRequest, idempotency_key: &str) -> Result<BytePlusTaskResponse> {
        let url = format!("{}/contents/generations/tasks", self.base_url);
        
        let response = self.client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Idempotency-Key", idempotency_key)
            .header("Content-Type", "application/json")
            .json(request)
            .send()
            .await
            .context("Failed to send request to BytePlus")?;

        if !response.status().is_success() {
            let err = response.text().await.unwrap_or_default();
            return Err(anyhow!("BytePlus API error: {err}"));
        }

        response.json().await.context("Failed to parse BytePlus task response")
    }

    async fn poll_result(&self, task_id: &str) -> Result<BytePlusResultResponse> {
        let url = format!("{}/contents/generations/tasks/{}", self.base_url, task_id);
        let mut attempts = 0;
        #[allow(clippy::items_after_statements)]
        const MAX_ATTEMPTS: u32 = 180; // 180 * 10s = 30min max for video

        loop {
            let response = self.client
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.api_key))
                .send()
                .await
                .context("Failed to poll BytePlus result")?;

            if !response.status().is_success() {
                let err = response.text().await.unwrap_or_default();
                return Err(anyhow!("BytePlus result error: {err}"));
            }

            let result: BytePlusResultResponse = response.json().await
                .context("Failed to parse BytePlus result response")?;

            match result.status.as_str() {
                "succeeded" => {
                    if let Some(err) = result.error {
                        return Err(anyhow!("Generation failed: {} - {}", err.code, err.message));
                    }
                    return Ok(result);
                }
                "pending" | "running" | "submitted" => {
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        return Err(anyhow!("Video generation timeout after 30 minutes"));
                    }
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
                "failed" => {
                    return Err(anyhow!("Generation failed: {}", result.error.map(|e| e.message).unwrap_or_else(|| "Unknown error".to_string())));
                }
                _ => {
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        return Err(anyhow!("Unknown status: {}", result.status));
                    }
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            }
        }
    }
}

/// User-facing request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoGenerationRequest {
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u8>,      // 5 or 10
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,         // "480p", "720p", "1080p"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>,       // "16:9", "9:16", "1:1"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// Calculate video cost in micro-EUR
pub fn calculate_video_cost_micros(duration_seconds: u8, resolution: &str) -> u64 {
    let usd_per_sec = match resolution {
        "480p" => 0.25,
        "720p" => 0.35,
        "1080p" => 0.50,
        _ => 0.35,
    };
    
    let usd_cost = usd_per_sec * duration_seconds as f64;
    // Convert to EUR (1 USD = 0.93 EUR) + 25% platform margin
    let eur_with_margin = usd_cost * 0.93 * 1.25;
    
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
    fn test_video_cost_5s_720p() {
        // 5s * $0.35 = $1.75 * 0.93 * 1.25 = ~€2.03 = 2,030,000 micros
        let cost = calculate_video_cost_micros(5, "720p");
        assert!((1_900_000..=2_200_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_video_cost_10s_1080p() {
        // 10s * $0.50 = $5.00 * 0.93 * 1.25 = ~€5.81 = 5,810,000 micros
        let cost = calculate_video_cost_micros(10, "1080p");
        assert!((5_500_000..=6_200_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_video_cost_scales_with_duration() {
        let cost_5s = calculate_video_cost_micros(5, "720p");
        let cost_10s = calculate_video_cost_micros(10, "720p");
        assert!((cost_10s as f64 / cost_5s as f64 - 2.0).abs() < 0.1);
    }
}