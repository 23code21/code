// BeatAPI Seedance 2.5 Video Generation Client
// Cheapest paid SOTA video generation: Seedance 2.5 at $0.194/s (720p)

use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const BEAT_API_BASE_URL: &str = "https://api.beatapi.io/v1";
const SEEDANCE_MODEL: &str = "seedance-2.5";

/// Video generation request to BeatAPI (OpenAI-compatible style)
#[derive(Debug, Clone, Serialize)]
pub struct BeatApiVideoRequest {
    pub model: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<u8>,      // 5-30 seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>, // "480p", "720p", "1080p"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>, // "16:9", "9:16", "1:1"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generate_audio: Option<bool>,
}

/// BeatAPI async task response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BeatApiTaskResponse {
    id: String,
    status: String,
}

/// BeatAPI result response
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BeatApiResultResponse {
    id: String,
    status: String,
    video_url: Option<String>,
    cover_url: Option<String>,
    error: Option<BeatApiError>,
}

#[derive(Debug, Deserialize)]
struct BeatApiError {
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

/// BeatAPI client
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
            base_url: base_url.unwrap_or_else(|| BEAT_API_BASE_URL.to_string()),
        })
    }

    /// Generate video with Seedance 2.5 (cheapest paid provider)
    pub async fn generate(&self, request: VideoGenerationRequest) -> Result<GeneratedVideo> {
        let idempotency_key = request.idempotency_key.clone()
            .unwrap_or_else(|| format!("vid-{}-{}", uuid::Uuid::new_v4(), chrono::Utc::now().timestamp()));

        let duration = request.duration_seconds.unwrap_or(5).clamp(5, 30);
        let resolution = request.resolution.unwrap_or_else(|| "720p".to_string());
        let aspect_ratio = request.aspect_ratio.unwrap_or_else(|| "16:9".to_string());

        let beat_request = BeatApiVideoRequest {
            model: SEEDANCE_MODEL.to_string(),
            prompt: request.prompt,
            negative_prompt: request.negative_prompt,
            duration: Some(duration),
            resolution: Some(resolution.clone()),
            aspect_ratio: Some(aspect_ratio.clone()),
            seed: request.seed,
            generate_audio: Some(true),
        };

        // Submit task
        let task = self.submit_task(&beat_request, &idempotency_key).await?;
        
        // Poll for result
        let result = self.poll_result(&task.id).await?;
        
        let video_url = result.video_url
            .ok_or_else(|| anyhow!("Video generation succeeded but no URL returned"))?;

        Ok(GeneratedVideo {
            url: video_url,
            cover_url: result.cover_url,
            prompt: beat_request.prompt,
            model: SEEDANCE_MODEL.to_string(),
            duration_seconds: duration,
            resolution: resolution.clone(),
            aspect_ratio,
            seed: beat_request.seed.unwrap_or(0),
            cost_micros: calculate_video_cost_micros(duration, &resolution),
            idempotency_key,
        })
    }

    async fn submit_task(&self, request: &BeatApiVideoRequest, idempotency_key: &str) -> Result<BeatApiTaskResponse> {
        let url = format!("{}/run/{}/text-to-video", self.base_url, SEEDANCE_MODEL);
        
        let response = self.client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Idempotency-Key", idempotency_key)
            .header("Content-Type", "application/json")
            .json(request)
            .send()
            .await
            .context("Failed to send request to BeatAPI")?;

        if !response.status().is_success() {
            let err = response.text().await.unwrap_or_default();
            return Err(anyhow!("BeatAPI error: {err}"));
        }

        response.json().await.context("Failed to parse BeatAPI task response")
    }

    async fn poll_result(&self, task_id: &str) -> Result<BeatApiResultResponse> {
        let url = format!("{}/status/{}", self.base_url, task_id);
        let mut attempts = 0;
        #[allow(clippy::items_after_statements)]
        const MAX_ATTEMPTS: u32 = 180; // 180 * 10s = 30min max for video

        loop {
            let response = self.client
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.api_key))
                .send()
                .await
                .context("Failed to poll BeatAPI result")?;

            if !response.status().is_success() {
                let err = response.text().await.unwrap_or_default();
                return Err(anyhow!("BeatAPI result error: {err}"));
            }

            let result: BeatApiResultResponse = response.json().await
                .context("Failed to parse BeatAPI result response")?;

            match result.status.as_str() {
                "succeeded" | "completed" => {
                    if let Some(err) = result.error {
                        return Err(anyhow!("Generation failed: {} - {}", err.code, err.message));
                    }
                    return Ok(result);
                }
                "pending" | "running" | "processing" | "submitted" => {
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
    pub duration_seconds: Option<u8>,      // 5-30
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
/// BeatAPI pricing (cheapest paid): 480p=$0.096/s, 720p=$0.194/s, 1080p=$0.481/s
/// Platform margin: 33.3% (5000 bps markup = 1.5x)
/// 1 USD = 0.93 EUR
pub fn calculate_video_cost_micros(duration_seconds: u8, resolution: &str) -> u64 {
    let usd_per_sec = match resolution {
        "480p" => 0.096,
        "720p" => 0.194,
        "1080p" => 0.481,
        _ => 0.194,
    };
    
    let usd_cost = usd_per_sec * duration_seconds as f64;
    // Convert to EUR + 33.3% platform margin (1.5x)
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
    fn test_video_cost_5s_720p() {
        // 5s * $0.194 = $0.97 * 0.93 * 1.5 = ~€1.35 = 1,350,000 micros
        let cost = calculate_video_cost_micros(5, "720p");
        assert!((1_250_000..=1_450_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_video_cost_10s_1080p() {
        // 10s * $0.481 = $4.81 * 0.93 * 1.5 = ~€6.71 = 6,710,000 micros
        let cost = calculate_video_cost_micros(10, "1080p");
        assert!((6_200_000..=7_200_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_video_cost_scales_with_duration() {
        let cost_5s = calculate_video_cost_micros(5, "720p");
        let cost_10s = calculate_video_cost_micros(10, "720p");
        assert!((cost_10s as f64 / cost_5s as f64 - 2.0).abs() < 0.1);
    }
}