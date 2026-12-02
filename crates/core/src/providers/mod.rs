// Providers module - Image & Video generation APIs

pub mod bfl;
pub mod byteplus;

pub use bfl::{BflClient, ImageGenerationRequest, ImageQuality, GeneratedImage};
pub use byteplus::{BytePlusClient, VideoGenerationRequest, GeneratedVideo};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Unified media generation interface
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MediaRequest {
    Image(ImageGenerationRequest),
    Video(VideoGenerationRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MediaResult {
    Image(GeneratedImage),
    Video(GeneratedVideo),
}

/// Media generation service
#[derive(Debug)]
pub struct MediaService {
    bfl: Option<BflClient>,
    beatapi: Option<BytePlusClient>,
}

impl MediaService {
    pub fn new() -> Self {
        Self {
            bfl: None,
            beatapi: None,
        }
    }

    pub fn with_bfl(mut self, client: BflClient) -> Self {
        self.bfl = Some(client);
        self
    }

    pub fn with_beatapi(mut self, client: BytePlusClient) -> Self {
        self.beatapi = Some(client);
        self
    }

    /// Generate media from request
    pub async fn generate(&self, request: MediaRequest) -> Result<MediaResult> {
        match request {
            MediaRequest::Image(req) => {
                let bfl = self.bfl.as_ref().ok_or_else(|| anyhow::anyhow!("BFL client not configured"))?;
                let img = match req.quality {
                    ImageQuality::Ultra => bfl.generate_ultra(req).await?,
                    ImageQuality::Pro => bfl.generate_pro(req).await?,
                };
                Ok(MediaResult::Image(img))
            }
            MediaRequest::Video(req) => {
                let beatapi = self.beatapi.as_ref().ok_or_else(|| anyhow::anyhow!("BeatAPI client not configured"))?;
                let vid = beatapi.generate(req).await?;
                Ok(MediaResult::Video(vid))
            }
        }
    }
}

impl Default for MediaService {
    fn default() -> Self {
        Self::new()
    }
}

/// Initialize media service from environment
pub fn media_service_from_env() -> Result<MediaService> {
    let mut service = MediaService::new();

    // BFL (Flux 1.1 Pro Ultra - benchmark SOTA)
    if let Ok(key) = std::env::var("CODE_BFL_API_KEY") {
        let base_url = std::env::var("CODE_BFL_BASE_URL").ok();
        service = service.with_bfl(BflClient::new(key, base_url)?);
    }

    // BeatAPI (Seedance 2.5 - cheapest paid provider)
    if let Ok(key) = std::env::var("CODE_BEAT_API_KEY") {
        let base_url = std::env::var("CODE_BEAT_API_BASE_URL").ok();
        service = service.with_beatapi(BytePlusClient::new(key, base_url)?);
    }

    Ok(service)
}

/// Estimate cost for media request (micro-EUR)
pub fn estimate_media_cost(request: &MediaRequest) -> u64 {
    match request {
        MediaRequest::Image(req) => {
            let model = match req.quality {
                ImageQuality::Ultra => "flux-pro-1.1-ultra",
                ImageQuality::Pro => "flux-pro-1.1",
            };
            bfl::calculate_image_cost_micros(model, req.width.unwrap_or(1024), req.height.unwrap_or(1024))
        }
        MediaRequest::Video(req) => {
            byteplus::calculate_video_cost_micros(
                req.duration_seconds.unwrap_or(5),
                req.resolution.as_deref().unwrap_or("720p")
            )
        }
    }
}

use crate::billing::SubscriptionTier;
use crate::metering::{DEFAULT_MARKUP_BPS, BPS_PER_UNIT};

/// Reserve credits for media generation
/// Returns reservation ID on success
pub async fn reserve_media_credits(
    billing_dir: &Path,
    run_id: &str,
    user_tier: &SubscriptionTier,
    estimated_cost_micros: u64,
) -> Result<String> {
    // Apply platform markup to estimate gross cost for reservation
    // gross = cost * (1 + markup_bps / BPS_PER_UNIT) = cost * (BPS_PER_UNIT + markup_bps) / BPS_PER_UNIT
    #[allow(clippy::cast_possible_truncation)]
    let gross_micros = (estimated_cost_micros as u128 * (BPS_PER_UNIT + DEFAULT_MARKUP_BPS as u128) / BPS_PER_UNIT) as u64;
    
    // Check if user has sufficient credits (including subscription tier limits)
    let mut state = crate::billing::load_state(billing_dir).await;
    
    // Subscriber with credits: check available balance
    #[allow(clippy::cast_possible_wrap)]
    if *user_tier != SubscriptionTier::Free && state.available_micros() < gross_micros as i64 {
        return Err(anyhow::anyhow!("Insufficient credits: need {} (incl. markup), have {}", 
            gross_micros, state.available_micros()));
    }
    
    // Free tier: check daily limits (handled separately in billing)
    if *user_tier == SubscriptionTier::Free {
        let limits = crate::model_catalog::FreeTierLimits::deepseek_flash_v4_1();
        // For media, we count as 1 request but with higher token cost
        // This is a simplified check - in production you'd want separate media limits
        state.free_tier_usage.maybe_reset();
        if state.free_tier_usage.would_exceed(&limits, 1000) { // Media ~1000 tokens equivalent
            return Err(anyhow::anyhow!("Free tier daily limit exceeded"));
        }
    }

    // Create reservation for GROSS amount (with markup)
    let reservation_id = format!("media-{}-{}", run_id, uuid::Uuid::new_v4());
    #[allow(clippy::cast_possible_wrap)]
    state.reservations.push(crate::billing::CreditReservation {
        id: reservation_id.clone(),
        run_id: run_id.to_string(),
        amount_micros: gross_micros as i64,
        at_unix: chrono::Utc::now().timestamp(),
    });
    
    crate::billing::save_state(billing_dir, &state).await?;
    Ok(reservation_id)
}

/// Settle media generation cost (release reservation, charge actual cost + platform markup)
pub async fn settle_media_credits(
    billing_dir: &Path,
    run_id: &str,
    actual_cost_micros: u64,
    reason: &str,
) -> Result<crate::billing::BillingState> {
    let mut state = crate::billing::load_state(billing_dir).await;
    
    // Find and remove reservation
    let reservation_idx = state.reservations.iter()
        .position(|r| r.run_id == run_id)
        .ok_or_else(|| anyhow::anyhow!("No reservation found for run_id: {run_id}"))?;
    
    let reserved = state.reservations.remove(reservation_idx).amount_micros;
    
    // Apply platform markup (50% = 5000 bps = 33.3% margin)
    // gross = cost * (1 + markup_bps / BPS_PER_UNIT)
    let gross_micros = actual_cost_micros as u128 * (BPS_PER_UNIT + DEFAULT_MARKUP_BPS as u128) / BPS_PER_UNIT;
    
    // Charge actual cost + markup (capped at reserved amount)
    #[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let charge = (gross_micros as u64).min(reserved.max(0) as u64) as i64;
    
    if charge > 0 {
        state.credits_micros -= charge;
        crate::billing::consume(billing_dir, charge, reason).await
            .map_err(|e| anyhow::anyhow!("Credit settlement failed: {e}"))?;
    }
    
    // If actual < reserved, refund difference (no-op, just don't charge it)
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_estimate_image_cost() {
        let req = MediaRequest::Image(ImageGenerationRequest {
            prompt: "test".into(),
            negative_prompt: None,
            width: Some(1024),
            height: Some(1024),
            steps: None,
            guidance: None,
            seed: None,
            idempotency_key: None,
            quality: ImageQuality::Ultra,
        });
        let cost = estimate_media_cost(&req);
        // New pricing: ~€0.088 = 88,000 micros
        assert!((80_000..=95_000).contains(&cost), "cost={}", cost);
    }

    #[test]
    fn test_estimate_video_cost() {
        let req = MediaRequest::Video(VideoGenerationRequest {
            prompt: "test".into(),
            negative_prompt: None,
            duration_seconds: Some(5),
            resolution: Some("720p".into()),
            aspect_ratio: Some("16:9".into()),
            seed: None,
            idempotency_key: None,
        });
        let cost = estimate_media_cost(&req);
        // New pricing: 5s * $0.194 * 0.93 * 1.5 = ~€1.35 = 1,350,000 micros
        assert!((1_250_000..=1_450_000).contains(&cost), "cost={}", cost);
    }
}