// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
// Account profile: the persistent, device-local identity surface.
//
// Contract:
//   - One `account.json` in the caller-provided directory (the same
//     directory the identity ledger lives in, so account and auth share
//     one store).
//   - Fields: name (display name, like Claude), avatar (one of a
//     predefined set), language (UI language, all strings translatable),
//     update_available (a release-monitor flag shown in place of the
//     account name when an update exists), stripe_customer_id (links the
//     profile to Stripe Checkout / Customer Portal).
//   - All writes are atomic (tmp + rename + fsync). All reads fail
//     closed to the default profile; a corrupt file is treated as
//     "unset", never as a fabricated premium state.
//   - No secrets are stored here: no Stripe keys, no tokens, no
//     passwords. Only display data.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ACCOUNT_FILE_NAME: &str = "account.json";
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_LANGUAGE_BYTES: usize = 16;

/// Predefined avatar set. The UI renders one of these by id; the id is
/// what is persisted, never the image bytes (the images ship with the
/// app bundle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AvatarId {
    #[default]
    Code,
    Nova,
    Orion,
    Vega,
    Lyra,
    Sol,
    Atlas,
    Aurora,
    Ember,
    Halo,
    Iris,
    Juno,
    Koda,
    Luna,
    Mira,
    Onyx,
    Pixel,
    Zephyr,
}

impl AvatarId {
    pub fn id(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Nova => "nova",
            Self::Orion => "orion",
            Self::Vega => "vega",
            Self::Lyra => "lyra",
            Self::Sol => "sol",
            Self::Atlas => "atlas",
            Self::Aurora => "aurora",
            Self::Ember => "ember",
            Self::Halo => "halo",
            Self::Iris => "iris",
            Self::Juno => "juno",
            Self::Koda => "koda",
            Self::Luna => "luna",
            Self::Mira => "mira",
            Self::Onyx => "onyx",
            Self::Pixel => "pixel",
            Self::Zephyr => "zephyr",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Code => "Code",
            Self::Nova => "Nova",
            Self::Orion => "Orion",
            Self::Vega => "Vega",
            Self::Lyra => "Lyra",
            Self::Sol => "Sol",
            Self::Atlas => "Atlas",
            Self::Aurora => "Aurora",
            Self::Ember => "Ember",
            Self::Halo => "Halo",
            Self::Iris => "Iris",
            Self::Juno => "Juno",
            Self::Koda => "Koda",
            Self::Luna => "Luna",
            Self::Mira => "Mira",
            Self::Onyx => "Onyx",
            Self::Pixel => "Pixel",
            Self::Zephyr => "Zephyr",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "code" => Some(Self::Code),
            "nova" => Some(Self::Nova),
            "orion" => Some(Self::Orion),
            "vega" => Some(Self::Vega),
            "lyra" => Some(Self::Lyra),
            "sol" => Some(Self::Sol),
            "atlas" => Some(Self::Atlas),
            "aurora" => Some(Self::Aurora),
            "ember" => Some(Self::Ember),
            "halo" => Some(Self::Halo),
            "iris" => Some(Self::Iris),
            "juno" => Some(Self::Juno),
            "koda" => Some(Self::Koda),
            "luna" => Some(Self::Luna),
            "mira" => Some(Self::Mira),
            "onyx" => Some(Self::Onyx),
            "pixel" => Some(Self::Pixel),
            "zephyr" => Some(Self::Zephyr),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Code,
            Self::Nova,
            Self::Orion,
            Self::Vega,
            Self::Lyra,
            Self::Sol,
            Self::Atlas,
            Self::Aurora,
            Self::Ember,
            Self::Halo,
            Self::Iris,
            Self::Juno,
            Self::Koda,
            Self::Luna,
            Self::Mira,
            Self::Onyx,
            Self::Pixel,
            Self::Zephyr,
        ]
    }
}
 
 /// Supported UI languages (BCP-47-ish tags). The default build ships
 /// English; adding a language is one row here plus the translated
 /// string bundle the UI consumes.
 #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
 #[serde(rename_all = "snake_case")]
 pub enum Language {
     #[default]
     En,
     De,
     Es,
     Fr,
     Pt,
     Ja,
 }

impl Language {
    pub fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::De => "de",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::Pt => "pt",
            Self::Ja => "ja",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::De => "Deutsch",
            Self::Es => "Español",
            Self::Fr => "Français",
            Self::Pt => "Português",
            Self::Ja => "日本語",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "en" => Some(Self::En),
            "de" => Some(Self::De),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "pt" => Some(Self::Pt),
            "ja" => Some(Self::Ja),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::En, Self::De, Self::Es, Self::Fr, Self::Pt, Self::Ja]
    }
}
 
 /// The persisted account profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProfile {
    /// Display name shown in the account header (default "Code").
    #[serde(default)]
    pub name: String,
    /// Selected avatar id (default Code).
    #[serde(default)]
    pub avatar: AvatarId,
    /// UI language (default English).
    #[serde(default)]
    pub language: Language,
    /// When true, the account header shows "Update available" instead
    /// of the account name. Set by the update monitor; never by the
    /// user.
    #[serde(default, skip_serializing_if = "is_false")]
    pub update_available: bool,
    /// Stripe customer id, linked by the first successful checkout or
    /// customer-portal session. Used for `billing_manage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_customer_id: Option<String>,
    pub updated_at_unix: i64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Default for AccountProfile {
    fn default() -> Self {
        Self {
            name: "Code".into(),
            avatar: AvatarId::default(),
            language: Language::default(),
            update_available: false,
            stripe_customer_id: None,
            updated_at_unix: 0,
        }
    }
}

impl AccountProfile {
    pub fn name_or_default(&self) -> &str {
        if self.name.trim().is_empty() {
            "Code"
        } else {
            &self.name
        }
    }

    /// What the account header should render: "Update available" when a
    /// release monitor has set the flag, otherwise the display name.
    pub fn header_label(&self) -> String {
        if self.update_available {
            "Update available".into()
        } else {
            self.name_or_default().to_string()
        }
    }
}

fn account_path(dir: &Path) -> PathBuf {
    dir.join(ACCOUNT_FILE_NAME)
}

/// Read the profile. A missing or corrupt file yields the default
/// profile — never a fabricated one.
pub async fn load_profile(dir: &Path) -> AccountProfile {
    let path = account_path(dir);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return AccountProfile::default();
    };
    if raw.len() > 64 * 1024 {
        return AccountProfile::default();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// Persist the profile atomically.
pub async fn save_profile(dir: &Path, profile: &AccountProfile) -> Result<()> {
    let raw = serde_json::to_vec_pretty(profile)?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    let path = account_path(dir);
    let tmp = path.with_extension("json.tmp");
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow!("create temp account file: {e}"))?;
        f.write_all(&raw)
            .await
            .map_err(|e| anyhow!("write temp account file: {e}"))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync temp account file: {e}"))?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename account file: {e}"));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("invalid name: {0}")]
    InvalidName(String),
    #[error("unknown avatar: {0}")]
    UnknownAvatar(String),
    #[error("unknown language: {0}")]
    UnknownLanguage(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Validate a display name.
pub fn validate_name(name: &str) -> std::result::Result<(), AccountError> {
    let t = name.trim();
    if t.is_empty() {
        return Err(AccountError::InvalidName("name is empty".into()));
    }
    if t.len() > MAX_NAME_BYTES {
        return Err(AccountError::InvalidName(format!(
            "name exceeds {MAX_NAME_BYTES} bytes"
        )));
    }
    if t.chars().any(char::is_control) {
        return Err(AccountError::InvalidName("name contains control characters".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn avatar_and_language_parse() {
        assert_eq!(AvatarId::parse("code"), Some(AvatarId::Code));
        assert_eq!(AvatarId::parse("nova"), Some(AvatarId::Nova));
        assert_eq!(AvatarId::parse("NOPE"), None);
        assert_eq!(AvatarId::all().len(), 18);
        assert_eq!(Language::parse("de"), Some(Language::De));
        assert_eq!(Language::parse("pt-BR"), None);
        assert_eq!(Language::all().len(), 6);
    }

    #[test]
    fn header_label_shows_update() {
        let mut p = AccountProfile::default();
        assert_eq!(p.header_label(), "Code");
        p.name = "Ada".into();
        assert_eq!(p.header_label(), "Ada");
        p.update_available = true;
        assert_eq!(p.header_label(), "Update available");
    }

    #[test]
    fn default_profile_sane() {
        let p = AccountProfile::default();
        assert_eq!(p.avatar, AvatarId::Code);
        assert_eq!(p.language, Language::En);
        assert!(!p.update_available);
        assert!(p.stripe_customer_id.is_none());
    }
}
