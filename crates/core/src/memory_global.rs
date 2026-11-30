// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Global memory setting.
//
// Contract:
//   - One global toggle persisted in the account profile directory
//     (`memory.json`), applying to ALL agents and ALL projects.
//   - `memory_set` / `memory_get` are the command surface. The agent run
//     path reads it at boot (core's `memory::Memory` is consulted per
//     run); this module only persists the user's global preference.
//   - Fail-closed: a corrupt file reads as "off", never as "on".
//   - Atomic writes (tmp + rename + fsync).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MEMORY_FILE_NAME: &str = "memory.json";

/// The global memory setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryMode {
    Off,
    On,
}

impl MemoryMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "off" => Some(Self::Off),
            "on" => Some(Self::On),
            _ => None,
        }
    }

    pub fn enabled(self) -> bool {
        matches!(self, Self::On)
    }
}

impl Default for MemoryMode {
    fn default() -> Self {
        Self::Off
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at_unix: i64,
}

impl Default for MemorySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            updated_at_unix: 0,
        }
    }
}

fn memory_path(dir: &Path) -> PathBuf {
    dir.join(MEMORY_FILE_NAME)
}

pub async fn load_memory(dir: &Path) -> MemorySettings {
    let path = memory_path(dir);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return MemorySettings::default();
    };
    if raw.len() > 64 * 1024 {
        return MemorySettings::default();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

pub async fn save_memory(dir: &Path, settings: &MemorySettings) -> Result<()> {
    let raw = serde_json::to_vec_pretty(settings)?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    let path = memory_path(dir);
    let tmp = path.with_extension("json.tmp");
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow!("create temp memory file: {e}"))?;
        f.write_all(&raw)
            .await
            .map_err(|e| anyhow!("write temp memory file: {e}"))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync temp memory file: {e}"))?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename memory file: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn memory_mode_parse() {
        assert_eq!(MemoryMode::parse("on"), Some(MemoryMode::On));
        assert_eq!(MemoryMode::parse("OFF"), Some(MemoryMode::Off));
        assert_eq!(MemoryMode::parse("nope"), None);
        assert!(MemoryMode::On.enabled());
        assert!(!MemoryMode::Off.enabled());
    }
}
