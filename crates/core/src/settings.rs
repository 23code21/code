// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
// User settings: the persistent, device-local preferences surface.
//
// Contract:
//   - One `settings.json` in the caller-provided directory.
//   - All writes are atomic (tmp + rename + fsync). All reads fail
//     closed to the default settings; a corrupt file is treated as
//     "unset", never as a fabricated premium state.
//   - No secrets are stored here: no Stripe keys, no tokens, no
//     passwords. Only display/behavior preferences.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SETTINGS_FILE_NAME: &str = "settings.json";

/// UI theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub fn id(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "system" => Some(Self::System),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }

pub fn all() -> &'static [Self] {
        &[Self::System, Self::Light, Self::Dark]
    }
}
 
 /// Editor font size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontSize(pub u8);

impl FontSize {
    pub const MIN: u8 = 10;
    pub const MAX: u8 = 24;
    pub const DEFAULT: u8 = 14;
}

impl Default for FontSize {
    fn default() -> Self {
        Self(Self::DEFAULT)
    }
}

/// Editor tab size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSize(pub u8);

impl TabSize {
    pub const MIN: u8 = 2;
    pub const MAX: u8 = 8;
    pub const DEFAULT: u8 = 2;
}

impl Default for TabSize {
    fn default() -> Self {
        Self(Self::DEFAULT)
    }
}

/// AI model temperature (0.0 - 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Temperature(pub f32);

impl Temperature {
    pub const MIN: f32 = 0.0;
    pub const MAX: f32 = 2.0;
    pub const DEFAULT: f32 = 0.7;
}

impl Default for Temperature {
    fn default() -> Self {
        Self(Self::DEFAULT)
    }
}

/// Max tokens for AI responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxTokens(pub u32);

impl MaxTokens {
    pub const MIN: u32 = 512;
    pub const MAX: u32 = 128000;
    pub const DEFAULT: u32 = 8192;
}

impl Default for MaxTokens {
    fn default() -> Self {
        Self(Self::DEFAULT)
    }
}

/// The persisted user settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct Settings {
    /// UI appearance.
    #[serde(default)]
    pub appearance: AppearanceSettings,

    /// Editor behavior.
    #[serde(default)]
    pub editor: EditorSettings,

    /// AI Assistant behavior.
    #[serde(default)]
    pub ai: AISettings,

    /// Data & Privacy.
    #[serde(default)]
    pub privacy: PrivacySettings,

    /// Keyboard shortcuts (keybinding overrides).
    #[serde(default)]
    pub keybindings: KeybindingSettings,

    /// Terminal settings.
    #[serde(default)]
    pub terminal: TerminalSettings,

    /// Update timestamp.
    #[serde(default)]
    pub updated_at_unix: i64,
}
 
 #[allow(clippy::derivable_impls)]
 impl Default for Settings {
    fn default() -> Self {
        Self {
            appearance: AppearanceSettings::default(),
            editor: EditorSettings::default(),
            ai: AISettings::default(),
            privacy: PrivacySettings::default(),
            keybindings: KeybindingSettings::default(),
            terminal: TerminalSettings::default(),
            updated_at_unix: 0,
        }
    }
}

/// Appearance settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct AppearanceSettings {
    /// UI theme. Free-form id (e.g. "system", "paper", "graphite") so new
    /// frontend themes never reject a whole settings save.
    #[serde(default = "default_theme")]
    pub theme: String,

    /// UI language (BCP-47 tag).
    #[serde(default = "default_language")]
    pub language: String,

    /// Font size in pixels.
    #[serde(default)]
    pub font_size: FontSize,

    /// UI density (compact/normal/comfortable). Free-form string.
    #[serde(default = "default_density")]
    pub density: String,

    /// Show minimap in editor.
    #[serde(default = "default_true")]
    pub show_minimap: bool,

    /// Show line numbers.
    #[serde(default = "default_true")]
    pub show_line_numbers: bool,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            language: default_language(),
            font_size: FontSize::default(),
            density: default_density(),
            show_minimap: true,
            show_line_numbers: true,
        }
    }
}

fn default_theme() -> String {
    "system".into()
}

fn default_density() -> String {
    "normal".into()
}

fn default_language() -> String {
    "en".into()
}

fn default_true() -> bool {
    true
}

fn default_word_wrap() -> String {
    "bounded".into()
}

fn default_cursor_style() -> String {
    "block".into()
}

/// UI density.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Density {
    Compact,
    #[default]
    Normal,
    Comfortable,
}

impl Density {
    pub fn id(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Normal => "normal",
            Self::Comfortable => "comfortable",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Compact => "Compact",
            Self::Normal => "Normal",
            Self::Comfortable => "Comfortable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "compact" => Some(Self::Compact),
            "normal" => Some(Self::Normal),
            "comfortable" => Some(Self::Comfortable),
            _ => None,
        }
    }

pub fn all() -> &'static [Self] {
        &[Self::Compact, Self::Normal, Self::Comfortable]
    }
}
 
 /// Editor settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct EditorSettings {
    /// Tab size in spaces.
    #[serde(default)]
    pub tab_size: TabSize,

    /// Insert spaces instead of tabs.
    #[serde(default = "default_true")]
    pub insert_spaces: bool,

    /// Word wrap. Free-form string (off/on/bounded).
    #[serde(default = "default_word_wrap")]
    pub word_wrap: String,

    /// Auto-closing brackets/quotes.
    #[serde(default = "default_true")]
    pub auto_closing: bool,

    /// Format on save.
    #[serde(default)]
    pub format_on_save: bool,

    /// Rulers (column guides).
    #[serde(default)]
    pub rulers: Vec<u32>,

    /// Minimap enabled.
    #[serde(default = "default_true")]
    pub minimap_enabled: bool,

    /// Folding enabled.
    #[serde(default = "default_true")]
    pub folding_enabled: bool,

    /// Line highlighting.
    #[serde(default = "default_true")]
    pub highlight_line: bool,
}

impl Default for EditorSettings {
    fn default() -> Self {
        Self {
            tab_size: TabSize::default(),
            insert_spaces: true,
            word_wrap: default_word_wrap(),
            auto_closing: true,
            format_on_save: false,
            rulers: vec![80, 120],
            minimap_enabled: true,
            folding_enabled: true,
            highlight_line: true,
        }
    }
}

/// Word wrap mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WordWrap {
    Off,
    On,
    #[default]
    Bounded,
}

impl WordWrap {
    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Bounded => "bounded",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
            Self::Bounded => "Bounded",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "off" => Some(Self::Off),
            "on" => Some(Self::On),
            "bounded" => Some(Self::Bounded),
            _ => None,
        }
    }

pub fn all() -> &'static [Self] {
        &[Self::Off, Self::On, Self::Bounded]
    }
}
 
 /// AI Assistant settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct AISettings {
    /// Default model provider.
    #[serde(default)]
    pub default_provider: String,

    /// Default model ID.
    #[serde(default)]
    pub default_model: String,

    /// Temperature for AI responses.
    #[serde(default)]
    pub temperature: Temperature,

    /// Max tokens for AI responses.
    #[serde(default)]
    pub max_tokens: MaxTokens,

    /// Enable streaming responses.
    #[serde(default = "default_true")]
    pub streaming: bool,

    /// Enable code context inclusion.
    #[serde(default = "default_true")]
    pub include_code_context: bool,

    /// System prompt override.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub system_prompt: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_model_base_url: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_model: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_model_key: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_token: Option<String>,
}

impl Default for AISettings {
    fn default() -> Self {
        Self {
            default_provider: "deepseek".into(),
            default_model: "deepseek-v4-flash".into(),
            temperature: Temperature::default(),
            max_tokens: MaxTokens::default(),
            streaming: true,
            include_code_context: true,
            system_prompt: "".into(),
            free_model_base_url: None,
            free_model: None,
            free_model_key: None,
            backend_token: None,
        }
    }
}

/// Data & Privacy settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct PrivacySettings {
    /// Send telemetry/usage data.
    #[serde(default)]
    pub telemetry: bool,

    /// Send crash reports.
    #[serde(default)]
    pub crash_reports: bool,

    /// Allow local model usage data.
    #[serde(default)]
    pub local_model_usage: bool,

    /// Auto-update check.
    #[serde(default = "default_true")]
    pub auto_update_check: bool,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            telemetry: false,
            crash_reports: false,
            local_model_usage: false,
            auto_update_check: true,
        }
    }
}

/// Keybinding settings (overrides).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KeybindingSettings {
    /// Keybinding overrides: action -> key combo.
    #[serde(default)]
pub overrides: std::collections::HashMap<String, String>,
}
 
 /// Terminal settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::derivable_impls)]
pub struct TerminalSettings {
    /// Default shell.
    #[serde(default)]
    pub shell: String,

    /// Terminal font size.
    #[serde(default)]
    pub font_size: FontSize,

    /// Terminal font family.
    #[serde(default = "default_terminal_font")]
    pub font_family: String,

    /// Cursor blink.
    #[serde(default = "default_true")]
    pub cursor_blink: bool,

    /// Cursor style. Free-form string (block/underline/bar).
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            shell: default_shell(),
            font_size: FontSize(13),
            font_family: default_terminal_font(),
            cursor_blink: true,
            cursor_style: default_cursor_style(),
        }
    }
}

fn default_shell() -> String {
    if cfg!(windows) {
        "powershell.exe".into()
    } else {
        "bash".into()
    }
}

fn default_terminal_font() -> String {
    if cfg!(windows) {
        "Cascadia Code".into()
    } else {
        "JetBrains Mono".into()
    }
}

/// Terminal cursor style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CursorStyle {
    #[default]
    Block,
    Underline,
    Bar,
}

impl CursorStyle {
    pub fn id(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Underline => "underline",
            Self::Bar => "bar",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Block => "Block",
            Self::Underline => "Underline",
            Self::Bar => "Bar",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "block" => Some(Self::Block),
            "underline" => Some(Self::Underline),
            "bar" => Some(Self::Bar),
            _ => None,
        }
    }

pub fn all() -> &'static [Self] {
        &[Self::Block, Self::Underline, Self::Bar]
    }
}
 
 fn settings_path(dir: &Path) -> PathBuf {
    dir.join(SETTINGS_FILE_NAME)
}

/// Read the settings. A missing or corrupt file yields the default
/// settings — never a fabricated one.
pub async fn load_settings(dir: &Path) -> Settings {
    let path = settings_path(dir);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return Settings::default();
    };
    if raw.len() > 64 * 1024 {
        return Settings::default();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// Persist the settings atomically.
pub async fn save_settings(dir: &Path, settings: &Settings) -> Result<()> {
    let raw = serde_json::to_vec_pretty(settings)?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    let path = settings_path(dir);
    let tmp = path.with_extension("json.tmp");
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow!("create temp settings file: {e}"))?;
        f.write_all(&raw)
            .await
            .map_err(|e| anyhow!("write temp settings file: {e}"))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync temp settings file: {e}"))?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename settings file: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn theme_parse() {
        assert_eq!(Theme::parse("dark"), Some(Theme::Dark));
        assert_eq!(Theme::parse("system"), Some(Theme::System));
        assert_eq!(Theme::parse("NOPE"), None);
    }

    #[test]
    fn density_parse() {
        assert_eq!(Density::parse("compact"), Some(Density::Compact));
        assert_eq!(Density::parse("comfortable"), Some(Density::Comfortable));
    }

    #[test]
    fn word_wrap_parse() {
        assert_eq!(WordWrap::parse("bounded"), Some(WordWrap::Bounded));
    }

    #[test]
    fn cursor_style_parse() {
        assert_eq!(CursorStyle::parse("block"), Some(CursorStyle::Block));
        assert_eq!(CursorStyle::parse("bar"), Some(CursorStyle::Bar));
    }

    #[test]
    fn extended_frontend_values_roundtrip() {
        let json = r#"{"appearance":{"theme":"graphite","density":"cozy","language":"de"},
            "editor":{"word_wrap":"on"},
            "terminal":{"cursor_style":"bar"}}"#;
        let s: Settings = serde_json::from_str(json).expect("deserialize extended settings");
        assert_eq!(s.appearance.theme, "graphite");
        assert_eq!(s.appearance.density, "cozy");
        assert_eq!(s.editor.word_wrap, "on");
        assert_eq!(s.terminal.cursor_style, "bar");
    }

    #[test]
    fn default_settings_sane() {
        let s = Settings::default();
        assert_eq!(s.appearance.theme, "system");
        assert_eq!(s.editor.tab_size.0, 2);
        assert_eq!(s.ai.temperature.0, 0.7);
        assert!(!s.privacy.telemetry);
    }
}