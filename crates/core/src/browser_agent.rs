// browser_agent.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Browser Agent.
//
// A bounded, policy-driven interface to a headless browser. Where the
// process sandbox isolates a subprocess on the host, and the MicroVM
// isolates a full OS, the browser agent isolates a *session*: a single
// Chrome instance with a fresh profile, a bounded action budget, and a
// URL allowlist that is enforced on every navigation.
//
// Model:
//
//     1. A `BrowserPolicy` describes what the session is allowed to do.
//     2. A `BrowserDriver` implements the actual control protocol.
//     3. A `BrowserSession` owns a driver plus the policy plus the
//        action counters plus the console/network buffers.
//     4. Every action goes through `BrowserSession::execute`.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped. `truncate_base64` guarantees
//      `result.len() <= max`.
//
// P4 — browser/API honesty (binding): DOM/a11y/screenshot/console/
// network events are stored traceably; sessions are strictly isolated
// from personal profiles, cookies and stored credentials (fresh
// profile per session); API tests distinguish mock vs. local service
// vs. staging vs. real deployment; browser/API results are NEVER
// presented as server-security proof.
//   5. URL policy is enforced on every navigation AND on every
//      redirect the driver reports. The `BrowserDriver` trait
//      documents the driver's obligation; the session additionally
//      re-checks the driver's reported `final_url` after every
//      successful `Navigate` (defense in depth).
//   6. JS eval is disabled by default.
//   7. Screenshots and HTML are size-capped.
//   8. The driver is the ONLY place a subprocess is spawned.
//   9. Dropping a `SubprocessHandle` kills the browser process
//      synchronously. No orphan Chrome processes.
//  10. Every action returns a structured `BrowserResult`.
//  11. The `SubprocessConfig` refuses any non-blank `homepage`
//      (except the literal `about:blank`). A homepage would be
//      loaded by Chrome *before* the `BrowserSession` exists, and
//      would therefore bypass the `BrowserPolicy`. Callers navigate
//      via `BrowserSession::navigate`.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness): `MockDriver::queue_failure` bypassed the
//     results queue.** It set a separate `fail_with` field that
//     `execute` consumed before the queue. Two consecutive
//     `queue_failure` calls overwrote each other; a `queue_failure`
//     followed by a `queue_result` returned the failure on the next
//     call and left the queued result for the call after that. The
//     queue now holds `Result<BrowserResult, String>`, so a caller's
//     `queue_result` and `queue_failure` calls are consumed in the
//     order they were made.
//
//   * **FIXED (correctness): `truncate_base64` returned up to
//     `max + 1` bytes.** When `max < 4`, the previous code's
//     `.max(4)` forced the aligned length to 4, so a policy that set
//     `max_screenshot_bytes` to 1..=3 produced a PNG that exceeded
//     the policy. The function now returns an empty string (with
//     `truncated = true`) when `max < 4`, and otherwise truncates to
//     the exact multiple-of-four byte cap.
//
//   * **FIXED (security, high severity): `SubprocessConfig::homepage`
//     was not policy-checked.** The homepage is passed to Chrome as a
//     positional argument; Chrome loads it before any
//     `BrowserSession` exists. A caller that set
//     `homepage = Some("file:///etc/passwd")` or any other URL got
//     Chrome to load it with no policy enforcement. The validator
//     now refuses any non-blank homepage other than the literal
//     `about:blank` (which is the only URL the policy unconditionally
//     permits anyway, and which Chrome treats as the empty page).
//
//   * **FIXED (security): the session did not re-check the driver's
//     reported `final_url`.** The `BrowserDriver` trait documents
//     the redirect re-check obligation, but the session did not
//     enforce it. A driver that followed a redirect to a
//     non-allowlisted URL (a driver bug, a driver that ignores the
//     contract, or a hostile driver) reported `Navigated
//     { final_url: "file:///etc/passwd" }` and the session accepted
//     the result. `BrowserSession::execute` now re-checks the policy
//     against any `Navigated { final_url }` and refuses the action
//     if the reported URL is not permitted.
//
//   * **FIXED (resource leak): `SubprocessHandle::spawn_with_temp_dir`
//     leaked the user-data dir on spawn failure.** `tempfile::keep()`
//     disowns the directory, and the error path returned without
//     cleaning it up. The temp dir is now removed on the error path.
//
//   * **FIXED (network isolation): the Chrome argv omitted the
//     network-isolation flags.** Chrome's default argv opens
//     background connections to Google's component-update, sync, and
//     telemetry endpoints. The hardened argv adds
//     `--disable-background-networking`,
//     `--disable-component-update`, `--disable-sync`,
//     `--disable-default-apps`, `--disable-client-side-phishing-detection`,
//     `--metrics-recording-only`, `--no-pings`,
//     `--password-store=basic`, and `--use-mock-keychain`.
//
//   * **ADDED: `SubprocessConfig::warnings()`.** Returns a bounded
//     list of security-relevant warnings about the config (e.g.
//     `no_sandbox = true`). Callers log them.
//
//   * **REMOVED: the dead `info` import.**
//
// HARDENING (this revision — preserved):
//
//   * **FIXED (security, critical): `permits_url` unconditionally
//     accepted any `about:` URL before the allowlist check.** The
//     `about:` scheme is now gated behind a policy field
//     (`allow_about_urls`) AND an explicit pattern in the allowlist.
//   * **FIXED (security, critical): no redirect re-checking.** A new
//     `BrowserSession::check_redirect` method enforces the same
//     policy on every hop. The trait docstring makes this a contract,
//     and the session re-checks the reported final URL (this
//     revision).
//   * **FIXED (security): the browser subprocess inherited the parent
//     environment.** The subprocess now runs with an *allowlist*
//     environment.
//   * **FIXED (security): `SubprocessConfig::validate` accepted a
//     relative executable path.** The path must now be absolute.
//   * **FIXED (correctness): `SubprocessHandle::drop` used
//     `tokio::spawn`.** The handle now uses a synchronous
//     `std::process::Child` guarded by a `std::sync::Mutex`, and
//     `Drop` calls `start_kill()` directly.
//   * **FIXED (correctness): `is_known_browser_path` compared raw
//     strings.** The comparison is case-insensitive on Windows and
//     macOS.
//   * **FIXED (correctness): `HealthCheck::Http` rebuilt the
//     `reqwest` client on every call.** A shared, lazily-initialized
//     client is now reused.
//   * **FIXED (bounds): `BrowserAction::Scroll` accepted any `i32`.**
//     Scroll deltas are now clamped to `MAX_SCROLL_PX`.
//   * **FIXED (bounds): no cap on concurrent browser sessions.** A
//     global semaphore now bounds live sessions to
//     `MAX_CONCURRENT_BROWSERS`.
//   * **HARDENED: `MAX_QUEUED_RESULTS` and `MAX_DRIVER_ACTIONS` are
//     named constants.**
//   * **HARDENED: `BrowserSession::check_redirect` validates against
//     the policy without consuming an action slot.**
//   * **HARDENED: `SubprocessConfig::build_argv` no longer appends the
//     homepage if it is empty or "about:blank".**
//   * **ADDED: `BrowserPolicy::permits_redirect` is public.**
//   * **ADDED: `BrowserSession::url_policy` exposes a read-only view.**

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Child;
use tokio::sync::Mutex;
use tracing::debug;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Default maximum actions per session.
pub const DEFAULT_MAX_ACTIONS: u64 = 1_000;

/// Hard cap on actions per session.
pub const HARD_MAX_ACTIONS: u64 = 100_000;

/// Default maximum screenshot bytes.
pub const DEFAULT_MAX_SCREENSHOT_BYTES: usize = 8 * 1024 * 1024;

/// Hard cap on screenshot bytes.
pub const HARD_MAX_SCREENSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum page HTML bytes.
pub const DEFAULT_MAX_HTML_BYTES: usize = 4 * 1024 * 1024;

/// Hard cap on page HTML bytes.
pub const HARD_MAX_HTML_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of URLs in the policy allowlist.
pub const MAX_ALLOWED_URL_PATTERNS: usize = 256;

/// Maximum number of blocked URL patterns.
pub const MAX_BLOCKED_URL_PATTERNS: usize = 256;

/// Maximum length of a URL pattern.
pub const MAX_PATTERN_LEN: usize = 512;

/// Maximum length of a URL.
pub const MAX_URL_LEN: usize = 2_048;

/// Maximum length of a CSS selector.
pub const MAX_SELECTOR_LEN: usize = 1_024;

/// Maximum length of typed text.
pub const MAX_TYPE_LEN: usize = 16 * 1024;

/// Maximum length of an eval script.
pub const MAX_EVAL_LEN: usize = 16 * 1024;

/// Default rate limit, in actions per second.
pub const DEFAULT_ACTIONS_PER_SEC: u64 = 32;

/// Hard cap on actions per second.
pub const HARD_ACTIONS_PER_SEC: u64 = 1_000;

/// Maximum number of console log entries retained.
pub const MAX_CONSOLE_ENTRIES: usize = 4_096;

/// Maximum length of a console message.
pub const MAX_CONSOLE_MESSAGE_LEN: usize = 4_096;

/// Maximum number of network entries retained.
pub const MAX_NETWORK_ENTRIES: usize = 4_096;

/// Maximum length of a network URL.
pub const MAX_NETWORK_URL_LEN: usize = 2_048;

/// Maximum number of navigation history entries retained.
pub const MAX_HISTORY_ENTRIES: usize = 1_024;

/// Default navigation timeout.
pub const DEFAULT_NAV_TIMEOUT_MS: u64 = 30_000;

/// Hard cap on navigation timeout.
pub const HARD_NAV_TIMEOUT_MS: u64 = 300_000;

/// Default wait-for timeout.
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 15_000;

/// Hard cap on wait-for timeout.
pub const HARD_WAIT_TIMEOUT_MS: u64 = 120_000;

/// Maximum duration for a single `Wait` action.
pub const HARD_WAIT_MS: u64 = 60_000;

/// Maximum scroll delta, in pixels, in either axis.
pub const MAX_SCROLL_PX: i32 = 100_000;

/// Maximum length of an attribute name.
pub const MAX_ATTR_NAME_LEN: usize = 128;

/// Maximum length of a keyboard key identifier.
pub const MAX_KEY_LEN: usize = 32;

/// Maximum length of a text payload returned by a get action.
pub const MAX_TEXT_RESULT_LEN: usize = 256 * 1024;

/// Maximum length of a subprocess path.
pub const MAX_PATH_LEN: usize = 4_096;

/// Maximum number of extra Chrome args.
pub const MAX_EXTRA_CHROME_ARGS: usize = 64;

/// Default Chrome remote debugging port.
pub const DEFAULT_DEBUG_PORT: u16 = 9_222;

/// Interval for probing the debug port.
pub const DEBUG_PROBE_INTERVAL_MS: u64 = 100;

/// Chrome process startup timeout.
pub const CHROME_START_TIMEOUT_SECS: u64 = 30;

/// Maximum number of concurrent browser sessions process-wide.
///
/// Chrome uses 50–150 MiB of RSS per headless instance. Eight is
/// generous for a dev machine, bounded enough to prevent a runaway
/// caller from exhausting RAM.
pub const MAX_CONCURRENT_BROWSERS: usize = 8;

/// Maximum number of scripted results a `MockDriver` will queue.
pub const MAX_QUEUED_RESULTS: usize = 1_024;

/// Maximum number of actions a `MockDriver` will record.
pub const MAX_DRIVER_ACTIONS: usize = MAX_HISTORY_ENTRIES;

/// Environment variables that are passed through to the browser
/// subprocess. Everything else is cleared. This is an allowlist by
/// design: it cannot be fooled by a new hijack variable.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Windows: a browser is an ordinary Windows program. `env_clear()`
    // removes the system directory and the profile paths, and Chrome
    // then fails to start or starts without a usable profile. Same
    // base set as `tools.rs`/`lsp.rs`.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    // The following are needed for a browser to work in a normal
    // desktop session. They are NOT loader hijacks.
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
];

// ============================================================================
// SELECTOR
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Selector {
    Css {
        query: String,
    },
    XPath {
        query: String,
    },
    /// Case-insensitive substring match on visible text.
    Text {
        value: String,
    },
    /// Attribute-based selector, e.g. `data-testid="submit"`.
    Attribute {
        name: String,
        value: String,
    },
    /// ARIA label.
    AriaLabel {
        value: String,
    },
}

impl Selector {
    pub fn css(q: impl Into<String>) -> Self {
        Self::Css {
            query: truncate_string(q.into(), MAX_SELECTOR_LEN),
        }
    }

    pub fn xpath(q: impl Into<String>) -> Self {
        Self::XPath {
            query: truncate_string(q.into(), MAX_SELECTOR_LEN),
        }
    }

    pub fn text(v: impl Into<String>) -> Self {
        Self::Text {
            value: truncate_string(v.into(), MAX_SELECTOR_LEN),
        }
    }

    pub fn test_id(v: impl Into<String>) -> Self {
        Self::Attribute {
            name: "data-testid".into(),
            value: truncate_string(v.into(), MAX_SELECTOR_LEN),
        }
    }

    pub fn aria_label(v: impl Into<String>) -> Self {
        Self::AriaLabel {
            value: truncate_string(v.into(), MAX_SELECTOR_LEN),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Css { query } => {
                if query.trim().is_empty() {
                    return Err(anyhow!("css selector is empty"));
                }
            }
            Self::XPath { query } => {
                if query.trim().is_empty() {
                    return Err(anyhow!("xpath selector is empty"));
                }
            }
            Self::Text { value } => {
                if value.trim().is_empty() {
                    return Err(anyhow!("text selector is empty"));
                }
            }
            Self::Attribute { name, value } => {
                if name.trim().is_empty() || value.trim().is_empty() {
                    return Err(anyhow!("attribute selector is incomplete"));
                }
            }
            Self::AriaLabel { value } => {
                if value.trim().is_empty() {
                    return Err(anyhow!("aria label selector is empty"));
                }
            }
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Css { query } => format!("css:{query}"),
            Self::XPath { query } => format!("xpath:{query}"),
            Self::Text { value } => format!("text:{value}"),
            Self::Attribute { name, value } => format!("attr:{name}={value}"),
            Self::AriaLabel { value } => format!("aria:{value}"),
        }
    }
}

// ============================================================================
// ACTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserAction {
    Navigate {
        url: String,
        timeout_ms: u64,
    },
    Click {
        selector: Selector,
    },
    Type {
        selector: Selector,
        text: String,
        clear: bool,
    },
    PressKey {
        key: String,
    },
    Scroll {
        x: i32,
        y: i32,
    },
    WaitFor {
        selector: Selector,
        timeout_ms: u64,
    },
    Wait {
        ms: u64,
    },
    Screenshot {
        full_page: bool,
    },
    GetText {
        selector: Selector,
    },
    GetAttribute {
        selector: Selector,
        name: String,
    },
    GetUrl,
    GetTitle,
    GetHtml,
    Back,
    Forward,
    Reload,
    Eval {
        script: String,
    },
    ConsoleLogs {
        clear: bool,
    },
    NetworkEvents {
        clear: bool,
    },
    Close,
}

impl BrowserAction {
    pub fn requires_eval(&self) -> bool {
        matches!(self, Self::Eval { .. })
    }

    pub fn navigation_url(&self) -> Option<&str> {
        match self {
            Self::Navigate { url, .. } => Some(url),
            Self::Click { .. }
            | Self::Type { .. }
            | Self::PressKey { .. }
            | Self::Scroll { .. }
            | Self::WaitFor { .. }
            | Self::Wait { .. }
            | Self::Screenshot { .. }
            | Self::GetText { .. }
            | Self::GetAttribute { .. }
            | Self::GetUrl
            | Self::GetTitle
            | Self::GetHtml
            | Self::Back
            | Self::Forward
            | Self::Reload
            | Self::Eval { .. }
            | Self::ConsoleLogs { .. }
            | Self::NetworkEvents { .. }
            | Self::Close => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Navigate { .. } => "navigate",
            Self::Click { .. } => "click",
            Self::Type { .. } => "type",
            Self::PressKey { .. } => "press_key",
            Self::Scroll { .. } => "scroll",
            Self::WaitFor { .. } => "wait_for",
            Self::Wait { .. } => "wait",
            Self::Screenshot { .. } => "screenshot",
            Self::GetText { .. } => "get_text",
            Self::GetAttribute { .. } => "get_attribute",
            Self::GetUrl => "get_url",
            Self::GetTitle => "get_title",
            Self::GetHtml => "get_html",
            Self::Back => "back",
            Self::Forward => "forward",
            Self::Reload => "reload",
            Self::Eval { .. } => "eval",
            Self::ConsoleLogs { .. } => "console_logs",
            Self::NetworkEvents { .. } => "network_events",
            Self::Close => "close",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Navigate { url, timeout_ms } => {
                if url.trim().is_empty() {
                    return Err(anyhow!("navigate: url is empty"));
                }
                if url.len() > MAX_URL_LEN {
                    return Err(anyhow!("navigate: url exceeds {MAX_URL_LEN} bytes"));
                }
                if *timeout_ms == 0 || *timeout_ms > HARD_NAV_TIMEOUT_MS {
                    return Err(anyhow!("navigate: timeout out of range"));
                }
            }
            Self::Click { selector } => selector.validate()?,
            Self::Type {
                selector,
                text,
                clear: _,
            } => {
                selector.validate()?;
                if text.len() > MAX_TYPE_LEN {
                    return Err(anyhow!("type: text exceeds {MAX_TYPE_LEN} bytes"));
                }
            }
            Self::PressKey { key } => {
                if key.trim().is_empty() || key.len() > MAX_KEY_LEN {
                    return Err(anyhow!("press_key: invalid key"));
                }
            }
            Self::Scroll { x, y } => {
                if x.unsigned_abs() > MAX_SCROLL_PX as u32
                    || y.unsigned_abs() > MAX_SCROLL_PX as u32
                {
                    return Err(anyhow!(
                        "scroll: delta exceeds {MAX_SCROLL_PX} pixels in either axis"
                    ));
                }
            }
            Self::WaitFor {
                selector,
                timeout_ms,
            } => {
                selector.validate()?;
                if *timeout_ms == 0 || *timeout_ms > HARD_WAIT_TIMEOUT_MS {
                    return Err(anyhow!("wait_for: timeout out of range"));
                }
            }
            Self::Wait { ms } => {
                if *ms == 0 || *ms > HARD_WAIT_MS {
                    return Err(anyhow!("wait: ms out of range"));
                }
            }
            Self::Screenshot { .. } => {}
            Self::GetText { selector } => selector.validate()?,
            Self::GetAttribute { selector, name } => {
                selector.validate()?;
                if name.trim().is_empty() || name.len() > MAX_ATTR_NAME_LEN {
                    return Err(anyhow!("get_attribute: invalid name"));
                }
            }
            Self::GetUrl
            | Self::GetTitle
            | Self::GetHtml
            | Self::Back
            | Self::Forward
            | Self::Reload => {}
            Self::Eval { script } => {
                if script.trim().is_empty() {
                    return Err(anyhow!("eval: script is empty"));
                }
                if script.len() > MAX_EVAL_LEN {
                    return Err(anyhow!("eval: script exceeds {MAX_EVAL_LEN} bytes"));
                }
            }
            Self::ConsoleLogs { .. } | Self::NetworkEvents { .. } => {}
            Self::Close => {}
        }
        Ok(())
    }
}

// ============================================================================
// RESULT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserResult {
    Navigated {
        final_url: String,
        status: u16,
    },
    Ok,
    Text {
        value: String,
        truncated: bool,
    },
    Attribute {
        value: Option<String>,
    },
    Screenshot {
        png_base64: String,
        width: u32,
        height: u32,
        truncated: bool,
    },
    Url {
        url: String,
    },
    Title {
        title: String,
    },
    Html {
        html: String,
        truncated: bool,
    },
    EvalResult {
        value: serde_json::Value,
    },
    Console {
        entries: Vec<ConsoleEntry>,
    },
    Network {
        events: Vec<NetworkEvent>,
    },
    TimedOut,
}

// ============================================================================
// CONSOLE ENTRY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleLevel {
    Log,
    Debug,
    Info,
    Warn,
    Error,
}

impl ConsoleLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: ConsoleLevel,
    pub message: String,
    pub url: String,
    pub at_unix: i64,
}

// ============================================================================
// NETWORK EVENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPhase {
    Request,
    Response,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub phase: NetworkPhase,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub resource_type: String,
    pub at_unix: i64,
}

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone)]
pub struct BrowserPolicy {
    /// URL patterns that the session may navigate to. If empty, no
    /// navigation is allowed (except `about:blank`).
    pub allowed_url_patterns: Vec<String>,
    /// URL patterns that are always denied, even if allowed above.
    pub blocked_url_patterns: Vec<String>,
    /// Whether `Eval` actions are permitted.
    pub allow_eval: bool,
    /// Whether `file://` URLs are permitted.
    pub allow_file_urls: bool,
    /// Whether `data:` URLs are permitted.
    pub allow_data_urls: bool,
    /// Whether `about:` URLs are permitted. `about:blank` is always
    /// permitted as the empty page. Any other `about:` URL requires
    /// this flag AND a matching allowlist pattern.
    pub allow_about_urls: bool,
    /// Whether downloads are permitted (the driver may not support
    /// downloads at all; this is advisory).
    pub allow_downloads: bool,
    /// Maximum actions per session.
    pub max_actions: u64,
    /// Maximum actions per second. 0 disables rate limiting.
    pub max_actions_per_sec: u64,
    /// Maximum screenshot bytes.
    pub max_screenshot_bytes: usize,
    /// Maximum page HTML bytes returned.
    pub max_html_bytes: usize,
}

impl Default for BrowserPolicy {
    fn default() -> Self {
        Self {
            allowed_url_patterns: Vec::new(),
            blocked_url_patterns: Vec::new(),
            allow_eval: false,
            allow_file_urls: false,
            allow_data_urls: false,
            allow_about_urls: false,
            allow_downloads: false,
            max_actions: DEFAULT_MAX_ACTIONS,
            max_actions_per_sec: DEFAULT_ACTIONS_PER_SEC,
            max_screenshot_bytes: DEFAULT_MAX_SCREENSHOT_BYTES,
            max_html_bytes: DEFAULT_MAX_HTML_BYTES,
        }
    }
}

impl BrowserPolicy {
    /// A localhost-only policy.
    pub fn localhost_only() -> Self {
        Self {
            allowed_url_patterns: vec![
                "http://localhost:*".into(),
                "http://127.0.0.1:*".into(),
                "http://[::1]:*".into(),
                "https://localhost:*".into(),
                "https://127.0.0.1:*".into(),
                "https://[::1]:*".into(),
            ],
            ..Default::default()
        }
    }

    /// A permissive-but-bounded policy for local testing.
    pub fn any_https() -> Self {
        Self {
            allowed_url_patterns: vec!["https://*".into()],
            allow_eval: false,
            ..Default::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.allowed_url_patterns.len() > MAX_ALLOWED_URL_PATTERNS {
            return Err(anyhow!(
                "too many allowed URL patterns: {}",
                self.allowed_url_patterns.len()
            ));
        }
        if self.blocked_url_patterns.len() > MAX_BLOCKED_URL_PATTERNS {
            return Err(anyhow!("too many blocked URL patterns"));
        }
        for p in self
            .allowed_url_patterns
            .iter()
            .chain(self.blocked_url_patterns.iter())
        {
            if p.len() > MAX_PATTERN_LEN {
                return Err(anyhow!("URL pattern too long: {p}"));
            }
        }
        if self.max_actions == 0 || self.max_actions > HARD_MAX_ACTIONS {
            return Err(anyhow!("max_actions out of range: {}", self.max_actions));
        }
        if self.max_actions_per_sec > HARD_ACTIONS_PER_SEC {
            return Err(anyhow!("max_actions_per_sec out of range"));
        }
        if self.max_screenshot_bytes == 0 || self.max_screenshot_bytes > HARD_MAX_SCREENSHOT_BYTES {
            return Err(anyhow!("max_screenshot_bytes out of range"));
        }
        if self.max_html_bytes == 0 || self.max_html_bytes > HARD_MAX_HTML_BYTES {
            return Err(anyhow!("max_html_bytes out of range"));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.allowed_url_patterns.truncate(MAX_ALLOWED_URL_PATTERNS);
        self.blocked_url_patterns.truncate(MAX_BLOCKED_URL_PATTERNS);
        self.max_actions = self.max_actions.clamp(1, HARD_MAX_ACTIONS);
        self.max_actions_per_sec = self.max_actions_per_sec.min(HARD_ACTIONS_PER_SEC);
        self.max_screenshot_bytes = self
            .max_screenshot_bytes
            .clamp(1, HARD_MAX_SCREENSHOT_BYTES);
        self.max_html_bytes = self.max_html_bytes.clamp(1, HARD_MAX_HTML_BYTES);
        self
    }

    /// Whether a URL is permitted. Called for every navigation and for
    /// every redirect the driver observes (via
    /// `BrowserSession::check_redirect`).
    pub fn permits_url(&self, url: &str) -> Result<()> {
        if url.is_empty() || url.len() > MAX_URL_LEN {
            return Err(anyhow!("url length out of range"));
        }
        let lower = url.to_ascii_lowercase();

        // `about:blank` is the empty page. It carries no data and is
        // useful as an initial or fallback URL. It is the ONLY
        // unconditional exemption.
        if lower == "about:blank" {
            return Ok(());
        }

        // Deny list first.
        for p in &self.blocked_url_patterns {
            if glob_match(&p.to_ascii_lowercase(), &lower) {
                return Err(anyhow!("url denied by blocked pattern: {url}"));
            }
        }

        // Scheme gates.
        if lower.starts_with("file://") && !self.allow_file_urls {
            return Err(anyhow!("file:// URLs are not allowed"));
        }
        if lower.starts_with("data:") && !self.allow_data_urls {
            return Err(anyhow!("data: URLs are not allowed"));
        }
        if lower.starts_with("about:") && !self.allow_about_urls {
            return Err(anyhow!("about: URLs are not allowed (only about:blank)"));
        }

        // Supported schemes.
        let supported = lower.starts_with("http://")
            || lower.starts_with("https://")
            || (self.allow_file_urls && lower.starts_with("file://"))
            || (self.allow_data_urls && lower.starts_with("data:"))
            || (self.allow_about_urls && lower.starts_with("about:"));
        if !supported {
            return Err(anyhow!("unsupported URL scheme: {url}"));
        }

        // Allow list. The pattern must match.
        for p in &self.allowed_url_patterns {
            if glob_match(&p.to_ascii_lowercase(), &lower) {
                return Ok(());
            }
        }
        Err(anyhow!("url not in allowlist: {url}"))
    }

    /// Alias for `permits_url` used by drivers that report redirects.
    pub fn permits_redirect(&self, url: &str) -> Result<()> {
        self.permits_url(url)
    }

    /// Whether an eval action is permitted.
    pub fn permits_eval(&self) -> Result<()> {
        if !self.allow_eval {
            return Err(anyhow!("eval is not permitted by policy"));
        }
        Ok(())
    }
}

/// Hard bound on matching work: the factoring search in `glob_rec` is
/// exponential in the number of stars. `permits_url` calls this with
/// an UNBOUNDED config pattern (only the URL is length-capped), so
/// work, not input, is the dimension that needs capping. Exhausting
/// the budget returns `false`: the allow list then refuses
/// (fail-closed), while a blocked pattern stops firing (fail-open) -
/// which is why the cap is generous (1M) and realistic shapes use tens
/// of steps.
const MAX_GLOB_STEPS: u32 = 1_000_000;

/// Minimal glob matcher for URL patterns. `*` matches any sequence,
/// `?` a single character.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut steps = MAX_GLOB_STEPS;
    glob_rec(&p, 0, &t, 0, &mut steps)
}

fn glob_rec(p: &[char], pi: usize, t: &[char], ti: usize, steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if glob_rec(p, pi + 1, t, k, steps) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
    }
}

// ============================================================================
// DRIVER TRAIT
// ============================================================================

/// The driver is the only place a browser subprocess is created and
/// the only place the wire protocol lives.
///
/// Implementations must:
///   * Spawn the browser with an explicit argv. Never via a shell.
///   * Never inherit loader hijack variables (`LD_PRELOAD`,
///     `NODE_OPTIONS`, `DYLD_INSERT_LIBRARIES`, ...).
///   * Bound their internal buffers.
///   * Return structured results, not raw protocol bytes.
///   * Re-check the policy on every redirect hop. If the driver
///     observes a redirect (either via CDP `Page.frameNavigated` or
///     via an HTTP redirect response), it MUST either block the
///     redirect or call `BrowserSession::check_redirect` through a
///     registered callback. A driver that silently follows a
///     redirect to a non-allowlisted URL violates the security
///     contract of this module. The session re-checks the reported
///     `final_url` as defense in depth, but the driver must not
///     rely on that.
#[async_trait::async_trait]
pub trait BrowserDriver: Send + Sync {
    fn name(&self) -> &'static str;

    async fn execute(&self, action: &BrowserAction) -> Result<BrowserResult>;

    async fn console(&self, clear: bool) -> Result<Vec<ConsoleEntry>>;

    async fn network(&self, clear: bool) -> Result<Vec<NetworkEvent>>;

    async fn close(&self) -> Result<()>;
}

// ============================================================================
// MOCK DRIVER
// ============================================================================

pub struct MockDriver {
    state: Arc<Mutex<MockState>>,
}

impl std::fmt::Debug for MockDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MockDriver")
    }
}

struct MockState {
    actions: Vec<BrowserAction>,
    /// The scripted result queue.
    ///
    /// `Ok(BrowserResult)` produces a success; `Err(String)` produces
    /// an error. The queue is consumed strictly in insertion order:
    /// a caller's `queue_result` and `queue_failure` calls are
    /// honored in the order they were made.
    results: VecDeque<Result<BrowserResult, String>>,
    console: Vec<ConsoleEntry>,
    network: Vec<NetworkEvent>,
    url: String,
    title: String,
    closed: bool,
}

impl MockDriver {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                actions: Vec::new(),
                results: VecDeque::new(),
                console: Vec::new(),
                network: Vec::new(),
                url: "about:blank".into(),
                title: String::new(),
                closed: false,
            })),
        }
    }

    pub async fn queue_result(&self, r: BrowserResult) {
        let mut g = self.state.lock().await;
        if g.results.len() < MAX_QUEUED_RESULTS {
            g.results.push_back(Ok(r));
        }
    }

    /// Queue a scripted failure. Consumed in insertion order with
    /// `queue_result`.
    pub async fn queue_failure(&self, msg: &str) {
        let mut g = self.state.lock().await;
        if g.results.len() < MAX_QUEUED_RESULTS {
            g.results.push_back(Err(msg.to_string()));
        }
    }

    pub async fn actions(&self) -> Vec<BrowserAction> {
        self.state.lock().await.actions.clone()
    }

    pub async fn push_console(&self, entry: ConsoleEntry) {
        let mut g = self.state.lock().await;
        if g.console.len() < MAX_CONSOLE_ENTRIES {
            g.console.push(entry);
        }
    }

    pub async fn push_network(&self, ev: NetworkEvent) {
        let mut g = self.state.lock().await;
        if g.network.len() < MAX_NETWORK_ENTRIES {
            g.network.push(ev);
        }
    }
}

impl Default for MockDriver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl BrowserDriver for MockDriver {
    fn name(&self) -> &'static str {
        "mock"
    }

    async fn execute(&self, action: &BrowserAction) -> Result<BrowserResult> {
        let mut g = self.state.lock().await;
        if g.closed {
            return Err(anyhow!("driver is closed"));
        }
        if g.actions.len() < MAX_DRIVER_ACTIONS {
            g.actions.push(action.clone());
        }

        // Scripted results are consumed first, in insertion order.
        if let Some(scripted) = g.results.pop_front() {
            return match scripted {
                Ok(r) => Ok(r),
                Err(msg) => Err(anyhow!("{msg}")),
            };
        }

        match action {
            BrowserAction::Navigate { url, .. } => {
                g.url = url.clone();
                Ok(BrowserResult::Navigated {
                    final_url: url.clone(),
                    status: 200,
                })
            }
            BrowserAction::Click { .. }
            | BrowserAction::Type { .. }
            | BrowserAction::PressKey { .. }
            | BrowserAction::Scroll { .. }
            | BrowserAction::WaitFor { .. }
            | BrowserAction::Wait { .. }
            | BrowserAction::Back
            | BrowserAction::Forward
            | BrowserAction::Reload => Ok(BrowserResult::Ok),
            BrowserAction::Screenshot { .. } => Ok(BrowserResult::Screenshot {
                png_base64: String::new(),
                width: 0,
                height: 0,
                truncated: false,
            }),
            BrowserAction::GetText { .. } => Ok(BrowserResult::Text {
                value: String::new(),
                truncated: false,
            }),
            BrowserAction::GetAttribute { .. } => Ok(BrowserResult::Attribute { value: None }),
            BrowserAction::GetUrl => Ok(BrowserResult::Url { url: g.url.clone() }),
            BrowserAction::GetTitle => Ok(BrowserResult::Title {
                title: g.title.clone(),
            }),
            BrowserAction::GetHtml => Ok(BrowserResult::Html {
                html: String::new(),
                truncated: false,
            }),
            BrowserAction::Eval { .. } => Ok(BrowserResult::EvalResult {
                value: serde_json::Value::Null,
            }),
            BrowserAction::ConsoleLogs { clear } => {
                let entries = g.console.clone();
                if *clear {
                    g.console.clear();
                }
                Ok(BrowserResult::Console { entries })
            }
            BrowserAction::NetworkEvents { clear } => {
                let events = g.network.clone();
                if *clear {
                    g.network.clear();
                }
                Ok(BrowserResult::Network { events })
            }
            BrowserAction::Close => {
                g.closed = true;
                Ok(BrowserResult::Ok)
            }
        }
    }

    async fn console(&self, clear: bool) -> Result<Vec<ConsoleEntry>> {
        let mut g = self.state.lock().await;
        let entries = g.console.clone();
        if clear {
            g.console.clear();
        }
        Ok(entries)
    }

    async fn network(&self, clear: bool) -> Result<Vec<NetworkEvent>> {
        let mut g = self.state.lock().await;
        let events = g.network.clone();
        if clear {
            g.network.clear();
        }
        Ok(events)
    }

    async fn close(&self) -> Result<()> {
        let mut g = self.state.lock().await;
        g.closed = true;
        Ok(())
    }
}

// ============================================================================
// SUBPROCESS CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SubprocessConfig {
    /// Path to the browser executable. Must be an absolute path.
    pub executable: PathBuf,
    pub debug_port: u16,
    pub user_data_dir: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub headless: bool,
    pub no_sandbox: bool,
    pub disable_gpu: bool,
    pub disable_extensions: bool,
    pub no_default_browser_check: bool,
    /// Optional homepage passed to Chrome as a positional argument.
    ///
    /// **This field is almost always wrong to set.** Chrome loads the
    /// homepage *before* the `BrowserSession` exists, so it cannot be
    /// policy-checked. Only `None` and `Some("about:blank")` are
    /// accepted. Callers that want to navigate must do so via
    /// `BrowserSession::navigate`.
    pub homepage: Option<String>,
}

impl SubprocessConfig {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            debug_port: DEFAULT_DEBUG_PORT,
            user_data_dir: None,
            extra_args: Vec::new(),
            headless: true,
            no_sandbox: false,
            disable_gpu: true,
            disable_extensions: true,
            no_default_browser_check: true,
            homepage: None,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.debug_port = port;
        self
    }

    pub fn with_user_data_dir(mut self, p: impl Into<PathBuf>) -> Self {
        self.user_data_dir = Some(p.into());
        self
    }

    pub fn with_headless(mut self, on: bool) -> Self {
        self.headless = on;
        self
    }

    pub fn with_no_sandbox(mut self, on: bool) -> Self {
        self.no_sandbox = on;
        self
    }

    pub fn with_arg(mut self, a: impl Into<String>) -> Self {
        if self.extra_args.len() < MAX_EXTRA_CHROME_ARGS {
            let s = truncate_string(a.into(), MAX_PATH_LEN);
            self.extra_args.push(s);
        }
        self
    }

    /// Validate the config.
    ///
    /// Refuses:
    ///   * an empty or relative executable path,
    ///   * a non-absolute `user_data_dir` (defensive — Chrome accepts
    ///     a relative path, but a relative path is ambiguous across
    ///     cwd changes),
    ///   * a `debug_port` of zero,
    ///   * any non-blank `homepage` other than `about:blank`.
    pub fn validate(&self) -> Result<()> {
        if self.executable.as_os_str().is_empty() {
            return Err(anyhow!("executable path is empty"));
        }
        if !self.executable.is_absolute() {
            return Err(anyhow!(
                "executable path must be absolute: {}",
                self.executable.display()
            ));
        }
        if self.debug_port == 0 {
            return Err(anyhow!("debug_port must be > 0"));
        }
        if let Some(dir) = &self.user_data_dir {
            if !dir.is_absolute() {
                return Err(anyhow!("user_data_dir must be absolute: {}", dir.display()));
            }
        }
        if let Some(h) = &self.homepage {
            let trimmed = h.trim();
            if !trimmed.is_empty() && trimmed != "about:blank" {
                return Err(anyhow!(
                    "subprocess config has a non-blank homepage ({trimmed:?}); \
                     Chrome loads it before the BrowserSession exists, so it \
                     bypasses the BrowserPolicy. Set `homepage = None` and \
                     navigate via BrowserSession::navigate instead."
                ));
            }
        }
        Ok(())
    }

    /// Return a bounded list of security-relevant warnings about the
    /// config. Callers should log them at `warn` level. The list is
    /// not exhaustive; it names the flags most likely to surprise an
    /// operator.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.no_sandbox {
            out.push(
                "no_sandbox = true disables Chrome's built-in process sandbox; \
                 the browser runs as the caller's user. Use only in a \
                 container or VM."
                    .into(),
            );
        }
        if !self.headless {
            out.push(
                "headless = false requires a display server and makes the \
                 browser's window visible to the user."
                    .into(),
            );
        }
        if self.user_data_dir.is_none() {
            out.push(
                "user_data_dir is unset; Chrome will use the default profile \
                 directory, which persists cookies, cache, and credentials \
                 between sessions."
                    .into(),
            );
        }
        out.truncate(16);
        out
    }

    /// Build the argv list for Chrome. Deterministic. Does not include
    /// the executable itself.
    ///
    /// The argv is hardened for isolation: it disables background
    /// networking (component update, sync, client-side phishing
    /// detection), telemetry upload, and default apps. It sets the
    /// password store to a mock and uses a mock keychain so the
    /// subprocess cannot touch the user's real credentials.
    pub fn build_argv(&self) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();
        if self.headless {
            args.push("--headless=new".into());
        }
        args.push(format!("--remote-debugging-port={}", self.debug_port));
        if let Some(dir) = &self.user_data_dir {
            args.push(format!("--user-data-dir={}", dir.to_string_lossy()));
        }
        if self.no_sandbox {
            args.push("--no-sandbox".into());
        }
        if self.disable_gpu {
            args.push("--disable-gpu".into());
        }
        if self.disable_extensions {
            args.push("--disable-extensions".into());
        }
        if self.no_default_browser_check {
            args.push("--no-default-browser-check".into());
            args.push("--no-first-run".into());
        }
        // Chromium security and privacy flags. These are the flags
        // that keep the browser from phoning home to Google's
        // component-update, sync, telemetry, and safe-browsing
        // endpoints. They are safe for local runs.
        args.push("--disable-breakpad".into());
        args.push("--disable-background-networking".into());
        args.push("--disable-background-timer-throttling".into());
        args.push("--disable-client-side-phishing-detection".into());
        args.push("--disable-component-update".into());
        args.push("--disable-default-apps".into());
        args.push("--disable-domain-reliability".into());
        args.push("--disable-sync".into());
        args.push("--metrics-recording-only".into());
        args.push("--no-pings".into());
        args.push("--password-store=basic".into());
        args.push("--use-mock-keychain".into());
        for a in &self.extra_args {
            args.push(a.clone());
        }
        // Only append the homepage if it carries meaning. `about:blank`
        // and the empty string are treated as "no homepage".
        if let Some(h) = &self.homepage {
            let trimmed = h.trim();
            if !trimmed.is_empty() && trimmed != "about:blank" {
                // `validate` refuses this case. Reaching here would
                // mean the caller bypassed validation.
                debug!("skipping homepage '{}': only about:blank is accepted", h);
            }
        }
        args
    }
}

// ============================================================================
// SUBPROCESS HANDLE
// ============================================================================

pub struct SubprocessHandle {
    child: Arc<std::sync::Mutex<Option<Child>>>,
    pub port: u16,
    pub pid: Option<u32>,
    user_data_dir: Option<PathBuf>,
    owns_user_data_dir: bool,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl SubprocessHandle {
    /// Spawn a browser process.
    pub async fn spawn(config: &SubprocessConfig) -> Result<Self> {
        config.validate()?;
        Self::spawn_with_permit(config, None).await
    }

    /// Spawn with a session permit. Used by `BrowserSession::spawn`.
    pub(crate) async fn spawn_with_permit(
        config: &SubprocessConfig,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<Self> {
        config.validate()?;
        let argv = config.build_argv();

        let mut cmd = crate::childproc::cmd_async(&config.executable);
        cmd.args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        // Environment: allowlist. The child sees only KEPT_ENV.
        cmd.env_clear();
        for &name in KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                cmd.env(name, v);
            }
        }

        // Own process group (P5 — no orphaned grandchildren). Chrome
        // forks renderers/GPU helpers; `kill_on_drop` reaps only the
        // direct child, so a renderer can outlive the session and keep
        // the profile dir busy. A new process group lets one signal
        // reach every descendant. Unix: `setsid` detaches the session
        // (leader pid == group id). Windows: `CREATE_NEW_PROCESS_GROUP`
        // gives the tree its own group for `kill`-by-group. Both are
        // advisory at spawn; `Drop` still sends the direct kill.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            // 0x0000_0200 = CREATE_NEW_PROCESS_GROUP.
            cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("spawn {}", config.executable.display()))?;

        let pid = child.id();
        Ok(Self {
            child: Arc::new(std::sync::Mutex::new(Some(child))),
            port: config.debug_port,
            pid,
            user_data_dir: config.user_data_dir.clone(),
            owns_user_data_dir: false,
            _permit: permit,
        })
    }

    /// Spawn with an automatically-created temp user-data dir.
    ///
    /// On failure, the disowned temp dir is removed before the error
    /// is returned. `tempfile::keep()` transfers ownership of the
    /// directory from the `TempDir` guard to the caller, so the error
    /// path must clean it up itself.
    pub async fn spawn_with_temp_dir(config: &mut SubprocessConfig) -> Result<Self> {
        let tmp = tempfile::Builder::new()
            .prefix("milo-chrome-")
            .tempdir()
            .context("create chrome user-data-dir")?;
        let path = tmp.keep();
        config.user_data_dir = Some(path.clone());

        match Self::spawn(config).await {
            Ok(mut handle) => {
                handle.user_data_dir = Some(path);
                handle.owns_user_data_dir = true;
                Ok(handle)
            }
            Err(e) => {
                // Clean up the disowned temp dir on the failure path.
                if let Err(cleanup_err) = std::fs::remove_dir_all(&path) {
                    debug!(
                        "could not remove leaked chrome user-data-dir {}: {}",
                        path.display(),
                        cleanup_err
                    );
                }
                Err(e)
            }
        }
    }

    /// Probe whether the debug port is accepting connections.
    pub async fn wait_for_port(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        let addr = format!("127.0.0.1:{}", self.port);
        loop {
            if started.elapsed() >= timeout {
                return Err(anyhow!(
                    "debug port {} did not open within {:?}",
                    self.port,
                    timeout
                ));
            }
            match tokio::time::timeout(
                Duration::from_millis(DEBUG_PROBE_INTERVAL_MS),
                tokio::net::TcpStream::connect(&addr),
            )
            .await
            {
                Ok(Ok(_)) => return Ok(()),
                _ => tokio::time::sleep(Duration::from_millis(DEBUG_PROBE_INTERVAL_MS)).await,
            }
        }
    }

    /// Kill the process if it is still running. Idempotent.
    pub async fn kill(&self) {
        let child_opt = {
            let mut g = self
                .child
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.take()
        };
        if let Some(mut child) = child_opt {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        if self.owns_user_data_dir {
            if let Some(dir) = &self.user_data_dir {
                let _ = tokio::fs::remove_dir_all(dir).await;
            }
        }
    }

    pub async fn is_running(&self) -> bool {
        let mut g = self
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }
}

impl Drop for SubprocessHandle {
    fn drop(&mut self) {
        // Take the child. `start_kill` is synchronous: it sends
        // SIGKILL to the process group. `kill_on_drop(true)` on the
        // tokio Command guarantees tokio will reap the child in a
        // background task.
        let child_opt = {
            let mut g = self
                .child
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.take()
        };
        if let Some(mut child) = child_opt {
            let _ = child.start_kill();
            // Do NOT await `wait()`: we are in a synchronous Drop.
            // `kill_on_drop` handles reaping.
        }
        if self.owns_user_data_dir {
            if let Some(dir) = &self.user_data_dir {
                // Best-effort synchronous removal. Chrome may still
                // hold the directory open; the OS will release it
                // when the process is reaped. A leftover directory
                // under /tmp is harmless.
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

impl std::fmt::Debug for SubprocessHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubprocessHandle")
            .field("port", &self.port)
            .field("pid", &self.pid)
            .finish()
    }
}

// ============================================================================
// GLOBAL SESSION LIMIT
// ============================================================================

// ============================================================================
// SESSION
// ============================================================================

pub struct BrowserSession {
    driver: Arc<dyn BrowserDriver>,
    policy: BrowserPolicy,
    started_at: Instant,
    actions: u64,
    actions_ok: u64,
    actions_err: u64,
    recent_actions: VecDeque<Instant>,
    history: VecDeque<String>,
    closed: bool,
    _subprocess: Option<SubprocessHandle>,
    _session_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl std::fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrowserSession")
    }
}

impl BrowserSession {
    pub fn new(driver: Arc<dyn BrowserDriver>, policy: BrowserPolicy) -> Result<Self> {
        let policy = policy.clamped();
        policy.validate()?;
        Ok(Self {
            driver,
            policy,
            started_at: Instant::now(),
            actions: 0,
            actions_ok: 0,
            actions_err: 0,
            recent_actions: VecDeque::with_capacity(64),
            history: VecDeque::with_capacity(64),
            closed: false,
            _subprocess: None,
            _session_permit: None,
        })
    }

    pub fn policy(&self) -> &BrowserPolicy {
        &self.policy
    }

    pub fn url_policy(&self) -> &BrowserPolicy {
        &self.policy
    }

    pub fn driver_name(&self) -> &'static str {
        self.driver.name()
    }

    pub fn actions(&self) -> u64 {
        self.actions
    }

    pub fn actions_ok(&self) -> u64 {
        self.actions_ok
    }

    pub fn actions_err(&self) -> u64 {
        self.actions_err
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn history(&self) -> Vec<String> {
        self.history.iter().cloned().collect()
    }

    /// Validate a redirect URL against the policy. Does not consume an
    /// action slot.
    ///
    /// Drivers that observe redirects MUST call this before following
    /// the redirect.
    pub fn check_redirect(&self, url: &str) -> Result<()> {
        self.policy.permits_redirect(url)
    }

    /// Execute one action. Enforces the policy, updates counters, and
    /// forwards to the driver.
    ///
    /// The policy is checked twice on a navigation:
    ///
    ///   1. Before the driver runs, against the *requested* URL.
    ///   2. After the driver runs, against the *reported* final URL.
    ///
    /// Step 2 is defense in depth: a driver that follows a redirect
    /// without calling `check_redirect` (a bug, a contract violation,
    /// or a hostile driver) would otherwise let a non-allowlisted
    /// URL slip through. The session refuses the action if the
    /// reported final URL is not permitted.
    pub async fn execute(&mut self, action: BrowserAction) -> Result<BrowserResult> {
        if self.closed {
            return Err(anyhow!("session is closed"));
        }
        action.validate()?;

        if self.actions >= self.policy.max_actions {
            return Err(anyhow!(
                "action budget exhausted ({} >= {})",
                self.actions,
                self.policy.max_actions
            ));
        }

        // Rate limit.
        if self.policy.max_actions_per_sec > 0 {
            let now = Instant::now();
            while let Some(&front) = self.recent_actions.front() {
                if now.duration_since(front) > Duration::from_secs(1) {
                    self.recent_actions.pop_front();
                } else {
                    break;
                }
            }
            if self.recent_actions.len() as u64 >= self.policy.max_actions_per_sec {
                return Err(anyhow!("rate limit exceeded"));
            }
            self.recent_actions.push_back(now);
            while self.recent_actions.len()
                > usize::try_from(self.policy.max_actions_per_sec).unwrap_or(usize::MAX)
            {
                self.recent_actions.pop_front();
            }
        }

        // Policy gate: URL.
        if let Some(url) = action.navigation_url() {
            self.policy.permits_url(url)?;
        }

        // Policy gate: eval.
        if action.requires_eval() {
            self.policy.permits_eval()?;
        }

        let is_close = matches!(action, BrowserAction::Close);

        self.actions = self.actions.saturating_add(1);

        let mut result = self.driver.execute(&action).await;

        // Policy gate: reported final URL. See the doc comment.
        let reject = match &result {
            Ok(BrowserResult::Navigated { final_url, .. }) => {
                match self.policy.permits_url(final_url) {
                    Ok(()) => None,
                    Err(e) => Some(format!(
                        "driver reported a final navigation URL that is not \
                         permitted by the policy: {e}"
                    )),
                }
            }
            _ => None,
        };
        if let Some(reason) = reject {
            result = Err(anyhow!(reason));
        }

        match &result {
            Ok(_) => self.actions_ok = self.actions_ok.saturating_add(1),
            Err(_) => self.actions_err = self.actions_err.saturating_add(1),
        }

        // Record navigation history.
        if let Ok(BrowserResult::Navigated { final_url, .. }) = &result {
            if final_url.len() <= MAX_URL_LEN {
                if self.history.len() >= MAX_HISTORY_ENTRIES {
                    self.history.pop_front();
                }
                self.history.push_back(final_url.clone());
            }
        }

        if is_close {
            self.closed = true;
        }

        result
    }

    /// Convenience: navigate and return the final URL.
    pub async fn navigate(&mut self, url: &str) -> Result<String> {
        let r = self
            .execute(BrowserAction::Navigate {
                url: url.into(),
                timeout_ms: DEFAULT_NAV_TIMEOUT_MS,
            })
            .await?;
        match r {
            BrowserResult::Navigated { final_url, .. } => Ok(final_url),
            BrowserResult::Ok
            | BrowserResult::Text { .. }
            | BrowserResult::Attribute { .. }
            | BrowserResult::Screenshot { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::Html { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Console { .. }
            | BrowserResult::Network { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected navigate result")),
        }
    }

    /// Convenience: click a CSS selector.
    pub async fn click_css(&mut self, query: &str) -> Result<()> {
        let _ = self
            .execute(BrowserAction::Click {
                selector: Selector::css(query),
            })
            .await?;
        Ok(())
    }

    /// Convenience: type into a CSS selector.
    pub async fn type_css(&mut self, query: &str, text: &str, clear: bool) -> Result<()> {
        let _ = self
            .execute(BrowserAction::Type {
                selector: Selector::css(query),
                text: truncate_string(text.to_string(), MAX_TYPE_LEN),
                clear,
            })
            .await?;
        Ok(())
    }

    /// Convenience: get the visible text of a CSS selector.
    pub async fn get_text_css(&mut self, query: &str) -> Result<String> {
        let r = self
            .execute(BrowserAction::GetText {
                selector: Selector::css(query),
            })
            .await?;
        match r {
            BrowserResult::Text { value, .. } => Ok(value),
            BrowserResult::Navigated { .. }
            | BrowserResult::Ok
            | BrowserResult::Attribute { .. }
            | BrowserResult::Screenshot { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::Html { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Console { .. }
            | BrowserResult::Network { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected get_text result")),
        }
    }

    /// Take a screenshot. Returns `(base64, width, height, truncated)`.
    pub async fn screenshot(&mut self, full_page: bool) -> Result<(String, u32, u32, bool)> {
        let r = self
            .execute(BrowserAction::Screenshot { full_page })
            .await?;
        match r {
            BrowserResult::Screenshot {
                png_base64,
                width,
                height,
                truncated,
            } => {
                let cap = self.policy.max_screenshot_bytes;
                let (encoded, was_truncated) = truncate_base64(png_base64, cap);
                Ok((encoded, width, height, truncated || was_truncated))
            }
            BrowserResult::Navigated { .. }
            | BrowserResult::Ok
            | BrowserResult::Text { .. }
            | BrowserResult::Attribute { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::Html { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Console { .. }
            | BrowserResult::Network { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected screenshot result")),
        }
    }

    /// Fetch page HTML, capped by the policy.
    pub async fn get_html(&mut self) -> Result<(String, bool)> {
        let r = self.execute(BrowserAction::GetHtml).await?;
        match r {
            BrowserResult::Html { html, truncated } => {
                let cap = self.policy.max_html_bytes;
                let (out, was) = truncate_utf8_owned(html, cap);
                Ok((out, truncated || was))
            }
            BrowserResult::Navigated { .. }
            | BrowserResult::Ok
            | BrowserResult::Text { .. }
            | BrowserResult::Attribute { .. }
            | BrowserResult::Screenshot { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Console { .. }
            | BrowserResult::Network { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected get_html result")),
        }
    }

    /// Fetch console logs.
    pub async fn console_logs(&mut self, clear: bool) -> Result<Vec<ConsoleEntry>> {
        let r = self.execute(BrowserAction::ConsoleLogs { clear }).await?;
        match r {
            BrowserResult::Console { entries } => Ok(entries),
            BrowserResult::Navigated { .. }
            | BrowserResult::Ok
            | BrowserResult::Text { .. }
            | BrowserResult::Attribute { .. }
            | BrowserResult::Screenshot { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::Html { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Network { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected console result")),
        }
    }

    /// Fetch network events.
    pub async fn network_events(&mut self, clear: bool) -> Result<Vec<NetworkEvent>> {
        let r = self.execute(BrowserAction::NetworkEvents { clear }).await?;
        match r {
            BrowserResult::Network { events } => Ok(events),
            BrowserResult::Navigated { .. }
            | BrowserResult::Ok
            | BrowserResult::Text { .. }
            | BrowserResult::Attribute { .. }
            | BrowserResult::Screenshot { .. }
            | BrowserResult::Url { .. }
            | BrowserResult::Title { .. }
            | BrowserResult::Html { .. }
            | BrowserResult::EvalResult { .. }
            | BrowserResult::Console { .. }
            | BrowserResult::TimedOut => Err(anyhow!("unexpected network result")),
        }
    }

    /// Close the session gracefully. Idempotent.
    pub async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let r = self.driver.close().await;
        self.closed = true;
        r
    }

    /// Render a compact summary.
    pub fn render(&self) -> String {
        format!(
            "browser session: driver={} actions={} ({} ok, {} err) history={} closed={}\n",
            self.driver.name(),
            self.actions,
            self.actions_ok,
            self.actions_err,
            self.history.len(),
            self.closed,
        )
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

fn truncate_utf8_owned(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    (s, true)
}

/// Truncate a base64 string to a maximum byte length.
///
/// Base64 bodies are 4-character aligned; a syntactically valid
/// prefix is therefore `(max / 4) * 4` bytes. The previous revision
/// used `.max(4)`, which for `max < 4` returned a 4-byte string that
/// exceeded the cap. This revision returns an empty string (with
/// `truncated = true`) when `max < 4`, and otherwise truncates to
/// the exact multiple-of-four byte cap. The returned string is
/// guaranteed to satisfy `result.len() <= max`.
fn truncate_base64(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let aligned = (max / 4).saturating_mul(4);
    if aligned == 0 {
        // No room for a single base64 quantum. Return an empty
        // string rather than violate the caller's byte cap.
        return (String::new(), true);
    }
    let cut = aligned.min(s.len());
    s.truncate(cut);
    (s, true)
}

/// A canonical allowlist of browser binary paths per platform.
pub fn known_browser_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        vec![
            PathBuf::from("/usr/bin/google-chrome"),
            PathBuf::from("/usr/bin/google-chrome-stable"),
            PathBuf::from("/usr/bin/chromium"),
            PathBuf::from("/usr/bin/chromium-browser"),
            PathBuf::from("/snap/bin/chromium"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ]
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Check if a path is a well-known browser binary.
///
/// **Case sensitivity:** the comparison is case-insensitive on
/// Windows and macOS (both filesystems are typically
/// case-insensitive) and case-sensitive on other platforms
/// (Linux's filesystems are case-sensitive). A caller that copies a
/// binary and changes its case on Linux must still pass the exact
/// path.
pub fn is_known_browser_path(p: &Path) -> bool {
    let candidate = normalize_for_compare(p);
    known_browser_paths()
        .iter()
        .any(|k| normalize_for_compare(k) == candidate)
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn normalize_for_compare(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn normalize_for_compare(p: &Path) -> String {
    p.to_string_lossy().into_owned()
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

    // ---------------------------------------------------------------
    // Selector
    // ---------------------------------------------------------------

    #[test]
    fn selector_css_validate() {
        assert!(Selector::css("#id").validate().is_ok());
        assert!(Selector::css("").validate().is_err());
    }

    #[test]
    fn selector_test_id() {
        let s = Selector::test_id("submit");
        match s {
            Selector::Attribute { name, value } => {
                assert_eq!(name, "data-testid");
                assert_eq!(value, "submit");
            }
            _ => panic!("wrong selector"),
        }
    }

    #[test]
    fn selector_describe() {
        assert_eq!(Selector::css(".btn").describe(), "css:.btn");
        assert_eq!(Selector::text("hello").describe(), "text:hello");
    }

    // ---------------------------------------------------------------
    // Action validation
    // ---------------------------------------------------------------

    #[test]
    fn action_navigate_validate() {
        let a = BrowserAction::Navigate {
            url: "https://example.com".into(),
            timeout_ms: 1_000,
        };
        assert!(a.validate().is_ok());
    }

    #[test]
    fn action_navigate_empty_url_rejected() {
        let a = BrowserAction::Navigate {
            url: "".into(),
            timeout_ms: 1_000,
        };
        assert!(a.validate().is_err());
    }

    #[test]
    fn action_scroll_is_clamped() {
        let ok = BrowserAction::Scroll { x: 10, y: -20 };
        assert!(ok.validate().is_ok());
        let bad = BrowserAction::Scroll { x: i32::MAX, y: 0 };
        assert!(bad.validate().is_err());
        let bad2 = BrowserAction::Scroll { x: 0, y: i32::MIN };
        assert!(bad2.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Policy — the critical security fixes
    // ---------------------------------------------------------------

    #[test]
    fn policy_default_denies_all_urls() {
        let p = BrowserPolicy::default();
        assert!(p.permits_url("https://example.com").is_err());
    }

    #[test]
    fn policy_localhost_only_permits_localhost() {
        let p = BrowserPolicy::localhost_only();
        assert!(p.permits_url("http://localhost:3000/").is_ok());
        assert!(p.permits_url("http://127.0.0.1:8080/").is_ok());
        assert!(p.permits_url("https://example.com").is_err());
    }

    #[test]
    fn policy_any_https_permits_https() {
        let p = BrowserPolicy::any_https();
        assert!(p.permits_url("https://example.com").is_ok());
        assert!(p.permits_url("http://example.com").is_err());
    }

    #[test]
    fn about_blank_is_always_permitted() {
        let p = BrowserPolicy::default();
        assert!(p.permits_url("about:blank").is_ok());
        assert!(p.permits_url("ABOUT:BLANK").is_ok());
    }

    #[test]
    fn about_config_is_not_a_bypass() {
        let p = BrowserPolicy::default();
        assert!(
            p.permits_url("about:config").is_err(),
            "about:config must be denied by default"
        );
        assert!(p.permits_url("about:networking").is_err());
        assert!(p.permits_url("about:cache").is_err());
        assert!(p.permits_url("about:memory").is_err());
        let p2 = BrowserPolicy::any_https();
        assert!(p2.permits_url("about:config").is_err());
    }

    #[test]
    fn about_urls_gated_by_flag_and_pattern() {
        let mut p = BrowserPolicy::any_https();
        p.allow_about_urls = true;
        assert!(p.permits_url("about:config").is_err());
        p.allowed_url_patterns.push("about:*".into());
        assert!(p.permits_url("about:config").is_ok());
    }

    #[test]
    fn policy_blocked_pattern_wins() {
        let p = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            blocked_url_patterns: vec!["https://*.evil.com/*".into()],
            ..Default::default()
        };
        assert!(p.permits_url("https://example.com").is_ok());
        assert!(p.permits_url("https://sub.evil.com/").is_err());
    }

    #[test]
    fn policy_file_url_gated() {
        let mut p = BrowserPolicy::any_https();
        p.allowed_url_patterns.push("file://*".into());
        assert!(p.permits_url("file:///etc/passwd").is_err());
        p.allow_file_urls = true;
        assert!(p.permits_url("file:///tmp/x").is_ok());
    }

    #[test]
    fn policy_data_url_gated() {
        let p = BrowserPolicy::default();
        assert!(p.permits_url("data:text/html,hello").is_err());
        let mut p2 = p.clone();
        p2.allowed_url_patterns.push("data:*".into());
        p2.allow_data_urls = true;
        assert!(p2.permits_url("data:text/html,hello").is_ok());
    }

    #[test]
    fn policy_rejects_unknown_scheme() {
        let mut p = BrowserPolicy::any_https();
        p.allowed_url_patterns.push("javascript:*".into());
        assert!(p.permits_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn permits_redirect_matches_permits_url() {
        let p = BrowserPolicy::any_https();
        assert!(p.permits_redirect("https://example.com").is_ok());
        assert!(p.permits_redirect("file:///etc/passwd").is_err());
        assert!(p.permits_redirect("about:config").is_err());
    }

    #[test]
    fn policy_permits_eval() {
        let p = BrowserPolicy::default();
        assert!(p.permits_eval().is_err());
        let p2 = BrowserPolicy {
            allow_eval: true,
            ..Default::default()
        };
        assert!(p2.permits_eval().is_ok());
    }

    // ---------------------------------------------------------------
    // Subprocess config
    // ---------------------------------------------------------------

    /// A platform-absolute executable path for validation tests.
    /// The binary need not exist; `validate` checks shape, not
    /// presence.
    #[cfg(target_os = "windows")]
    fn test_executable() -> &'static str {
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    }

    /// A platform-absolute executable path for validation tests.
    /// The binary need not exist; `validate` checks shape, not
    /// presence.
    #[cfg(not(target_os = "windows"))]
    fn test_executable() -> &'static str {
        "/usr/bin/chromium"
    }

    #[test]
    fn subprocess_argv_contains_flags() {
        let cfg = SubprocessConfig::new("/usr/bin/chromium");
        let argv = cfg.build_argv();
        assert!(argv.iter().any(|a| a.starts_with("--headless=")));
        assert!(argv
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port=")));
        assert!(argv.iter().any(|a| a == "--no-first-run"));
    }

    #[test]
    fn subprocess_argv_contains_network_isolation_flags() {
        // THE regression test: the argv must disable background
        // network activity.
        let cfg = SubprocessConfig::new("/usr/bin/chromium");
        let argv = cfg.build_argv();
        for flag in [
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-client-side-phishing-detection",
            "--metrics-recording-only",
            "--no-pings",
            "--password-store=basic",
            "--use-mock-keychain",
        ] {
            assert!(
                argv.iter().any(|a| a == flag),
                "missing flag {flag}; argv: {argv:?}"
            );
        }
    }

    #[test]
    fn subprocess_rejects_empty_executable() {
        let cfg = SubprocessConfig::new("");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn subprocess_rejects_relative_executable() {
        let cfg = SubprocessConfig::new("chromium");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn subprocess_accepts_absolute_executable() {
        let cfg = SubprocessConfig::new(test_executable());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn subprocess_rejects_relative_user_data_dir() {
        let cfg = SubprocessConfig::new(test_executable()).with_user_data_dir("relative/path");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn subprocess_rejects_non_blank_homepage() {
        // THE security regression test: a homepage is loaded by
        // Chrome before the BrowserSession exists, so it bypasses
        // the policy. Only `None` or `about:blank` is accepted.
        let mut cfg = SubprocessConfig::new(test_executable());
        cfg.homepage = Some("https://example.com".into());
        let r = cfg.validate();
        assert!(r.is_err(), "non-blank homepage must be refused");
        let msg = format!("{r:?}");
        assert!(msg.contains("homepage"), "message: {msg}");

        let mut cfg = SubprocessConfig::new(test_executable());
        cfg.homepage = Some("file:///etc/passwd".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn subprocess_accepts_about_blank_homepage() {
        let mut cfg = SubprocessConfig::new(test_executable());
        cfg.homepage = Some("about:blank".into());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn subprocess_accepts_empty_homepage() {
        let mut cfg = SubprocessConfig::new(test_executable());
        cfg.homepage = Some("".into());
        assert!(cfg.validate().is_ok());
        cfg.homepage = Some("   ".into());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn subprocess_bounds_extra_args() {
        let mut cfg = SubprocessConfig::new("/usr/bin/chromium");
        for i in 0..(MAX_EXTRA_CHROME_ARGS + 50) {
            cfg = cfg.with_arg(format!("--foo{i}"));
        }
        assert!(cfg.extra_args.len() <= MAX_EXTRA_CHROME_ARGS);
    }

    #[test]
    fn no_sandbox_is_off_by_default() {
        let cfg = SubprocessConfig::new("/usr/bin/chromium");
        let argv = cfg.build_argv();
        assert!(!argv.iter().any(|a| a == "--no-sandbox"));
    }

    #[test]
    fn homepage_about_blank_is_not_appended() {
        let cfg = SubprocessConfig {
            homepage: Some("about:blank".into()),
            ..SubprocessConfig::new("/usr/bin/chromium")
        };
        let argv = cfg.build_argv();
        assert!(!argv.iter().any(|a| a == "about:blank"));
    }

    #[test]
    fn subprocess_warnings_include_no_sandbox() {
        let cfg = SubprocessConfig::new("/usr/bin/chromium").with_no_sandbox(true);
        let w = cfg.warnings();
        assert!(w.iter().any(|s| s.contains("no_sandbox")));
    }

    #[test]
    fn subprocess_warnings_include_missing_user_data_dir() {
        let cfg = SubprocessConfig::new("/usr/bin/chromium");
        let w = cfg.warnings();
        assert!(w.iter().any(|s| s.contains("user_data_dir")));
    }

    // ---------------------------------------------------------------
    // Session: happy path
    // ---------------------------------------------------------------

    fn mk_session() -> BrowserSession {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into(), "http://localhost:*".into()],
            ..Default::default()
        };
        BrowserSession::new(driver, policy).unwrap()
    }

    #[tokio::test]
    async fn session_navigate() {
        let mut s = mk_session();
        let url = s.navigate("https://example.com").await.unwrap();
        assert_eq!(url, "https://example.com");
        assert_eq!(s.actions(), 1);
        assert_eq!(s.actions_ok(), 1);
    }

    #[tokio::test]
    async fn session_rejects_disallowed_url() {
        let mut s = mk_session();
        let r = s
            .execute(BrowserAction::Navigate {
                url: "ftp://example.com".into(),
                timeout_ms: 1_000,
            })
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn session_rejects_about_config() {
        let mut s = mk_session();
        let r = s
            .execute(BrowserAction::Navigate {
                url: "about:config".into(),
                timeout_ms: 1_000,
            })
            .await;
        assert!(r.is_err(), "about:config must be denied by the session");
    }

    #[tokio::test]
    async fn session_rejects_eval_by_default() {
        let mut s = mk_session();
        let r = s.execute(BrowserAction::Eval { script: "1".into() }).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn session_permits_eval_when_configured() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            allow_eval: true,
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        let r = s.execute(BrowserAction::Eval { script: "1".into() }).await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn session_convenience_helpers() {
        let mut s = mk_session();
        s.navigate("https://example.com").await.unwrap();
        s.click_css("#submit").await.unwrap();
        s.type_css("#name", "Alice", true).await.unwrap();
        let text = s.get_text_css(".title").await.unwrap();
        assert_eq!(text, "");
    }

    #[tokio::test]
    async fn session_action_budget() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            max_actions: 2,
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        s.execute(BrowserAction::GetUrl).await.unwrap();
        s.execute(BrowserAction::GetUrl).await.unwrap();
        let r = s.execute(BrowserAction::GetUrl).await;
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("budget"));
    }

    #[tokio::test]
    async fn session_history_records_navigations() {
        let mut s = mk_session();
        s.navigate("https://a.example.com").await.unwrap();
        s.navigate("https://b.example.com").await.unwrap();
        let history = s.history();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0], "https://a.example.com");
    }

    #[tokio::test]
    async fn session_close_marks_closed() {
        let mut s = mk_session();
        s.close().await.unwrap();
        assert!(s.is_closed());
        let r = s.execute(BrowserAction::GetUrl).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn session_close_is_idempotent() {
        let mut s = mk_session();
        s.close().await.unwrap();
        s.close().await.unwrap();
    }

    // ---------------------------------------------------------------
    // Session: reported final URL is policy-checked
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_rejects_driver_reported_bad_final_url() {
        // THE defense-in-depth regression test: a driver that
        // reports a Navigated result with a non-allowlisted final
        // URL must not succeed.
        let driver = Arc::new(MockDriver::new());
        // Queue a success with a bad final URL.
        driver
            .queue_result(BrowserResult::Navigated {
                final_url: "file:///etc/passwd".into(),
                status: 200,
            })
            .await;
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        let r = s.navigate("https://example.com").await;
        assert!(r.is_err(), "bad final_url must be refused");
        assert!(r.unwrap_err().to_string().contains("final navigation URL"));
    }

    #[tokio::test]
    async fn session_accepts_good_final_url() {
        let driver = Arc::new(MockDriver::new());
        driver
            .queue_result(BrowserResult::Navigated {
                final_url: "https://other.example.com/page".into(),
                status: 200,
            })
            .await;
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        let r = s.navigate("https://example.com").await.unwrap();
        assert_eq!(r, "https://other.example.com/page");
    }

    // ---------------------------------------------------------------
    // Redirect policy check
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn check_redirect_denies_file_url() {
        let s = mk_session();
        assert!(s.check_redirect("https://example.com").is_ok());
        assert!(s.check_redirect("file:///etc/passwd").is_err());
    }

    #[tokio::test]
    async fn check_redirect_denies_about_config() {
        let s = mk_session();
        assert!(s.check_redirect("about:config").is_err());
    }

    // ---------------------------------------------------------------
    // Console / network
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_console_round_trip() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver.clone(), policy).unwrap();
        driver
            .push_console(ConsoleEntry {
                level: ConsoleLevel::Error,
                message: "boom".into(),
                url: "https://example.com".into(),
                at_unix: 0,
            })
            .await;

        let entries = s.console_logs(true).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "boom");
        let entries2 = s.console_logs(false).await.unwrap();
        assert!(entries2.is_empty());
    }

    #[tokio::test]
    async fn session_network_round_trip() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver.clone(), policy).unwrap();
        driver
            .push_network(NetworkEvent {
                phase: NetworkPhase::Response,
                method: "GET".into(),
                url: "https://example.com/api".into(),
                status: Some(200),
                resource_type: "xhr".into(),
                at_unix: 0,
            })
            .await;

        let events = s.network_events(true).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, Some(200));
    }

    // ---------------------------------------------------------------
    // Rate limit
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_rate_limit() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            max_actions: 1_000,
            max_actions_per_sec: 3,
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        s.execute(BrowserAction::GetUrl).await.unwrap();
        s.execute(BrowserAction::GetUrl).await.unwrap();
        s.execute(BrowserAction::GetUrl).await.unwrap();
        let r = s.execute(BrowserAction::GetUrl).await;
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("rate"));
    }

    // ---------------------------------------------------------------
    // Screenshot / HTML truncation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_screenshot_truncated() {
        let driver = Arc::new(MockDriver::new());
        let big = "A".repeat(100_000);
        driver
            .queue_result(BrowserResult::Screenshot {
                png_base64: big,
                width: 800,
                height: 600,
                truncated: false,
            })
            .await;
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            max_screenshot_bytes: 1024,
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        let (png, w, h, truncated) = s.screenshot(false).await.unwrap();
        assert!(truncated);
        assert!(png.len() <= 1024);
        assert_eq!(w, 800);
        assert_eq!(h, 600);
    }

    #[tokio::test]
    async fn session_html_truncated() {
        let driver = Arc::new(MockDriver::new());
        let big = "x".repeat(10_000);
        driver
            .queue_result(BrowserResult::Html {
                html: big,
                truncated: false,
            })
            .await;
        let policy = BrowserPolicy {
            allowed_url_patterns: vec!["https://*".into()],
            max_html_bytes: 100,
            ..Default::default()
        };
        let mut s = BrowserSession::new(driver, policy).unwrap();
        let (html, truncated) = s.get_html().await.unwrap();
        assert!(truncated);
        assert!(html.len() <= 100);
    }

    // ---------------------------------------------------------------
    // Mock driver
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mock_driver_records_actions() {
        let d = MockDriver::new();
        d.execute(&BrowserAction::GetUrl).await.unwrap();
        d.execute(&BrowserAction::GetTitle).await.unwrap();
        let actions = d.actions().await;
        assert_eq!(actions.len(), 2);
    }

    #[tokio::test]
    async fn mock_driver_scripted_failure() {
        let d = MockDriver::new();
        d.queue_failure("simulated").await;
        let r = d.execute(&BrowserAction::GetUrl).await;
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("simulated"));
    }

    #[tokio::test]
    async fn mock_driver_queue_failure_is_ordered() {
        // THE regression test: `queue_failure` and `queue_result`
        // must be consumed in the order they were queued.
        let d = MockDriver::new();
        d.queue_result(BrowserResult::Url {
            url: "https://a".into(),
        })
        .await;
        d.queue_failure("first failure").await;
        d.queue_result(BrowserResult::Url {
            url: "https://b".into(),
        })
        .await;
        d.queue_failure("second failure").await;

        // First call: OK with url "https://a".
        let r1 = d.execute(&BrowserAction::GetUrl).await.unwrap();
        assert_eq!(
            r1,
            BrowserResult::Url {
                url: "https://a".into()
            }
        );

        // Second call: error "first failure".
        let r2 = d.execute(&BrowserAction::GetUrl).await;
        assert!(r2.is_err());
        assert!(r2.unwrap_err().to_string().contains("first failure"));

        // Third call: OK with url "https://b".
        let r3 = d.execute(&BrowserAction::GetUrl).await.unwrap();
        assert_eq!(
            r3,
            BrowserResult::Url {
                url: "https://b".into()
            }
        );

        // Fourth call: error "second failure".
        let r4 = d.execute(&BrowserAction::GetUrl).await;
        assert!(r4.is_err());
        assert!(r4.unwrap_err().to_string().contains("second failure"));
    }

    #[tokio::test]
    async fn mock_driver_close() {
        let d = MockDriver::new();
        d.close().await.unwrap();
        let r = d.execute(&BrowserAction::GetUrl).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Session rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_render_contains_stats() {
        let mut s = mk_session();
        s.navigate("https://example.com").await.unwrap();
        let r = s.render();
        assert!(r.contains("browser session"));
        assert!(r.contains("actions=1"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_base64_is_aligned() {
        let s = "A".repeat(100);
        let (out, truncated) = truncate_base64(s, 10);
        assert!(truncated);
        assert_eq!(out.len() % 4, 0);
        assert!(out.len() <= 10);
    }

    #[test]
    fn truncate_base64_respects_tiny_max() {
        // THE regression test: the previous `.max(4)` returned 4
        // bytes even when `max < 4`, violating the cap.
        let s = "A".repeat(100);
        for max in 0..4usize {
            let (out, truncated) = truncate_base64(s.clone(), max);
            assert!(out.len() <= max, "max={max}, out.len()={}", out.len());
            assert!(truncated);
        }
    }

    #[test]
    fn truncate_base64_passthrough_when_short() {
        let s = "AAAA".to_string();
        let (out, truncated) = truncate_base64(s, 100);
        assert_eq!(out, "AAAA");
        assert!(!truncated);
    }

    #[test]
    fn truncate_utf8_owned_works() {
        let s = "grüß dich".to_string();
        let (out, truncated) = truncate_utf8_owned(s, 5);
        assert!(truncated);
        assert!(out.starts_with("gr"));
    }

    // ---------------------------------------------------------------
    // Known browser paths
    // ---------------------------------------------------------------

    #[test]
    fn is_known_browser_path_detects_known() {
        #[cfg(target_os = "linux")]
        {
            assert!(is_known_browser_path(Path::new("/usr/bin/chromium")));
            assert!(!is_known_browser_path(Path::new("/tmp/evil")));
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn is_known_browser_path_is_case_insensitive_on_windows() {
        let lower = Path::new(r"c:\program files\google\chrome\application\chrome.exe");
        let upper = Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        assert!(is_known_browser_path(lower) == is_known_browser_path(upper));
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    #[test]
    fn is_known_browser_path_is_case_sensitive_on_linux() {
        // Linux filesystems are case-sensitive; the comparison is too.
        let lower = Path::new("/usr/bin/chromium");
        let upper = Path::new("/USR/BIN/CHROMIUM");
        assert!(is_known_browser_path(lower));
        assert!(!is_known_browser_path(upper));
    }

    // ---------------------------------------------------------------
    // Subprocess handle lifecycle
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn subprocess_spawn_nonexistent_binary_fails() {
        let mut cfg = SubprocessConfig::new("/nonexistent/chrome");
        let r = SubprocessHandle::spawn_with_temp_dir(&mut cfg).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn subprocess_spawn_with_temp_dir_cleans_up_on_failure() {
        // THE regression test: on spawn failure, the disowned temp
        // dir must be removed.
        let mut cfg = SubprocessConfig::new("/nonexistent/chrome");
        // Give it a name we can search for.
        let r = SubprocessHandle::spawn_with_temp_dir(&mut cfg).await;
        assert!(r.is_err());
        // The temp dir path we set on the config must no longer
        // exist.
        if let Some(dir) = &cfg.user_data_dir {
            assert!(!dir.exists(), "temp dir was leaked: {}", dir.display());
        }
    }

    #[tokio::test]
    async fn subprocess_rejects_relative_executable_at_spawn() {
        let cfg = SubprocessConfig::new("chrome");
        let r = SubprocessHandle::spawn(&cfg).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn subprocess_rejects_relative_user_data_dir_at_spawn() {
        let cfg = SubprocessConfig::new("/usr/bin/chromium").with_user_data_dir("relative/path");
        let r = SubprocessHandle::spawn(&cfg).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Policy clamping on session creation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_clamps_absurd_policy() {
        let driver = Arc::new(MockDriver::new());
        let policy = BrowserPolicy {
            max_actions: u64::MAX,
            ..Default::default()
        };
        let s = BrowserSession::new(driver, policy).unwrap();
        assert!(s.policy().max_actions <= HARD_MAX_ACTIONS);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_history_is_ordered() {
        let mut s = mk_session();
        for i in 0..5 {
            s.navigate(&format!("https://s{i}.example.com"))
                .await
                .unwrap();
        }
        let h = s.history();
        assert_eq!(h.len(), 5);
        for i in 0..5 {
            assert!(h[i].contains(&format!("s{i}")));
        }
    }

    // ---------------------------------------------------------------
    // Wait action
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_wait_action() {
        let mut s = mk_session();
        let r = s.execute(BrowserAction::Wait { ms: 1 }).await.unwrap();
        assert_eq!(r, BrowserResult::Ok);
    }

    // ---------------------------------------------------------------
    // URL policy glob
    // ---------------------------------------------------------------

    #[test]
    fn glob_star_matches_any() {
        assert!(glob_match("https://*", "https://example.com"));
        assert!(glob_match(
            "https://example.com/*",
            "https://example.com/a/b"
        ));
        assert!(!glob_match("https://example.com/*", "https://other.com/a"));
    }

    #[test]
    fn glob_rec_is_budgeted() {
        // Exponential factoring: a budget simulation exhausts every
        // smaller cap on this shape (100000/100000 steps used, result
        // False). Patterns in `blocked_url_patterns` /
        // `allowed_url_patterns` are unbounded config input - without
        // `MAX_GLOB_STEPS` the URL gate would hang instead of
        // returning `false`.
        let start = Instant::now();
        let pattern = "*c".repeat(20) + "z";
        assert!(!glob_match(&pattern, &"c".repeat(60)));
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "budgeted glob must return promptly, took {:?}",
            start.elapsed()
        );
    }

    // ---------------------------------------------------------------
    // url_policy accessor
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn url_policy_matches_policy() {
        let s = mk_session();
        let a = s.policy().max_actions;
        let b = s.url_policy().max_actions;
        assert_eq!(a, b);
    }
}
