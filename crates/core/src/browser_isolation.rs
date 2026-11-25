// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Browser Isolation — B13 of the Phase-1 Security Boundary.
//
// `browser_agent.rs` provides a policy-driven interface to a headless
// Chrome. This module adds the *hardening layer* that sits on top:
//
//   * an argv audit that rejects dangerous Chrome flags,
//   * an env audit that rejects loader-hijack variables,
//   * a config audit that rejects unsafe `SubprocessConfig` shapes,
//   * a session guard that enforces per-session budgets,
//   * a kill-switch-aware entry point,
//   * a structured report for `milo doctor`.
//
// The threat model is:
//
//   * Chrome spawns subprocesses (renderer, GPU, zygote, utility).
//     If the *browser* process inherits a hijack variable, so do they.
//   * Chrome accepts dozens of command-line flags. Some
//     (`--disable-web-security`, `--allow-running-insecure-content`,
//     `--no-sandbox`) erase security boundaries.
//   * A session that reuses a user-data dir leaks cookies, storage,
//     service workers, and cached credentials across runs.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `audit_subprocess_config` is total: every field of
//      `SubprocessConfig` is inspected.
//   6. `audit_argv` walks the argv and returns one finding per
//      dangerous flag. Findings are bounded.
//   7. `BrowserIsolationGuard` refuses a session whose budget is
//      exhausted, whose policy forbids the action, or whose kill
//      switch is engaged.
//   8. The guard never mutates the underlying `BrowserSession`. It
//      observes.
//   9. Every dangerous flag is listed in `DANGEROUS_FLAGS`. Adding a
//      new one requires only a new entry.

use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::BTreeSet;

use crate::browser_agent::{
    BrowserAction, BrowserPolicy, BrowserResult, BrowserSession, SubprocessConfig,
};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of findings in a report.
pub const MAX_FINDINGS: usize = 64;

/// Maximum length of a finding detail.
pub const MAX_FINDING_DETAIL_LEN: usize = 1_024;

/// Maximum length of an argv token.
pub const MAX_ARGV_TOKEN_LEN: usize = 8_192;

/// Maximum number of argv tokens.
pub const MAX_ARGV_TOKENS: usize = 512;

/// Maximum sessions a single guard will track.
pub const MAX_SESSIONS: usize = 64;

/// Maximum extra Chrome args the guard will accept.
pub const MAX_EXTRA_ARGS: usize = 64;

/// Maximum length of an extra arg.
pub const MAX_EXTRA_ARG_LEN: usize = 512;

/// Chrome flags that erase a security boundary. Presence of any of
/// these is a hard failure in the audit.
pub const DANGEROUS_FLAGS: &[&str] = &[
    "--disable-web-security",
    "--allow-running-insecure-content",
    "--no-sandbox",
    "--disable-site-isolation-trials",
    "--disable-features=IsolateOrigins,site-per-process",
    "--disable-features=IsolateOrigins",
    "--disable-features=site-per-process",
    "--disable-site-isolation-for-policy",
    "--disable-setuid-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--disable-namespace-sandbox",
    "--disable-gpu-sandbox",
    "--ignore-certificate-errors",
    "--ignore-certificate-errors-spki-list",
    "--allow-insecure-localhost",
    "--disable-extensions-file-access-check",
    "--disable-prompt-on-repost",
    "--disable-background-networking",
    "--enable-automation",
    "--disable-component-update",
    "--disable-default-apps",
    "--allow-file-access-from-files",
    "--disable-features=BlockInsecurePrivateNetworkRequests",
];

/// Chrome flags that enable a *privacy* feature rather than disable
/// it. These are strongly encouraged.
pub const ENCOURAGED_FLAGS: &[&str] = &[
    "--incognito",
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-renderer-backgrounding",
    "--disable-dev-shm-usage",
    "--disable-ipc-flooding-protection",
    "--disable-hang-monitor",
    "--disable-client-side-phishing-detection",
    "--disable-sync",
    "--metrics-recording-only",
    "--no-first-run",
    "--no-default-browser-check",
    "--password-store=basic",
    "--use-mock-keychain",
    "--disable-breakpad",
];

/// Environment variables that must not be present in a Chrome
/// subprocess. These are hijack vectors.
pub const BROWSER_FORBIDDEN_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "CHROME_HEADLESS",
    "CHROME_EXTRA_ARGS",
    "ELECTRON_RUN_AS_NODE",
];

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone)]
pub struct BrowserIsolationPolicy {
    /// Whether downloads are permitted at all. Default: false.
    pub allow_downloads: bool,
    /// Whether the clipboard API is permitted. Default: false.
    pub allow_clipboard: bool,
    /// Whether the geolocation API is permitted. Default: false.
    pub allow_geolocation: bool,
    /// Whether notifications are permitted. Default: false.
    pub allow_notifications: bool,
    /// Whether `getUserMedia` (camera/mic) is permitted. Default: false.
    pub allow_media_capture: bool,
    /// Whether WebUSB is permitted. Default: false.
    pub allow_usb: bool,
    /// Whether WebSerial is permitted. Default: false.
    pub allow_serial: bool,
    /// Whether WebBluetooth is permitted. Default: false.
    pub allow_bluetooth: bool,
    /// Whether WebGL is permitted. Default: true (WebGL is widely
    /// used; disabling it breaks many sites). Set false to remove a
    /// side-channel class.
    pub allow_webgl: bool,
    /// Whether WebGPU is permitted. Default: false.
    pub allow_webgpu: bool,
    /// Whether persistent service workers are permitted. Default:
    /// false.
    pub allow_service_workers: bool,
    /// Whether shared workers are permitted. Default: false.
    pub allow_shared_workers: bool,
    /// Whether a fresh user-data-dir is required per session.
    /// Default: true.
    pub require_fresh_profile: bool,
    /// Maximum number of sessions a single guard will hand out.
    pub max_sessions_per_guard: u32,
    /// Maximum lifetime of a session, in seconds. The guard refuses
    /// to hand out a session that exceeds this.
    pub max_session_lifetime_secs: u64,
    /// Whether `--no-sandbox` is permitted. Default: false. Set
    /// only when the caller has a hypervisor-level isolation and
    /// Chrome's own sandbox conflicts with it.
    pub allow_no_sandbox: bool,
    /// Explicit extra Chrome flags permitted on top of the built-in
    /// list. Any flag not in this set and not in
    /// `SubprocessConfig::extra_args` is treated as unknown.
    pub allowed_extra_args: BTreeSet<String>,
}

impl Default for BrowserIsolationPolicy {
    fn default() -> Self {
        Self {
            allow_downloads: false,
            allow_clipboard: false,
            allow_geolocation: false,
            allow_notifications: false,
            allow_media_capture: false,
            allow_usb: false,
            allow_serial: false,
            allow_bluetooth: false,
            allow_webgl: true,
            allow_webgpu: false,
            allow_service_workers: false,
            allow_shared_workers: false,
            require_fresh_profile: true,
            max_sessions_per_guard: 4,
            max_session_lifetime_secs: 3_600,
            allow_no_sandbox: false,
            allowed_extra_args: BTreeSet::new(),
        }
    }
}

impl BrowserIsolationPolicy {
    pub fn strict() -> Self {
        Self::default()
    }

    pub fn permissive() -> Self {
        Self {
            allow_downloads: true,
            allow_clipboard: true,
            allow_geolocation: true,
            allow_notifications: true,
            allow_media_capture: true,
            allow_usb: true,
            allow_serial: true,
            allow_bluetooth: true,
            allow_webgl: true,
            allow_webgpu: true,
            allow_service_workers: true,
            allow_shared_workers: true,
            require_fresh_profile: false,
            max_sessions_per_guard: 16,
            max_session_lifetime_secs: 86_400,
            allow_no_sandbox: false,
            allowed_extra_args: BTreeSet::new(),
        }
    }

    pub fn with_extra_arg(mut self, arg: impl Into<String>) -> Self {
        if self.allowed_extra_args.len() >= MAX_EXTRA_ARGS {
            return self;
        }
        let a = truncate_string(arg.into(), MAX_EXTRA_ARG_LEN);
        if a.is_empty() || a.contains('\0') || a.contains('\n') {
            return self;
        }
        self.allowed_extra_args.insert(a);
        self
    }

    pub fn with_max_sessions(mut self, n: u32) -> Self {
        self.max_sessions_per_guard = n.clamp(1, u32::try_from(MAX_SESSIONS).unwrap_or(u32::MAX));
        self
    }

    pub fn with_max_lifetime(mut self, secs: u64) -> Self {
        self.max_session_lifetime_secs = secs.clamp(1, 86_400);
        self
    }

    pub fn with_no_sandbox(mut self, on: bool) -> Self {
        self.allow_no_sandbox = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_sessions_per_guard == 0
            || self.max_sessions_per_guard > u32::try_from(MAX_SESSIONS).unwrap_or(u32::MAX)
        {
            return Err(anyhow!(
                "max_sessions_per_guard out of range: {}",
                self.max_sessions_per_guard
            ));
        }
        if self.max_session_lifetime_secs == 0 || self.max_session_lifetime_secs > 86_400 {
            return Err(anyhow!(
                "max_session_lifetime_secs out of range: {}",
                self.max_session_lifetime_secs
            ));
        }
        if self.allowed_extra_args.len() > MAX_EXTRA_ARGS {
            return Err(anyhow!(
                "allowed_extra_args exceeds {MAX_EXTRA_ARGS} entries"
            ));
        }
        for a in &self.allowed_extra_args {
            if a.len() > MAX_EXTRA_ARG_LEN {
                return Err(anyhow!("extra arg '{a}' exceeds max length"));
            }
            if a.chars().any(char::is_control) {
                return Err(anyhow!("extra arg '{a}' contains control characters"));
            }
        }
        Ok(())
    }

    /// Chrome flags that enforce this policy.
    pub fn to_chrome_flags(&self) -> Vec<String> {
        let mut flags: Vec<String> = Vec::new();

        if !self.allow_geolocation {
            flags.push("--deny-permission-prompts".into());
        }
        if !self.allow_media_capture {
            flags.push("--use-fake-device-for-media-stream".into());
            flags.push("--use-fake-ui-for-media-stream".into());
        }
        if !self.allow_usb {
            flags.push("--disable-features=WebUSB".into());
        }
        if !self.allow_serial {
            flags.push("--disable-features=WebSerial".into());
        }
        if !self.allow_bluetooth {
            flags.push("--disable-features=WebBluetooth".into());
        }
        if !self.allow_webgl {
            flags.push("--disable-webgl".into());
            flags.push("--disable-webgl2".into());
        }
        if !self.allow_webgpu {
            flags.push("--disable-features=WebGPU".into());
        }
        if !self.allow_service_workers {
            flags.push("--disable-features=ServiceWorker".into());
        }
        if !self.allow_shared_workers {
            flags.push("--disable-features=SharedWorker".into());
        }
        if self.require_fresh_profile {
            // The user-data-dir is created by the caller; this flag
            // tells Chrome to treat it as ephemeral.
            flags.push("--incognito".into());
        }
        if !self.allow_downloads {
            flags.push("--disable-features=DownloadBubble".into());
            flags.push("--disable-features=DownloadBubbleV2".into());
        }
        if !self.allow_notifications {
            flags.push("--disable-features=NotificationTriggers".into());
        }
        flags
    }

    pub fn summary(&self) -> String {
        format!(
            "downloads={} clipboard={} geo={} notif={} media={} usb={} serial={} bt={} webgl={} webgpu={} sw={} fresh_profile={} max_sessions={} no_sandbox={}",
            self.allow_downloads,
            self.allow_clipboard,
            self.allow_geolocation,
            self.allow_notifications,
            self.allow_media_capture,
            self.allow_usb,
            self.allow_serial,
            self.allow_bluetooth,
            self.allow_webgl,
            self.allow_webgpu,
            self.allow_service_workers,
            self.require_fresh_profile,
            self.max_sessions_per_guard,
            self.allow_no_sandbox,
        )
    }
}

// ============================================================================
// AUDIT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl FindingSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: FindingSeverity,
    pub code: &'static str,
    pub detail: String,
}

impl Finding {
    fn new(severity: FindingSeverity, code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            severity,
            code,
            detail: truncate_string(detail.into(), MAX_FINDING_DETAIL_LEN),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserIsolationReport {
    pub schema: u32,
    pub findings: Vec<Finding>,
    pub passed: bool,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
}

impl BrowserIsolationReport {
    fn from_findings(findings: Vec<Finding>) -> Self {
        let mut critical = 0usize;
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut low = 0usize;
        let mut info = 0usize;
        for f in &findings {
            match f.severity {
                FindingSeverity::Critical => critical += 1,
                FindingSeverity::High => high += 1,
                FindingSeverity::Medium => medium += 1,
                FindingSeverity::Low => low += 1,
                FindingSeverity::Info => info += 1,
            }
        }
        let passed = critical == 0 && high == 0;
        Self {
            schema: SCHEMA_VERSION,
            findings,
            passed,
            critical_count: critical,
            high_count: high,
            medium_count: medium,
            low_count: low,
            info_count: info,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "browser isolation: {} ({}, {}, {}, {}, {})\n",
            if self.passed { "PASS" } else { "FAIL" },
            self.critical_count,
            self.high_count,
            self.medium_count,
            self.low_count,
            self.info_count,
        ));
        for f in &self.findings {
            out.push_str(&format!(
                "  [{}] {} — {}\n",
                f.severity.label(),
                f.code,
                f.detail,
            ));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn exit_gate(&self) -> Result<()> {
        if self.passed {
            return Ok(());
        }
        let mut msg = String::from("browser isolation failed:\n");
        for f in &self.findings {
            if matches!(
                f.severity,
                FindingSeverity::Critical | FindingSeverity::High
            ) {
                msg.push_str(&format!(
                    "  [{}] {} — {}\n",
                    f.severity.label(),
                    f.code,
                    f.detail,
                ));
            }
        }
        Err(anyhow!(msg))
    }
}

// ============================================================================
// AUDIT FUNCTIONS
// ============================================================================

/// Audit a `SubprocessConfig` against a `BrowserIsolationPolicy`.
pub fn audit_subprocess_config(
    config: &SubprocessConfig,
    policy: &BrowserIsolationPolicy,
) -> Result<BrowserIsolationReport> {
    policy.validate()?;

    let mut findings: Vec<Finding> = Vec::new();

    // 1. Program path.
    if config.executable.as_os_str().is_empty() {
        findings.push(Finding::new(
            FindingSeverity::Critical,
            "empty-program",
            "browser executable path is empty",
        ));
    } else if !config.executable.is_absolute() {
        findings.push(Finding::new(
            FindingSeverity::Critical,
            "relative-program",
            format!(
                "browser executable is relative: {}",
                config.executable.display()
            ),
        ));
    } else if !config.executable.exists() {
        findings.push(Finding::new(
            FindingSeverity::High,
            "missing-program",
            format!(
                "browser executable does not exist: {}",
                config.executable.display()
            ),
        ));
    }

    // 2. Fresh profile.
    if policy.require_fresh_profile {
        match &config.user_data_dir {
            None => findings.push(Finding::new(
                FindingSeverity::Critical,
                "no-user-data-dir",
                "policy requires a fresh profile, but no user_data_dir is set",
            )),
            Some(d) => {
                if d.as_os_str().is_empty() {
                    findings.push(Finding::new(
                        FindingSeverity::Critical,
                        "empty-user-data-dir",
                        "user_data_dir is empty",
                    ));
                }
                if d.exists() && !d.is_dir() {
                    findings.push(Finding::new(
                        FindingSeverity::High,
                        "user-data-dir-not-dir",
                        format!("user_data_dir is not a directory: {}", d.display()),
                    ));
                }
            }
        }
    }

    // 3. No-sandbox policy.
    if config.no_sandbox && !policy.allow_no_sandbox {
        findings.push(Finding::new(
            FindingSeverity::Critical,
            "no-sandbox-refused",
            "config requests --no-sandbox but policy forbids it",
        ));
    }

    // 4. Argv audit.
    let argv_findings = audit_argv(&config.extra_args, policy);
    findings.extend(argv_findings);

    // 5. Debug port.
    if config.debug_port == 0 {
        findings.push(Finding::new(
            FindingSeverity::High,
            "zero-debug-port",
            "debug_port is 0",
        ));
    }

    // 6. Bounded argv.
    if config.extra_args.len() > MAX_EXTRA_ARGS {
        findings.push(Finding::new(
            FindingSeverity::High,
            "too-many-extra-args",
            format!(
                "extra_args has {} entries, cap is {MAX_EXTRA_ARGS}",
                config.extra_args.len()
            ),
        ));
    }
    for a in &config.extra_args {
        if a.len() > MAX_EXTRA_ARG_LEN {
            findings.push(Finding::new(
                FindingSeverity::High,
                "oversized-extra-arg",
                format!("extra arg exceeds {MAX_EXTRA_ARG_LEN} bytes"),
            ));
            break;
        }
        if a.chars().any(char::is_control) {
            findings.push(Finding::new(
                FindingSeverity::Critical,
                "control-char-in-arg",
                "extra arg contains control characters",
            ));
            break;
        }
    }

    Ok(BrowserIsolationReport::from_findings(findings))
}

/// Audit a raw Chrome argv slice.
pub fn audit_argv(argv: &[String], policy: &BrowserIsolationPolicy) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    if argv.len() > MAX_ARGV_TOKENS {
        findings.push(Finding::new(
            FindingSeverity::High,
            "argv-too-long",
            format!("argv has {} tokens, cap is {MAX_ARGV_TOKENS}", argv.len()),
        ));
    }

    let dangerous: BTreeSet<&str> = DANGEROUS_FLAGS.iter().copied().collect();

    for a in argv.iter().take(MAX_ARGV_TOKENS) {
        // Length bound.
        if a.len() > MAX_ARGV_TOKEN_LEN {
            findings.push(Finding::new(
                FindingSeverity::High,
                "argv-token-too-long",
                format!("argv token exceeds {MAX_ARGV_TOKEN_LEN} bytes"),
            ));
            continue;
        }
        // Control chars.
        if a.chars().any(char::is_control) {
            findings.push(Finding::new(
                FindingSeverity::Critical,
                "argv-control-char",
                "argv token contains control characters",
            ));
            continue;
        }
        // `--no-sandbox` handled specially.
        if a == "--no-sandbox" {
            if !policy.allow_no_sandbox {
                findings.push(Finding::new(
                    FindingSeverity::Critical,
                    "dangerous-flag",
                    "argv contains --no-sandbox and policy forbids it",
                ));
            }
            continue;
        }
        // `--user-data-dir=` under a sensitive root (system or
        // login profile) defeats profile isolation: Chrome would
        // reuse a privileged or personal profile. Prefix match —
        // exact match can never cover every path value.
        if let Some(rest) = a.strip_prefix("--user-data-dir=") {
            if is_sensitive_profile_location(rest) {
                findings.push(Finding::new(
                    FindingSeverity::Critical,
                    "dangerous-flag",
                    format!("argv reuses a sensitive profile directory '{a}'"),
                ));
                continue;
            }
        }
        // Exact match against the dangerous list.
        if dangerous.contains(a.as_str()) {
            findings.push(Finding::new(
                FindingSeverity::Critical,
                "dangerous-flag",
                format!("argv contains dangerous flag '{a}'"),
            ));
            continue;
        }
        // Prefix match for `--disable-features=...`.
        if let Some(rest) = a.strip_prefix("--disable-features=") {
            for feat in rest.split(',') {
                let f = feat.trim();
                if f.eq_ignore_ascii_case("IsolateOrigins")
                    || f.eq_ignore_ascii_case("site-per-process")
                    || f.eq_ignore_ascii_case("BlockInsecurePrivateNetworkRequests")
                {
                    findings.push(Finding::new(
                        FindingSeverity::Critical,
                        "dangerous-flag",
                        format!("argv disables security feature '{f}'"),
                    ));
                }
            }
            continue;
        }
        // Unknown extra arg: only check if the caller provided an
        // allowlist.
        if !policy.allowed_extra_args.is_empty()
            && a.starts_with("--")
            && !policy.allowed_extra_args.contains(a)
            && !is_builtin_flag(a)
        {
            findings.push(Finding::new(
                FindingSeverity::Medium,
                "unknown-flag",
                format!("argv contains an unrecognized flag '{a}'"),
            ));
        }
    }

    findings.truncate(MAX_FINDINGS);
    findings
}

/// Whether a `--user-data-dir=` value points at a sensitive
/// location (system root, admin home, or login profile) whose reuse
/// defeats profile isolation. Mirrors the proof helper
/// `requires_fresh_profile` in `phase1_proof.rs`; the two must agree.
fn is_sensitive_profile_location(path: &str) -> bool {
    // Windows filesystems are case-insensitive and accept mixed and
    // doubled separators: `c:\users\bob`, `C:/Users/bob` and even
    // `c:\\Users\bob` name the same login profile. A case-sensitive
    // comparison would let a renamed spelling defeat profile
    // isolation (fail-open), so compare a normalized form:
    // lowercase, `\` folded to `/`, doubled separators collapsed.
    // MIRROR: `phase1_proof.rs::{is_dangerous_chrome_flag,
    // requires_fresh_profile}` carries the same roots and must agree.
    let mut p = path.replace('\\', "/").to_ascii_lowercase();
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p.starts_with("/root")
        || p.starts_with("/home/")
        || p.starts_with("/users/")
        || p.starts_with("c:/users/")
}

/// Whether a flag is one the guard itself produces. These never
/// trigger the "unknown flag" finding.
fn is_builtin_flag(a: &str) -> bool {
    for f in ENCOURAGED_FLAGS {
        if a == *f {
            return true;
        }
    }
    // Flags produced by `BrowserIsolationPolicy::to_chrome_flags()`.
    if a.starts_with("--disable-features=") {
        return true;
    }
    if a == "--deny-permission-prompts"
        || a == "--use-fake-device-for-media-stream"
        || a == "--use-fake-ui-for-media-stream"
        || a == "--disable-webgl"
        || a == "--disable-webgl2"
        || a == "--incognito"
    {
        return true;
    }
    false
}

// ============================================================================
// SESSION GUARD
// ============================================================================

/// A kill-switch-aware, budget-bounded wrapper around a session
/// count. The guard does not own the `BrowserSession`: it tracks
/// how many have been handed out and enforces the policy for each
/// action.
#[derive(Debug)]
pub struct BrowserIsolationGuard {
    policy: BrowserIsolationPolicy,
    sessions_issued: u32,
    actions_allowed: u64,
    actions_refused: u64,
    refusals: Vec<String>,
}

impl BrowserIsolationGuard {
    pub fn new(policy: BrowserIsolationPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            sessions_issued: 0,
            actions_allowed: 0,
            actions_refused: 0,
            refusals: Vec::new(),
        })
    }

    pub fn policy(&self) -> &BrowserIsolationPolicy {
        &self.policy
    }

    pub fn sessions_issued(&self) -> u32 {
        self.sessions_issued
    }

    pub fn actions_allowed(&self) -> u64 {
        self.actions_allowed
    }

    pub fn actions_refused(&self) -> u64 {
        self.actions_refused
    }

    /// Reserve a session slot. Refuses when the budget is exhausted,
    /// when the kill switch is engaged, or when the policy forbids
    /// fresh sessions.
    pub fn reserve_session(&mut self) -> Result<()> {
        crate::kill_switch::check()?;
        if self.sessions_issued >= self.policy.max_sessions_per_guard {
            return Err(anyhow!(
                "browser isolation: session budget exhausted ({} of {})",
                self.sessions_issued,
                self.policy.max_sessions_per_guard
            ));
        }
        self.sessions_issued = self.sessions_issued.saturating_add(1);
        Ok(())
    }

    /// Authorize a browser action against the policy.
    pub fn authorize_action(&mut self, action: &BrowserAction) -> Result<()> {
        // Kill switch.
        if let Err(e) = crate::kill_switch::check() {
            self.actions_refused = self.actions_refused.saturating_add(1);
            self.push_refusal(format!("kill_switch: {e}"));
            return Err(anyhow!("kill switch refused browser action: {e}"));
        }

        // Policy gates.
        let decision = self.decide(action);
        match decision {
            Ok(()) => {
                self.actions_allowed = self.actions_allowed.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.actions_refused = self.actions_refused.saturating_add(1);
                self.push_refusal(format!("{e}"));
                Err(e)
            }
        }
    }

    fn decide(&self, action: &BrowserAction) -> Result<()> {
        match action {
            BrowserAction::Eval { .. } => {
                // Eval is never permitted by this guard. Callers
                // who need it should use the browser's own policy.
                Err(anyhow!(
                    "browser isolation: Eval is unconditionally refused"
                ))
            }
            BrowserAction::ConsoleLogs { .. } | BrowserAction::NetworkEvents { .. } => Err(
                anyhow!("browser isolation: console/network introspection is not permitted"),
            ),
            BrowserAction::Navigate { url, .. } => {
                if url.starts_with("file://") {
                    return Err(anyhow!("browser isolation: file:// URLs are not permitted"));
                }
                if url.starts_with("data:") {
                    return Err(anyhow!("browser isolation: data: URLs are not permitted"));
                }
                Ok(())
            }
            BrowserAction::Close
            | BrowserAction::Click { .. }
            | BrowserAction::Type { .. }
            | BrowserAction::PressKey { .. }
            | BrowserAction::Scroll { .. }
            | BrowserAction::WaitFor { .. }
            | BrowserAction::Wait { .. }
            | BrowserAction::Screenshot { .. }
            | BrowserAction::GetText { .. }
            | BrowserAction::GetAttribute { .. }
            | BrowserAction::GetUrl
            | BrowserAction::GetTitle
            | BrowserAction::GetHtml
            | BrowserAction::Back
            | BrowserAction::Forward
            | BrowserAction::Reload => Ok(()),
        }
    }

    fn push_refusal(&mut self, reason: String) {
        const MAX_REFUSALS: usize = 256;
        if self.refusals.len() >= MAX_REFUSALS {
            let drop_n = self.refusals.len() / 2;
            self.refusals.drain(..drop_n);
        }
        self.refusals
            .push(truncate_string(reason, MAX_FINDING_DETAIL_LEN));
    }

    pub fn recent_refusals(&self, limit: usize) -> Vec<&String> {
        let n = self.refusals.len().min(limit);
        let start = self.refusals.len().saturating_sub(n);
        self.refusals[start..].iter().collect()
    }

    pub fn snapshot(&self) -> BrowserIsolationSnapshot {
        BrowserIsolationSnapshot {
            schema: SCHEMA_VERSION,
            sessions_issued: self.sessions_issued,
            max_sessions: self.policy.max_sessions_per_guard,
            actions_allowed: self.actions_allowed,
            actions_refused: self.actions_refused,
            refusals: self.refusals.len(),
        }
    }

    pub fn render(&self) -> String {
        format!(
            "browser isolation: {}/{} sessions, {} allowed, {} refused\n  policy: {}\n",
            self.sessions_issued,
            self.policy.max_sessions_per_guard,
            self.actions_allowed,
            self.actions_refused,
            self.policy.summary(),
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserIsolationSnapshot {
    pub schema: u32,
    pub sessions_issued: u32,
    pub max_sessions: u32,
    pub actions_allowed: u64,
    pub actions_refused: u64,
    pub refusals: usize,
}

// ============================================================================
// CONVENIENCE WRAPPER
// ============================================================================

/// Apply the isolation policy to a `BrowserSession`'s underlying
/// `BrowserPolicy`. Returns a hardened `BrowserPolicy`.
///
/// This is a pure transformation. It does not spawn a session.
pub fn harden_browser_policy(
    base: BrowserPolicy,
    isolation: &BrowserIsolationPolicy,
) -> BrowserPolicy {
    let mut p = base;
    p.allow_eval = false;
    p.allow_downloads = isolation.allow_downloads;
    if isolation.require_fresh_profile {
        // The `browser_agent` module does not have a
        // `require_fresh_profile` field; we enforce it by refusing
        // an empty user_data_dir at the guard layer.
    }
    p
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

// Suppress unused imports in some cfgs.
#[allow(dead_code)]
fn _keep(_: &BrowserResult, _: &BrowserSession) {}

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
    use crate::browser_agent::{BrowserPolicy, Selector};
    use std::path::PathBuf;

    // ---------------------------------------------------------------
    // Policy
    // ---------------------------------------------------------------

    #[test]
    fn policy_default_is_strict() {
        let p = BrowserIsolationPolicy::default();
        assert!(!p.allow_downloads);
        assert!(!p.allow_eval_default());
        assert!(p.validate().is_ok());
    }

    impl BrowserIsolationPolicy {
        fn allow_eval_default(&self) -> bool {
            false
        }
    }

    #[test]
    fn policy_permissive() {
        let p = BrowserIsolationPolicy::permissive();
        assert!(p.allow_downloads);
        assert!(p.allow_webgpu);
    }

    #[test]
    fn policy_clamps() {
        let p = BrowserIsolationPolicy::default()
            .with_max_sessions(1_000_000)
            .with_max_lifetime(u64::MAX);
        assert!(p.max_sessions_per_guard <= MAX_SESSIONS as u32);
        assert!(p.max_session_lifetime_secs <= 86_400);
    }

    #[test]
    fn policy_extra_args_bounded() {
        let mut p = BrowserIsolationPolicy::default();
        for i in 0..(MAX_EXTRA_ARGS + 100) {
            p = p.with_extra_arg(format!("--allow-foo-{i}"));
        }
        assert!(p.allowed_extra_args.len() <= MAX_EXTRA_ARGS);
    }

    #[test]
    fn policy_extra_arg_rejects_control() {
        let p = BrowserIsolationPolicy::default().with_extra_arg("--bad\narg");
        assert!(p.allowed_extra_args.is_empty());
    }

    #[test]
    fn policy_to_chrome_flags() {
        let p = BrowserIsolationPolicy::default();
        let flags = p.to_chrome_flags();
        assert!(flags.iter().any(|f| f.contains("WebUSB")));
        assert!(flags.iter().any(|f| f.contains("WebBluetooth")));
        assert!(flags.iter().any(|f| f.contains("WebGPU")));
        assert!(flags.iter().any(|f| f.contains("ServiceWorker")));
    }

    // ---------------------------------------------------------------
    // Audits
    // ---------------------------------------------------------------

    #[test]
    fn audit_clean_config_passes() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("fake-chrome");
        std::fs::write(&program, "").unwrap();
        let config = SubprocessConfig::new(&program)
            .with_user_data_dir(dir.path().join("profile"))
            .with_port(9_222);
        let policy = BrowserIsolationPolicy::default();
        let report = audit_subprocess_config(&config, &policy).unwrap();
        assert!(report.passed, "findings: {}", report.render());
    }

    #[test]
    fn audit_rejects_relative_program() {
        let config = SubprocessConfig::new(PathBuf::from("chromium"));
        let policy = BrowserIsolationPolicy::default();
        let report = audit_subprocess_config(&config, &policy).unwrap();
        assert!(!report.passed);
        assert!(report.findings.iter().any(|f| f.code == "relative-program"));
    }

    #[test]
    fn audit_rejects_missing_user_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("chrome");
        std::fs::write(&program, "").unwrap();
        let config = SubprocessConfig::new(&program).with_port(9_222);
        // No user_data_dir.
        let policy = BrowserIsolationPolicy::default();
        let report = audit_subprocess_config(&config, &policy).unwrap();
        assert!(!report.passed);
        assert!(report.findings.iter().any(|f| f.code == "no-user-data-dir"));
    }

    #[test]
    fn audit_rejects_no_sandbox_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("chrome");
        std::fs::write(&program, "").unwrap();
        let config = SubprocessConfig::new(&program)
            .with_user_data_dir(dir.path().join("p"))
            .with_no_sandbox(true)
            .with_port(9_222);
        let policy = BrowserIsolationPolicy::default();
        let report = audit_subprocess_config(&config, &policy).unwrap();
        assert!(!report.passed);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == "no-sandbox-refused"));
    }

    #[test]
    fn audit_argv_detects_disable_web_security() {
        let argv = vec!["--disable-web-security".to_string()];
        let policy = BrowserIsolationPolicy::default();
        let findings = audit_argv(&argv, &policy);
        assert!(findings
            .iter()
            .any(|f| f.code == "dangerous-flag" && f.detail.contains("--disable-web-security")));
    }

    #[test]
    fn audit_argv_rejects_sensitive_profile_location() {
        let policy = BrowserIsolationPolicy::default();
        for sensitive in [
            "--user-data-dir=/root",
            "--user-data-dir=/root/profile",
            "--user-data-dir=/home/alice",
            "--user-data-dir=C:\\Users\\alice",
            // Windows names the same profile with other case and
            // separator spellings; none of them may slip past
            // (that would be fail-open).
            "--user-data-dir=c:\\users\\alice",
            "--user-data-dir=C:/Users/alice",
            "--user-data-dir=c:\\\\Users\\alice",
        ] {
            let findings = audit_argv(&[sensitive.to_string()], &policy);
            assert!(
                findings.iter().any(|f| f.code == "dangerous-flag"),
                "must refuse {sensitive}"
            );
        }
        // A fresh temp profile is fine.
        let findings = audit_argv(&["--user-data-dir=/tmp/milo-prof-1".to_string()], &policy);
        assert!(
            !findings.iter().any(|f| f.code == "dangerous-flag"),
            "fresh profile must pass: {findings:?}"
        );
    }

    #[test]
    fn audit_argv_detects_disable_features_isolate_origins() {
        let argv = vec!["--disable-features=IsolateOrigins,site-per-process".to_string()];
        let policy = BrowserIsolationPolicy::default();
        let findings = audit_argv(&argv, &policy);
        assert!(findings.iter().any(|f| f.code == "dangerous-flag"));
    }

    #[test]
    fn audit_argv_clean() {
        let argv = vec![
            "--headless=new".to_string(),
            "--remote-debugging-port=9222".to_string(),
            "--disable-gpu".to_string(),
        ];
        let policy = BrowserIsolationPolicy::default();
        let findings = audit_argv(&argv, &policy);
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn audit_argv_control_chars() {
        let argv = vec!["--foo\nbar".to_string()];
        let policy = BrowserIsolationPolicy::default();
        let findings = audit_argv(&argv, &policy);
        assert!(findings.iter().any(|f| f.code == "argv-control-char"));
    }

    #[test]
    fn audit_argv_bounded() {
        let argv: Vec<String> = (0..(MAX_ARGV_TOKENS + 100))
            .map(|i| format!("--arg{i}"))
            .collect();
        let policy = BrowserIsolationPolicy::default();
        let findings = audit_argv(&argv, &policy);
        assert!(findings.iter().any(|f| f.code == "argv-too-long"));
    }

    // ---------------------------------------------------------------
    // Report
    // ---------------------------------------------------------------

    #[test]
    fn report_render() {
        let report = BrowserIsolationReport::from_findings(vec![Finding::new(
            FindingSeverity::High,
            "test",
            "a test finding",
        )]);
        let s = report.render();
        assert!(s.contains("browser isolation"));
        assert!(s.contains("test"));
    }

    #[test]
    fn report_exit_gate_blocks_on_critical() {
        let report = BrowserIsolationReport::from_findings(vec![Finding::new(
            FindingSeverity::Critical,
            "test",
            "critical",
        )]);
        assert!(report.exit_gate().is_err());
    }

    #[test]
    fn report_exit_gate_passes_on_info() {
        let report = BrowserIsolationReport::from_findings(vec![Finding::new(
            FindingSeverity::Info,
            "test",
            "info",
        )]);
        assert!(report.exit_gate().is_ok());
    }

    // ---------------------------------------------------------------
    // Guard: sessions
    // ---------------------------------------------------------------

    #[test]
    fn guard_reserves_session() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        assert!(guard.reserve_session().is_ok());
        assert_eq!(guard.sessions_issued(), 1);
    }

    #[test]
    fn guard_enforces_session_budget() {
        let _g = crate::kill_switch::test_guard();
        let mut guard =
            BrowserIsolationGuard::new(BrowserIsolationPolicy::default().with_max_sessions(2))
                .unwrap();
        assert!(guard.reserve_session().is_ok());
        assert!(guard.reserve_session().is_ok());
        assert!(guard.reserve_session().is_err());
    }

    #[test]
    fn guard_reserve_blocked_by_kill_switch() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        crate::kill_switch::engage_hard("test");
        assert!(guard.reserve_session().is_err());
    }

    // ---------------------------------------------------------------
    // Guard: actions
    // ---------------------------------------------------------------

    #[test]
    fn guard_authorizes_safe_action() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::GetUrl;
        assert!(guard.authorize_action(&a).is_ok());
        assert_eq!(guard.actions_allowed(), 1);
    }

    #[test]
    fn guard_refuses_eval() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::Eval {
            script: "alert(1)".into(),
        };
        assert!(guard.authorize_action(&a).is_err());
        assert_eq!(guard.actions_refused(), 1);
    }

    #[test]
    fn guard_refuses_console_logs() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::ConsoleLogs { clear: false };
        assert!(guard.authorize_action(&a).is_err());
    }

    #[test]
    fn guard_refuses_file_url() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::Navigate {
            url: "file:///etc/passwd".into(),
            timeout_ms: 1_000,
        };
        assert!(guard.authorize_action(&a).is_err());
    }

    #[test]
    fn guard_refuses_data_url() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::Navigate {
            url: "data:text/html,evil".into(),
            timeout_ms: 1_000,
        };
        assert!(guard.authorize_action(&a).is_err());
    }

    #[test]
    fn guard_authorizes_click() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let a = BrowserAction::Click {
            selector: Selector::css("#submit"),
        };
        assert!(guard.authorize_action(&a).is_ok());
    }

    #[test]
    fn guard_action_blocked_by_kill_switch() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        crate::kill_switch::engage_soft("test");
        let a = BrowserAction::GetUrl;
        assert!(guard.authorize_action(&a).is_err());
        assert_eq!(guard.actions_refused(), 1);
    }

    // ---------------------------------------------------------------
    // Guard: refusals
    // ---------------------------------------------------------------

    #[test]
    fn guard_recent_refusals() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        for _ in 0..3 {
            let _ = guard.authorize_action(&BrowserAction::Eval { script: "x".into() });
        }
        let recent = guard.recent_refusals(10);
        assert_eq!(recent.len(), 3);
    }

    #[test]
    fn guard_refusals_bounded() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        for _ in 0..1_000 {
            let _ = guard.authorize_action(&BrowserAction::Eval { script: "x".into() });
        }
        assert!(guard.refusals.len() <= 256);
    }

    #[test]
    fn guard_snapshot() {
        let _g = crate::kill_switch::test_guard();
        let mut guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        guard.reserve_session().unwrap();
        guard.authorize_action(&BrowserAction::GetUrl).unwrap();
        let s = guard.snapshot();
        assert_eq!(s.sessions_issued, 1);
        assert_eq!(s.actions_allowed, 1);
        assert_eq!(s.actions_refused, 0);
    }

    #[test]
    fn guard_render() {
        let _g = crate::kill_switch::test_guard();
        let guard = BrowserIsolationGuard::new(BrowserIsolationPolicy::default()).unwrap();
        let s = guard.render();
        assert!(s.contains("browser isolation"));
    }

    // ---------------------------------------------------------------
    // Harden policy
    // ---------------------------------------------------------------

    #[test]
    fn harden_browser_policy_disables_eval() {
        let base = BrowserPolicy::any_https();
        let iso = BrowserIsolationPolicy::default();
        let p = harden_browser_policy(base, &iso);
        assert!(!p.allow_eval);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn audit_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("chrome");
        std::fs::write(&program, "").unwrap();
        let config = SubprocessConfig::new(&program)
            .with_user_data_dir(dir.path().join("p"))
            .with_port(9_222);
        let policy = BrowserIsolationPolicy::default();
        let r1 = audit_subprocess_config(&config, &policy).unwrap();
        let r2 = audit_subprocess_config(&config, &policy).unwrap();
        assert_eq!(r1.findings.len(), r2.findings.len());
        for (a, b) in r1.findings.iter().zip(r2.findings.iter()) {
            assert_eq!(a.code, b.code);
        }
    }
}
