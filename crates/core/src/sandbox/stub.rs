// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Stub sandbox for unsupported platforms. In `strict` mode this refuses
// to start. In `auto` mode it returns an empty report with a warning, so
// the caller still knows no protection is active.
//
// This module exists so the platform dispatch in `sandbox/mod.rs`
// compiles on every target. It does not pretend to sandbox anything.

use anyhow::{anyhow, Result};

use super::{SandboxCapabilities, SandboxConfig, SandboxReport};

pub fn apply(config: &SandboxConfig) -> Result<SandboxReport> {
    let platform = std::env::consts::OS;
    if config.strict {
        return Err(anyhow!(
            "no sandbox implementation for platform '{platform}'; \
             strict mode refuses to run without OS-level protection"
        ));
    }
    let mut r = SandboxReport::empty(platform);
    r.warnings.push(format!(
        "no sandbox implementation for platform '{platform}'; \
         the agent will run without OS-level isolation"
    ));
    // Recorded as not installed so a signed attestation built from
    // this report cannot claim a layer that does not exist here.
    r.record(
        "platform_sandbox",
        false,
        format!("no sandbox implementation for platform '{platform}'"),
    );
    r.full_protection = false;
    Ok(r)
}

pub fn describe() -> SandboxCapabilities {
    SandboxCapabilities {
        platform: std::env::consts::OS,
        supports_filesystem: false,
        supports_network: false,
        supports_memory_limit: false,
        supports_process_limit: false,
        backend: "none",
    }
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn auto_mode_returns_report_with_warning() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path());
        let report = apply(&cfg).unwrap();
        assert!(report.layers.is_empty());
        assert!(!report.warnings.is_empty());
        assert!(!report.full_protection);
    }

    #[test]
    fn strict_mode_refuses() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).strict(true);
        assert!(apply(&cfg).is_err());
    }

    #[test]
    fn describe_reports_no_capabilities() {
        let caps = describe();
        assert!(!caps.supports_filesystem);
        assert!(!caps.supports_network);
        assert_eq!(caps.backend, "none");
    }
}
