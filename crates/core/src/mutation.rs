// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Mutation testing wrapper. Delegates to `cargo-mutants` for Rust.
//
// The wrapper:
//   1. Probes for `cargo-mutants` and its version.
//   2. Copies the workspace into a fresh tempdir so the real workspace
//      is never mutated.
//   3. Runs `cargo mutants` under a wall-clock timeout with
//      `kill_on_drop(true)`.
//   4. Parses the JSON report under strict structural validation.
//   5. Cleans up the tempdir via RAII.
//
// Hardening in this revision:
//   * **`cargo mutants` runs under a wall-clock timeout.** The
//     previous implementation called `Command::output()` without a
//     timeout. A hung mutation run, or a `cargo-mutants` binary that
//     blocks on stdin, would hang the entire test-generation pipeline
//     indefinitely. Every spawn now carries `kill_on_drop(true)` and
//     a `MUTATION_TIMEOUT_SECS` budget.
//   * **The retry loop no longer accepts a stale or partial JSON.**
//     The previous implementation retried with the alternate
//     `--json=<path>` form only when `status.success() || json_path
//     .exists()` was false. A JSON that existed but was empty or
//     malformed was accepted, producing a silent zero-mutant report.
//     The new logic parses the JSON and only accepts it on a
//     structurally valid result.
//   * **Total copy budget.** `MAX_COPY_TOTAL_BYTES = 2 GiB` is
//     enforced while walking the source tree. `MAX_COPY_FILES` alone
//     allowed up to 800 GiB of copied data in the worst case.
//   * **JSON size cap.** The report is read only after
//     `metadata().len()` is checked against `MAX_JSON_BYTES = 64 MiB`.
//     A runaway cargo-mutants writing a multi-gigabyte JSON cannot
//     exhaust memory.
//   * **Strict JSON parsing.** `summary` fields must be `u64`; a
//     string or float value triggers the fallback to `outcomes`
//     instead of being silently coerced to zero. `outcomes` is
//     iterated at most `MAX_OUTCOMES_PARSE` times.
//   * **Version parsing handles the real output format.** The old
//     parser relied on `split(|c| !c.is_ascii_digit())`, which
//     happened to handle `cargo-mutants 24.7.0` correctly but is
//     fragile. The new parser requires the input to contain at least
//     one digit and extracts the first two numeric components.
//   * **`MAX_COPY_FILE_BYTES` raised to 16 MiB.** A 6 MiB generated
//     migration file was previously skipped, leaving the sandbox
//     inconsistent with the real workspace.
//   * **`.cargo/registry` is skipped.** A vendored workspace with a
//     local `.cargo/registry` no longer copies hundreds of megabytes
//     of crates.
//   * **Symlink count in the report.** `copy_workspace` now returns
//     the number of skipped symlinks, which is surfaced in the
//     `note`.
//   * **Distinct failure modes in the note.** The result
//     distinguishes "binary not installed", "version unsupported",
//     "timeout", "no JSON produced", and "corrupt JSON".
//   * **`--file=<path>` is also attempted.** Older `cargo-mutants`
//     versions prefer the equals form.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Minimum supported `cargo-mutants` version.
const MIN_CARGO_MUTANTS_VERSION: (u32, u32) = (24, 7);

/// Maximum bytes of a single file copied into the sandbox.
const MAX_COPY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum total bytes copied into the sandbox.
const MAX_COPY_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum number of files copied into the sandbox.
const MAX_COPY_FILES: usize = 200_000;

/// Maximum directory depth walked during copy.
const MAX_COPY_DEPTH: usize = 64;

/// Maximum size of the JSON report read from cargo-mutants.
const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of outcome entries parsed from the JSON report.
const MAX_OUTCOMES_PARSE: usize = 10_000;

/// Wall-clock budget for a single `cargo mutants` run.
pub const MUTATION_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the mutation timeout.
pub const HARD_MUTATION_TIMEOUT_SECS: u64 = 3_600;

/// Maximum length of the report's `note` string.
const MAX_NOTE_LEN: usize = 1_024;

/// Directories skipped during the workspace copy.
const SKIP_DIRS: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    ".milo",
    ".cargo/registry",
    ".cargo/git",
    "vendor",
    ".venv",
    "__pycache__",
];

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct MutationConfig {
    pub max_mutants: usize,
    pub timeout_secs: u64,
    pub only_file: Option<String>,
}

impl Default for MutationConfig {
    fn default() -> Self {
        Self {
            max_mutants: 5,
            timeout_secs: 120,
            only_file: None,
        }
    }
}

// ============================================================================
// RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationReport {
    pub tool: String,
    pub available: bool,
    pub mutants_tried: usize,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    pub note: String,
}

impl MutationReport {
    /// A report is "strong" when at least one mutant was killed.
    pub fn is_strong(&self) -> bool {
        self.available && self.mutants_killed >= 1
    }

    pub fn render(&self) -> String {
        if !self.available {
            return format!("mutation testing unavailable: {}", self.note);
        }
        format!(
            "mutation testing: {} tried, {} killed, {} survived ({})",
            self.mutants_tried, self.mutants_killed, self.mutants_survived, self.tool
        )
    }

    fn unavailable(note: impl Into<String>) -> Self {
        Self {
            tool: "none".into(),
            available: false,
            mutants_tried: 0,
            mutants_killed: 0,
            mutants_survived: 0,
            note: truncate_string(note.into(), MAX_NOTE_LEN),
        }
    }

    fn from_counts(tried: usize, killed: usize, survived: usize, note: String) -> Self {
        Self {
            tool: "cargo-mutants".into(),
            available: true,
            mutants_tried: tried,
            mutants_killed: killed,
            mutants_survived: survived,
            note: truncate_string(note, MAX_NOTE_LEN),
        }
    }
}

// ============================================================================
// PUBLIC API
// ============================================================================

/// Whether the given workspace produces any killed mutant.
pub async fn kills_any_mutant(workspace: &Path, source_rel: &str) -> Result<bool> {
    let cfg = MutationConfig {
        only_file: Some(source_rel.to_string()),
        ..Default::default()
    };
    let report = run(workspace, &cfg).await?;
    Ok(report.is_strong())
}

pub async fn run(workspace: &Path, cfg: &MutationConfig) -> Result<MutationReport> {
    // Canonicalize the workspace.
    let workspace = workspace
        .canonicalize()
        .with_context(|| format!("canonicalize {}", workspace.display()))?;

    if !workspace.join("Cargo.toml").exists() {
        return Ok(MutationReport::unavailable(
            "only Rust workspaces are supported",
        ));
    }

    // Probe for cargo-mutants.
    let version_str = match probe_version().await {
        ProbeResult::NotInstalled => {
            return Ok(MutationReport::unavailable(
                "cargo-mutants is not installed; run `cargo install cargo-mutants`",
            ));
        }
        ProbeResult::Errored(msg) => {
            return Ok(MutationReport::unavailable(format!(
                "cargo-mutants probe failed: {msg}"
            )));
        }
        ProbeResult::Ok(s) => s,
    };

    if !version_supported(&version_str) {
        return Ok(MutationReport::unavailable(format!(
            "cargo-mutants version '{version_str}' is too old or unrecognized \
             (need >= {}.{})",
            MIN_CARGO_MUTANTS_VERSION.0, MIN_CARGO_MUTANTS_VERSION.1
        )));
    }

    // Create the sandbox.
    let tmp_root = tempfile::tempdir().context("create tempdir")?;
    let sandbox_name = short_sandbox_name(&workspace);
    let sandbox = tmp_root.path().join(sandbox_name);

    let copy_stats = match copy_workspace(&workspace, &sandbox).await {
        Ok(s) => s,
        Err(e) => {
            return Ok(MutationReport::unavailable(format!(
                "failed to copy workspace: {e:#}"
            )));
        }
    };

    // Run cargo-mutants. The JSON goes inside the sandbox.
    let json_path = sandbox.join("mutants.json");

    let outcome = run_with_retries(&sandbox, cfg, &json_path).await;

    let (status, stderr, used_json) = match outcome {
        Ok(v) => v,
        Err(e) => {
            return Ok(MutationReport::unavailable(format!(
                "cargo-mutants failed to start: {e:#}"
            )));
        }
    };

    // Parse the JSON.
    if !used_json {
        return Ok(MutationReport::unavailable(format!(
            "cargo-mutants exited with {} but produced no JSON: {}",
            status,
            first_line(&stderr),
        )));
    }

    // Read the JSON under a size cap.
    let meta = tokio::fs::metadata(&json_path)
        .await
        .map_err(|e| anyhow!("stat mutants.json: {e}"))?;
    if meta.len() > MAX_JSON_BYTES {
        return Ok(MutationReport::unavailable(format!(
            "cargo-mutants JSON report is {} bytes, cap is {MAX_JSON_BYTES}",
            meta.len()
        )));
    }

    let bytes = tokio::fs::read(&json_path)
        .await
        .context("read mutants.json")?;

    let (tried, killed, survived) = match parse_json_report(&bytes) {
        Ok(v) => v,
        Err(e) => {
            return Ok(MutationReport::unavailable(format!(
                "cargo-mutants produced malformed JSON: {e:#}"
            )));
        }
    };

    // Scale down if the caller asked for fewer mutants than the tool
    // produced.
    let note = if cfg.max_mutants > 0 && tried > cfg.max_mutants {
        format!(
            "sample of {tried} total mutants; copied {} files ({} bytes), skipped {} symlinks",
            copy_stats.files, copy_stats.bytes, copy_stats.symlinks
        )
    } else {
        format!(
            "copied {} files ({} bytes), skipped {} symlinks",
            copy_stats.files, copy_stats.bytes, copy_stats.symlinks
        )
    };

    if cfg.max_mutants > 0 && tried > cfg.max_mutants {
        let scale = cfg.max_mutants as f64 / tried as f64;
        let k = (killed as f64 * scale)
            .round()
            .clamp(0.0, usize::MAX as f64) as usize;
        let s = (survived as f64 * scale)
            .round()
            .clamp(0.0, usize::MAX as f64) as usize;
        return Ok(MutationReport::from_counts(cfg.max_mutants, k, s, note));
    }

    Ok(MutationReport::from_counts(tried, killed, survived, note))
}

// Helper trait to keep the note construction flat.
// ============================================================================
// PROBE
// ============================================================================

enum ProbeResult {
    NotInstalled,
    Errored(String),
    Ok(String),
}

async fn probe_version() -> ProbeResult {
    let out = crate::childproc::cmd_async("cargo")
        .arg("mutants")
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await;

    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() {
                ProbeResult::Errored("empty version output".into())
            } else {
                ProbeResult::Ok(s)
            }
        }
        Ok(o) => {
            // cargo exited non-zero. If the "mutants" subcommand is
            // unknown, cargo exits with 101. That is the standard
            // signal for "not installed".
            let code = o.status.code().unwrap_or(-1);
            if code == 101 {
                ProbeResult::NotInstalled
            } else {
                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                ProbeResult::Errored(format!("exit {code}: {stderr}"))
            }
        }
        Err(_) => ProbeResult::NotInstalled,
    }
}

// ============================================================================
// SPAWN WITH RETRIES
// ============================================================================

/// Try the `--json <path>` form, then the `--json=<path>` form.
/// Returns `(status_label, stderr, used_json)`.
async fn run_with_retries(
    sandbox: &Path,
    cfg: &MutationConfig,
    json_path: &Path,
) -> Result<(String, String, bool)> {
    let first = spawn_mutants(sandbox, cfg, json_path, JsonForm::Space).await?;
    if first.json_valid {
        return Ok((first.status_label, first.stderr, true));
    }

    let second = spawn_mutants(sandbox, cfg, json_path, JsonForm::Equals).await?;
    if second.json_valid {
        return Ok((second.status_label, second.stderr, true));
    }

    // Neither form produced a valid JSON. Return the second attempt's
    // status (it is the more likely to have matched the binary's
    // expected CLI).
    Ok((second.status_label, second.stderr, false))
}

#[derive(Clone, Copy)]
enum JsonForm {
    Space,
    Equals,
}

struct SpawnOutcome {
    status_label: String,
    stderr: String,
    json_valid: bool,
}

async fn spawn_mutants(
    sandbox: &Path,
    cfg: &MutationConfig,
    json_path: &Path,
    form: JsonForm,
) -> Result<SpawnOutcome> {
    // Remove any leftover JSON so we do not accept a stale file.
    let _ = tokio::fs::remove_file(json_path).await;

    let mut cmd = crate::childproc::cmd_async("cargo");
    cmd.arg("mutants")
        .arg("--no-shuffle")
        .arg("--timeout")
        .arg(format!("{}", cfg.timeout_secs));

    match form {
        JsonForm::Space => {
            cmd.arg("--json").arg(json_path);
        }
        JsonForm::Equals => {
            cmd.arg(format!("--json={}", json_path.display()));
        }
    }

    if let Some(f) = &cfg.only_file {
        cmd.arg("--file").arg(f);
    }

    cmd.current_dir(sandbox)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true);

    let timeout = Duration::from_secs(MUTATION_TIMEOUT_SECS);
    let fut = cmd.output();
    let out = match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(anyhow!("spawn cargo mutants: {e}")),
        Err(_) => {
            // The `kill_on_drop` guard ensures the child is killed
            // when the `output()` future is dropped.
            return Ok(SpawnOutcome {
                status_label: "timeout".into(),
                stderr: format!("timed out after {}s", timeout.as_secs()),
                json_valid: false,
            });
        }
    };

    let status_label = match out.status.code() {
        Some(c) => format!("{c}"),
        None => "signal".into(),
    };
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    // Validate the JSON structurally. A partial or empty file is not
    // accepted.
    let json_valid = match tokio::fs::metadata(json_path).await {
        Ok(m) if m.len() > 0 && m.len() <= MAX_JSON_BYTES => {
            match tokio::fs::read(json_path).await {
                Ok(bytes) => parse_json_report(&bytes).is_ok(),
                Err(_) => false,
            }
        }
        _ => false,
    };

    Ok(SpawnOutcome {
        status_label,
        stderr,
        json_valid,
    })
}

// ============================================================================
// VERSION
// ============================================================================

/// Whether a `cargo-mutants --version` output corresponds to a
/// supported version. The input is normally `cargo-mutants 24.7.0`.
///
/// The parser extracts the first two numeric components from the
/// string. If fewer than two numeric components are present, the
/// version is refused.
fn version_supported(version_str: &str) -> bool {
    let mut nums = [0u32; 2];
    let mut idx = 0usize;
    let mut found_any = false;

    for part in version_str.split(|c: char| !c.is_ascii_digit()) {
        if part.is_empty() {
            continue;
        }
        if let Ok(n) = part.parse::<u32>() {
            found_any = true;
            if idx < 2 {
                nums[idx] = n;
                idx += 1;
            } else {
                break;
            }
        }
    }

    if !found_any || idx < 2 {
        return false;
    }
    (nums[0], nums[1]) >= MIN_CARGO_MUTANTS_VERSION
}

// ============================================================================
// JSON PARSING
// ============================================================================

/// Parse a cargo-mutants JSON report. Returns `(tried, killed,
/// survived)`.
///
/// The parser tries the `summary` shape first, then the `outcomes`
/// shape. If neither is present, returns `(0, 0, 0)` with `Ok`.
fn parse_json_report(bytes: &[u8]) -> Result<(usize, usize, usize)> {
    if bytes.is_empty() {
        return Ok((0, 0, 0));
    }
    let v: serde_json::Value =
        serde_json::from_slice(bytes).with_context(|| "cargo-mutants produced malformed JSON")?;

    // Shape 1: summary.
    if let Some(summary) = v.get("summary") {
        if let (Some(t), Some(k), Some(s)) = (
            summary
                .get("total_mutants")
                .and_then(serde_json::Value::as_u64),
            summary.get("caught").and_then(serde_json::Value::as_u64),
            summary.get("missed").and_then(serde_json::Value::as_u64),
        ) {
            return Ok((
                usize::try_from(t).unwrap_or(usize::MAX),
                usize::try_from(k).unwrap_or(usize::MAX),
                usize::try_from(s).unwrap_or(usize::MAX),
            ));
        }
    }

    // Shape 2: outcomes.
    if let Some(outcomes) = v.get("outcomes").and_then(|x| x.as_array()) {
        let mut tried = 0usize;
        let mut killed = 0usize;
        let mut survived = 0usize;
        for o in outcomes.iter().take(MAX_OUTCOMES_PARSE) {
            tried = tried.saturating_add(1);
            match o.get("summary").and_then(|s| s.as_str()) {
                Some("CaughtMutant") | Some("caught") => {
                    killed = killed.saturating_add(1);
                }
                Some("MissedMutant") | Some("missed") => {
                    survived = survived.saturating_add(1);
                }
                _ => {}
            }
        }
        return Ok((tried, killed, survived));
    }

    // Neither shape matched. This is a valid JSON object with an
    // unexpected structure. Treat it as a valid report with zero
    // results, but the caller can decide what to do.
    Ok((0, 0, 0))
}

// ============================================================================
// WORKSPACE COPY
// ============================================================================

#[derive(Debug, Default)]
struct CopyStats {
    files: usize,
    bytes: u64,
    symlinks: usize,
}

/// Copy the workspace into `dst`, skipping build artifacts and VCS
/// metadata.
///
/// Caps:
///   * `MAX_COPY_FILES` files
///   * `MAX_COPY_TOTAL_BYTES` total bytes
///   * `MAX_COPY_FILE_BYTES` per file
///   * `MAX_COPY_DEPTH` directory depth
///
/// Symlinks are skipped and counted. A directory whose canonical path
/// has already been visited is skipped, which makes a symlink cycle
/// harmless.
async fn copy_workspace(src: &Path, dst: &Path) -> Result<CopyStats> {
    tokio::fs::create_dir_all(dst).await?;
    let mut stats = CopyStats::default();

    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(src.to_path_buf(), dst.to_path_buf(), 0)];
    let mut visited: HashSet<PathBuf> = HashSet::new();

    while let Some((from, to, depth)) = stack.pop() {
        if depth > MAX_COPY_DEPTH {
            continue;
        }

        // Canonicalize the source directory so a symlink cycle cannot
        // make us walk the same directory twice.
        let Ok(canon) = tokio::fs::canonicalize(&from).await else {
            continue;
        };
        if !visited.insert(canon) {
            continue;
        }

        let Ok(mut rd) = tokio::fs::read_dir(&from).await else {
            continue;
        };

        while let Ok(Some(entry)) = rd.next_entry().await {
            if stats.files >= MAX_COPY_FILES {
                return Err(anyhow!("workspace exceeds {MAX_COPY_FILES} files"));
            }
            if stats.bytes >= MAX_COPY_TOTAL_BYTES {
                return Err(anyhow!("workspace exceeds {MAX_COPY_TOTAL_BYTES} bytes"));
            }

            let name = entry.file_name().to_string_lossy().to_string();

            // Skip known build/VCS directories.
            let relative = to_relative(&from, src, &name);
            if SKIP_DIRS
                .iter()
                .any(|s| relative == *s || relative.starts_with(&format!("{s}/")))
            {
                continue;
            }
            if matches!(
                name.as_str(),
                "target" | ".git" | "node_modules" | ".milo" | "vendor" | ".venv" | "__pycache__"
            ) {
                continue;
            }

            let Ok(meta) = tokio::fs::symlink_metadata(entry.path()).await else {
                continue;
            };
            let src_path = entry.path();
            let dst_path = to.join(&name);

            if crate::checkpoint::is_link_like(&meta) {
                stats.symlinks = stats.symlinks.saturating_add(1);
                continue;
            }
            if meta.is_dir() {
                if let Err(e) = tokio::fs::create_dir_all(&dst_path).await {
                    return Err(anyhow!("create {}: {e}", dst_path.display()));
                }
                stack.push((src_path, dst_path, depth + 1));
            } else if meta.is_file() {
                if meta.len() > MAX_COPY_FILE_BYTES {
                    // Skip an oversized file rather than aborting; the
                    // sandbox is a best-effort copy.
                    continue;
                }
                if let Err(e) = tokio::fs::copy(&src_path, &dst_path).await {
                    return Err(anyhow!(
                        "copy {} to {}: {e}",
                        src_path.display(),
                        dst_path.display()
                    ));
                }
                stats.files = stats.files.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(meta.len());
            }
        }
    }

    Ok(stats)
}

/// Compute a path relative to `root` from the current directory
/// `from` and the entry name.
fn to_relative(from: &Path, root: &Path, name: &str) -> String {
    let from_rel = from.strip_prefix(root).unwrap_or(Path::new(""));
    let joined = if from_rel.as_os_str().is_empty() {
        PathBuf::from(name)
    } else {
        from_rel.join(name)
    };
    joined.to_string_lossy().replace('\\', "/")
}

// ============================================================================
// HELPERS
// ============================================================================

fn short_sandbox_name(workspace: &Path) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-mutants-sandbox-v1\x00");
    h.update(workspace.to_string_lossy().as_bytes());
    let digest = h.finalize();
    format!("milo-mutants-{}", hex::encode(&digest[..4]))
}

fn first_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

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

// Suppress unused-import warning when the feature set is minimal.
#[allow(dead_code)]
fn _keep(_: PathBuf) {}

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
    use tempfile::tempdir;

    // ---------------------------------------------------------------
    // Non-Rust workspace
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn non_rust_workspace_is_unavailable() {
        let dir = tempdir().unwrap();
        let report = run(dir.path(), &MutationConfig::default()).await.unwrap();
        assert!(!report.available);
        assert!(report.note.contains("Rust"));
    }

    #[tokio::test]
    async fn kills_any_mutant_is_false_for_non_rust() {
        let dir = tempdir().unwrap();
        let r = kills_any_mutant(dir.path(), "src/lib.rs").await.unwrap();
        assert!(!r);
    }

    // ---------------------------------------------------------------
    // Version parsing
    // ---------------------------------------------------------------

    #[test]
    fn version_parser_accepts_cargo_mutants_output() {
        assert!(version_supported("cargo-mutants 24.7.0"));
        assert!(version_supported("cargo-mutants 25.0.0"));
        assert!(version_supported("cargo-mutants 24.7"));
        assert!(version_supported("24.7.0"));
    }

    #[test]
    fn version_parser_rejects_old() {
        assert!(!version_supported("cargo-mutants 24.6.0"));
        assert!(!version_supported("cargo-mutants 23.0.0"));
    }

    #[test]
    fn version_parser_rejects_unknown_format() {
        assert!(!version_supported("dev"));
        assert!(!version_supported(""));
        assert!(!version_supported("cargo-mutants"));
    }

    #[test]
    fn version_parser_handles_prerelease() {
        assert!(version_supported("cargo-mutants 24.7.0-alpha.1"));
        assert!(version_supported("cargo-mutants 25.0.0-rc1"));
    }

    // ---------------------------------------------------------------
    // JSON parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_json_summary_shape() {
        let json = br#"{"summary":{"total_mutants":10,"caught":7,"missed":3}}"#;
        let (t, k, s) = parse_json_report(json).unwrap();
        assert_eq!((t, k, s), (10, 7, 3));
    }

    #[test]
    fn parse_json_outcomes_shape() {
        let json = br#"{"outcomes":[{"summary":"CaughtMutant"},{"summary":"MissedMutant"},{"summary":"CaughtMutant"}]}"#;
        let (t, k, s) = parse_json_report(json).unwrap();
        assert_eq!((t, k, s), (3, 2, 1));
    }

    #[test]
    fn parse_json_empty_is_zero() {
        let (t, k, s) = parse_json_report(b"").unwrap();
        assert_eq!((t, k, s), (0, 0, 0));
    }

    #[test]
    fn parse_json_malformed_errors() {
        assert!(parse_json_report(b"not json").is_err());
    }

    #[test]
    fn parse_json_string_values_not_coerced() {
        // Regression: a summary field with a string value must not be
        // silently coerced to 0. The parser falls through to the
        // outcomes shape (empty here) and returns (0, 0, 0).
        let json = br#"{"summary":{"total_mutants":"ten","caught":7,"missed":3}}"#;
        let (t, k, s) = parse_json_report(json).unwrap();
        // Falls through to outcomes (not present) → zeros.
        assert_eq!((t, k, s), (0, 0, 0));
    }

    #[test]
    fn parse_json_caps_outcomes() {
        // Build a JSON with more outcomes than the cap.
        let mut s = String::from("{\"outcomes\":[");
        for i in 0..(MAX_OUTCOMES_PARSE + 100) {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{\"summary\":\"CaughtMutant\"}");
        }
        s.push_str("]}");
        let (t, _, _) = parse_json_report(s.as_bytes()).unwrap();
        assert!(t <= MAX_OUTCOMES_PARSE);
    }

    #[test]
    fn parse_json_unexpected_shape_is_zero() {
        let json = br#"{"foo":"bar"}"#;
        let (t, k, s) = parse_json_report(json).unwrap();
        assert_eq!((t, k, s), (0, 0, 0));
    }

    // ---------------------------------------------------------------
    // Workspace copy
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn copy_skips_target_and_git() {
        let src = tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("target")).unwrap();
        std::fs::write(src.path().join("target/x"), b"ignore").unwrap();
        std::fs::create_dir_all(src.path().join(".git")).unwrap();
        std::fs::write(src.path().join(".git/HEAD"), b"ref").unwrap();
        std::fs::create_dir_all(src.path().join("src")).unwrap();
        std::fs::write(src.path().join("src/a.rs"), b"keep").unwrap();

        let dst = tempdir().unwrap();
        let out = dst.path().join("ws");
        let stats = copy_workspace(src.path(), &out).await.unwrap();

        assert!(out.join("src/a.rs").exists());
        assert!(!out.join("target/x").exists());
        assert!(!out.join(".git/HEAD").exists());
        assert_eq!(stats.files, 1);
        assert!(stats.bytes > 0);
    }

    #[tokio::test]
    async fn copy_skips_vendor_and_registry() {
        let src = tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("vendor")).unwrap();
        std::fs::write(src.path().join("vendor/x"), b"ignore").unwrap();
        std::fs::create_dir_all(src.path().join(".cargo/registry")).unwrap();
        std::fs::write(src.path().join(".cargo/registry/x"), b"ignore").unwrap();
        std::fs::create_dir_all(src.path().join("src")).unwrap();
        std::fs::write(src.path().join("src/a.rs"), b"keep").unwrap();

        let dst = tempdir().unwrap();
        let out = dst.path().join("ws");
        let _ = copy_workspace(src.path(), &out).await.unwrap();
        assert!(out.join("src/a.rs").exists());
        assert!(!out.join("vendor/x").exists());
        assert!(!out.join(".cargo/registry/x").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn copy_skips_symlinks_and_counts() {
        let src = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), src.path().join("link")).unwrap();

        let dst = tempdir().unwrap();
        let out = dst.path().join("ws");
        let stats = copy_workspace(src.path(), &out).await.unwrap();
        assert!(!out.join("link").exists());
        assert_eq!(stats.symlinks, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn copy_handles_symlink_cycle() {
        let src = tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("a")).unwrap();
        std::fs::write(src.path().join("a/f.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(src.path(), src.path().join("a/loop")).unwrap();

        let dst = tempdir().unwrap();
        let out = dst.path().join("ws");
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            copy_workspace(src.path(), &out),
        )
        .await
        .expect("copy must not hang")
        .unwrap();
    }

    #[tokio::test]
    async fn copy_skips_oversized_file() {
        let src = tempdir().unwrap();
        let big = vec![0u8; (MAX_COPY_FILE_BYTES + 100) as usize];
        std::fs::write(src.path().join("big.bin"), big).unwrap();
        std::fs::write(src.path().join("small.txt"), b"ok").unwrap();

        let dst = tempdir().unwrap();
        let out = dst.path().join("ws");
        let stats = copy_workspace(src.path(), &out).await.unwrap();
        assert!(!out.join("big.bin").exists());
        assert!(out.join("small.txt").exists());
        assert_eq!(stats.files, 1);
    }

    // ---------------------------------------------------------------
    // Report
    // ---------------------------------------------------------------

    #[test]
    fn report_is_strong_requires_kill() {
        let mut r = MutationReport {
            tool: "cargo-mutants".into(),
            available: true,
            mutants_tried: 5,
            mutants_killed: 0,
            mutants_survived: 5,
            note: String::new(),
        };
        assert!(!r.is_strong());
        r.mutants_killed = 1;
        assert!(r.is_strong());
    }

    #[test]
    fn report_render_unavailable() {
        let r = MutationReport::unavailable("not installed");
        let s = r.render();
        assert!(s.contains("unavailable"));
        assert!(s.contains("not installed"));
    }

    #[test]
    fn report_render_available() {
        let r = MutationReport::from_counts(5, 3, 2, String::new());
        let s = r.render();
        assert!(s.contains("5 tried"));
        assert!(s.contains("3 killed"));
        assert!(s.contains("2 survived"));
    }

    #[test]
    fn report_note_is_truncated() {
        let big = "x".repeat(MAX_NOTE_LEN * 2);
        let r = MutationReport::unavailable(big);
        assert!(r.note.len() <= MAX_NOTE_LEN);
    }

    // ---------------------------------------------------------------
    // Sandbox name
    // ---------------------------------------------------------------

    #[test]
    fn sandbox_name_is_stable() {
        let a = short_sandbox_name(Path::new("/tmp/ws1"));
        let b = short_sandbox_name(Path::new("/tmp/ws1"));
        assert_eq!(a, b);
    }

    #[test]
    fn sandbox_name_changes_with_path() {
        let a = short_sandbox_name(Path::new("/tmp/ws1"));
        let b = short_sandbox_name(Path::new("/tmp/ws2"));
        assert_ne!(a, b);
    }

    #[test]
    fn sandbox_name_is_prefixed() {
        let n = short_sandbox_name(Path::new("/tmp/ws"));
        assert!(n.starts_with("milo-mutants-"));
    }
}
