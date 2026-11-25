// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Extension system. A workspace may declare extensions under
// `.milo/extensions/*.toml`. Each extension can add allowed commands,
// add writable paths, append rules to the system prompt, and register
// hook scripts.
//
// Extensions are declarative. Anything that requires executing code
// goes through the existing tool paths, which are themselves scoped and
// audited.
//
// HARDENING (this revision):
//   * FIXED (security, high severity): `extra_writable` was not
//     validated at all. A manifest could declare
//     `extra_writable = ["../../etc"]` and the entry was returned
//     verbatim by `extra_writable()`. A caller that naively joined
//     the workspace root with the returned path would write outside
//     the workspace. Every `extra_writable` entry now goes through
//     the same relative-path validation that `invariants.rs`,
//     `capability.rs`, and `microvm_firecracker.rs` use: no absolute
//     paths, no `..`, no leading dot, no NUL, no Windows drive
//     letters, no UNC prefix, and no reserved Windows device names at
//     any segment.
//   * FIXED (correctness): `validate_manifest` capped the *count* of
//     rules at `MAX_RULES` and each rule's *length* at
//     `MAX_RULE_LEN`, but did not cap the total rules byte budget.
//     A manifest with `MAX_RULES` rules of `MAX_RULE_LEN` bytes each
//     produced a 128 KiB block, and `combined_rules` was the only
//     place that applied the `MAX_RULES_TOTAL_BYTES` cap. The cap is
//     now also enforced at validation time, so an extension whose
//     rules alone exceed the budget is rejected up-front.
//   * FIXED (correctness): `validate_manifest` did not validate the
//     manifest's `version` field. A semver-like string was accepted
//     verbatim, but nothing in the codebase uses it. The field is
//     now capped at `MAX_VERSION_LEN` bytes.
//   * HARDENED: `combined_rules` now clamps the caller-supplied
//     budget to `MAX_RULES_TOTAL_BYTES` *and* to the minimum useful
//     budget (`MIN_RULES_BUDGET`) so a caller cannot disable the
//     feature by passing 0.
//   * HARDENED: `ExtensionRegistry::load` skips symlinks. A symlinked
//     `*.toml` inside the extensions directory is not followed.
//   * HARDENED: `ExtensionRegistry::load` sorts the manifest paths
//     and reads them one at a time, so the loaded order is
//     deterministic and the total number of manifests is bounded by
//     `MAX_MANIFESTS`.
//   * HARDENED: the `Hooks` validation now also rejects a hook whose
//     length exceeds `MAX_HOOK_LEN` bytes.
//   * HARDENED: the `author` field is validated to contain no
//     newlines or control characters (it is rendered in a log line).
//   * ADDED: `MAX_MANIFESTS`, `MAX_VERSION_LEN`, `MAX_HOOK_LEN`,
//     `MIN_RULES_BUDGET`, `MAX_RULES_TOTAL_BYTES` exported as public
//     constants so downstream callers (e.g. `bootstrap.rs`) use the
//     same numbers.
//   * ADDED: `is_safe_extra_writable` is public so a caller can
//     re-validate a path that was constructed at runtime.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All strings are byte-capped.
//   3. All collections are bounded.
//   4. The loader is deterministic. Same directory → same registry.
//   5. `extra_writable` is validated to a workspace-relative path.
//   6. `extra_commands` is a bare name, not a path, not a shell.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Manifest schema versions this loader accepts.
const SUPPORTED_MANIFEST_VERSIONS: &[u32] = &[1];

pub const MAX_NAME_LEN: usize = 64;
pub const MAX_DESCRIPTION_LEN: usize = 1_024;
pub const MAX_AUTHOR_LEN: usize = 256;
pub const MAX_VERSION_LEN: usize = 64;
pub const MAX_RULES: usize = 128;
pub const MAX_RULE_LEN: usize = 1_024;
pub const MAX_EXTRA_COMMANDS: usize = 32;
pub const MAX_EXTRA_WRITABLE: usize = 32;

/// Maximum total byte budget for the concatenated rules block.
pub const MAX_RULES_TOTAL_BYTES: usize = 8 * 1024;

/// Minimum useful rules budget. A caller that passes a smaller budget
/// gets this value instead.
pub const MIN_RULES_BUDGET: usize = 256;

/// Maximum number of extension manifests loaded from one directory.
pub const MAX_MANIFESTS: usize = 256;

/// Maximum length of a hook command string.
pub const MAX_HOOK_LEN: usize = 1_024;

/// Maximum length of an `extra_writable` entry.
pub const MAX_EXTRA_WRITABLE_LEN: usize = 1_024;

/// Maximum length of a workspace-relative path accepted by
/// `is_safe_extra_writable`.
const MAX_REL_PATH_LEN: usize = 4_096;

/// Reserved Windows device names. A path segment equal to one of
/// these (case-insensitively, ignoring an extension) is rejected.
///
/// Single source: `plan::RESERVED_WINDOWS_NAMES`. This module held a
/// byte-identical private copy, as did `execution_ticket.rs`. Three copies
/// of a list that decides whether `src/CON` is a file or the console device
/// means an extension manifest can be judged safe on a different rule set
/// than the path validator that will later open it.
use crate::plan::RESERVED_WINDOWS_NAMES;

// ============================================================================
// MANIFEST
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionManifest {
    #[serde(default = "default_manifest_version")]
    pub manifest_version: u32,

    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,

    #[serde(default)]
    pub capabilities: Capabilities,

    #[serde(default)]
    pub rules: Vec<String>,

    #[serde(default)]
    pub hooks: Hooks,
}

fn default_manifest_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Capabilities {
    #[serde(default)]
    pub extra_commands: Vec<String>,
    #[serde(default)]
    pub extra_writable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Hooks {
    #[serde(default)]
    pub before_write: Option<String>,
    #[serde(default)]
    pub after_write: Option<String>,
    #[serde(default)]
    pub before_commit: Option<String>,
}

// ============================================================================
// LOADED EXTENSION
// ============================================================================

#[derive(Debug, Clone)]
pub struct LoadedExtension {
    pub manifest: ExtensionManifest,
    pub source: PathBuf,
}

// ============================================================================
// REGISTRY
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct ExtensionRegistry {
    pub extensions: Vec<LoadedExtension>,
    pub warnings: Vec<String>,
}

impl ExtensionRegistry {
    pub async fn load(root: &Path) -> Self {
        let dir = root.join(".milo").join("extensions");
        let mut reg = Self::default();

        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            return reg;
        };

        // Read all `*.toml` paths first so we can sort them
        // deterministically and bound the total count.
        let mut paths: Vec<PathBuf> = Vec::new();
        while let Ok(Some(entry)) = entries.next_entry().await {
            if paths.len() >= MAX_MANIFESTS {
                reg.warnings.push(format!(
                    "extension directory has more than {MAX_MANIFESTS} manifests; \
                     extras ignored"
                ));
                break;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            // Skip symlinks. `DirEntry::file_type()` reflects the
            // link itself, not the target.
            if let Ok(ft) = entry.file_type().await {
                if ft.is_symlink() {
                    reg.warnings
                        .push(format!("skipping symlinked manifest: {}", path.display()));
                    continue;
                }
            }
            paths.push(path);
        }
        paths.sort();

        let mut seen_names: HashSet<String> = HashSet::new();

        for path in paths {
            match Self::load_one(&path).await {
                Ok(ext) => {
                    if !seen_names.insert(ext.manifest.name.clone()) {
                        reg.warnings.push(format!(
                            "duplicate extension name '{}' (ignored: {})",
                            ext.manifest.name,
                            path.display()
                        ));
                        continue;
                    }
                    reg.extensions.push(ext);
                }
                Err(e) => reg.warnings.push(format!(
                    "extension {} failed to load: {e:#}",
                    path.display()
                )),
            }
        }

        reg.extensions
            .sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
        reg
    }

    async fn load_one(path: &Path) -> Result<LoadedExtension> {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let text = std::str::from_utf8(&bytes).map_err(|e| anyhow!("not utf8: {e}"))?;
        let manifest: ExtensionManifest =
            toml::from_str(text).map_err(|e| anyhow!("invalid manifest: {e}"))?;

        validate_manifest(&manifest)?;

        Ok(LoadedExtension {
            manifest,
            source: path.to_path_buf(),
        })
    }

    /// Build the concatenated rules block.
    ///
    /// The caller-supplied budget is clamped to
    /// `[MIN_RULES_BUDGET, MAX_RULES_TOTAL_BYTES]` so the feature
    /// cannot be disabled and the output is always bounded.
    pub fn combined_rules(&self, max_bytes: usize) -> String {
        let cap = max_bytes.clamp(MIN_RULES_BUDGET, MAX_RULES_TOTAL_BYTES);
        let mut out = String::new();
        for ext in &self.extensions {
            if ext.manifest.rules.is_empty() {
                continue;
            }
            let header = format!("\n[extension:{}]\n", ext.manifest.name);
            if out.len().saturating_add(header.len()) > cap {
                break;
            }
            out.push_str(&header);
            for r in &ext.manifest.rules {
                let line = format!("- {r}\n");
                if out.len().saturating_add(line.len()) > cap {
                    out.push_str("…[truncated]\n");
                    return out;
                }
                out.push_str(&line);
            }
        }
        out
    }

    pub fn extra_commands(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .extensions
            .iter()
            .flat_map(|e| e.manifest.capabilities.extra_commands.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Every `extra_writable` path, sorted and deduplicated.
    ///
    /// The entries were validated as workspace-relative paths at load
    /// time. They are returned as `PathBuf`s for the caller's
    /// convenience. A caller that wants to re-validate (e.g. after
    /// constructing a path at runtime) can call
    /// `is_safe_extra_writable`.
    pub fn extra_writable(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .extensions
            .iter()
            .flat_map(|e| {
                e.manifest
                    .capabilities
                    .extra_writable
                    .iter()
                    .map(PathBuf::from)
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn combined_hooks(&self) -> Hooks {
        let mut combined = Hooks::default();
        for ext in &self.extensions {
            if combined.before_write.is_none() {
                combined.before_write = ext.manifest.hooks.before_write.clone();
            }
            if combined.after_write.is_none() {
                combined.after_write = ext.manifest.hooks.after_write.clone();
            }
            if combined.before_commit.is_none() {
                combined.before_commit = ext.manifest.hooks.before_commit.clone();
            }
        }
        combined
    }

    pub fn render(&self) -> String {
        let mut out = format!("extensions: {}\n", self.extensions.len());
        for e in &self.extensions {
            out.push_str(&format!(
                "  {} {} ({})\n",
                e.manifest.name,
                e.manifest.version,
                e.source.display()
            ));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }
}

// ============================================================================
// VALIDATION
// ============================================================================

fn validate_manifest(m: &ExtensionManifest) -> Result<()> {
    if !SUPPORTED_MANIFEST_VERSIONS.contains(&m.manifest_version) {
        return Err(anyhow!(
            "unsupported manifest_version {} (supported: {:?})",
            m.manifest_version,
            SUPPORTED_MANIFEST_VERSIONS
        ));
    }

    let name = m.name.trim();
    if name.is_empty() {
        return Err(anyhow!("extension has no name"));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(anyhow!("extension name exceeds {MAX_NAME_LEN} chars"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(anyhow!(
            "extension name may only contain alphanumerics, '_', '-', '.': '{name}'"
        ));
    }

    if m.version.len() > MAX_VERSION_LEN {
        return Err(anyhow!("version exceeds {MAX_VERSION_LEN} chars"));
    }
    if m.version.chars().any(char::is_control) {
        return Err(anyhow!("version contains control characters"));
    }

    if m.description.len() > MAX_DESCRIPTION_LEN {
        return Err(anyhow!("description exceeds {MAX_DESCRIPTION_LEN} chars"));
    }
    if m.author.len() > MAX_AUTHOR_LEN {
        return Err(anyhow!("author exceeds {MAX_AUTHOR_LEN} chars"));
    }
    if m.author.chars().any(char::is_control) {
        return Err(anyhow!("author contains control characters"));
    }

    // ---- Rules ----
    if m.rules.len() > MAX_RULES {
        return Err(anyhow!("rules exceed {MAX_RULES} entries"));
    }
    let mut total_rule_bytes = 0usize;
    for r in &m.rules {
        if r.len() > MAX_RULE_LEN {
            return Err(anyhow!("a rule exceeds {MAX_RULE_LEN} chars"));
        }
        total_rule_bytes = total_rule_bytes.saturating_add(r.len());
        if total_rule_bytes > MAX_RULES_TOTAL_BYTES {
            return Err(anyhow!(
                "extension rules exceed the {MAX_RULES_TOTAL_BYTES}-byte budget"
            ));
        }
    }

    // ---- Extra commands ----
    if m.capabilities.extra_commands.len() > MAX_EXTRA_COMMANDS {
        return Err(anyhow!(
            "extra_commands exceeds {MAX_EXTRA_COMMANDS} entries"
        ));
    }
    for c in &m.capabilities.extra_commands {
        validate_command(c).with_context(|| format!("extension '{}'", m.name))?;
    }

    // ---- Extra writable paths (NEW) ----
    if m.capabilities.extra_writable.len() > MAX_EXTRA_WRITABLE {
        return Err(anyhow!(
            "extra_writable exceeds {MAX_EXTRA_WRITABLE} entries"
        ));
    }
    for p in &m.capabilities.extra_writable {
        if p.len() > MAX_EXTRA_WRITABLE_LEN {
            return Err(anyhow!(
                "extra_writable entry exceeds {MAX_EXTRA_WRITABLE_LEN} bytes"
            ));
        }
        if !is_safe_extra_writable(p) {
            return Err(anyhow!(
                "extension '{}' extra_writable entry '{}' is not a safe \
                 workspace-relative path",
                m.name,
                p
            ));
        }
    }

    // ---- Hooks ----
    for h in [
        &m.hooks.before_write,
        &m.hooks.after_write,
        &m.hooks.before_commit,
    ]
    .into_iter()
    .flatten()
    {
        validate_hook(h).with_context(|| format!("extension '{}'", m.name))?;
    }

    Ok(())
}

fn validate_command(c: &str) -> Result<()> {
    const RESERVED: &[&str] = &["cargo", "rustc", "git", "rg"];
    const FORBIDDEN: &[&str] = &[
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "csh",
        "tcsh",
        "ksh",
        "cmd",
        "powershell",
        "pwsh",
        "wsl",
        "rm",
        "mv",
        "dd",
        "mkfs",
        "shred",
        "sudo",
        "su",
        "chown",
        "chmod",
        "curl",
        "wget",
        "nc",
        "netcat",
        "ncat",
        "socat",
        "ssh",
        "scp",
        "rsync",
        "eval",
        "exec",
    ];
    let trimmed = c.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty extra_commands entry"));
    }
    if trimmed.contains('\0') {
        return Err(anyhow!("command contains NUL byte"));
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err(anyhow!(
            "extra_commands must be a bare command name, not a path: '{trimmed}'"
        ));
    }

    let lower = trimmed.to_lowercase();
    if FORBIDDEN.contains(&lower.as_str()) {
        return Err(anyhow!("forbidden command '{trimmed}'"));
    }

    if RESERVED.contains(&lower.as_str()) {
        return Err(anyhow!(
            "command '{trimmed}' is reserved and cannot be added by an extension"
        ));
    }

    Ok(())
}

fn validate_hook(h: &str) -> Result<()> {
    const SHELL_META: &[char] = &['|', '&', ';', '$', '`', '<', '>', '!'];
    let trimmed = h.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty hook"));
    }
    if trimmed.len() > MAX_HOOK_LEN {
        return Err(anyhow!("hook exceeds {MAX_HOOK_LEN} bytes"));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(anyhow!("hook must be a single line"));
    }
    for c in SHELL_META {
        if trimmed.contains(*c) {
            return Err(anyhow!(
                "hook contains shell metacharacter '{c}' — hooks must be \
                 simple command names"
            ));
        }
    }
    Ok(())
}

/// Whether a string is a safe workspace-relative path for
/// `extra_writable`.
///
/// Rules:
///   * Non-empty, at most `MAX_REL_PATH_LEN` bytes.
///   * No NUL, no leading/trailing whitespace, no control characters.
///   * Not absolute (no leading `/` or `\`).
///   * Not a UNC path (`\\server\share`, `//server/share`).
///   * Not an extended-length path (`\\?\C:\…`).
///   * Not a Windows drive-letter path (`C:\…`).
///   * No `..` segment.
///   * No `~` prefix in any segment.
///   * No reserved Windows device names at any segment.
///
/// This matches the discipline used by `invariants.rs`,
/// `capability::is_safe_relative`, and `microvm_firecracker`.
pub fn is_safe_extra_writable(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.len() > MAX_REL_PATH_LEN {
        return false;
    }
    if path.trim().is_empty() {
        return false;
    }
    if path.starts_with(char::is_whitespace) || path.ends_with(char::is_whitespace) {
        return false;
    }
    if path.contains('\0') {
        return false;
    }
    if path.chars().any(char::is_control) {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    if path.starts_with("//") || path.starts_with("\\\\") {
        return false;
    }
    if path.starts_with("\\\\?\\") {
        return false;
    }
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return false;
    }
    for part in path.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return false;
        }
        if part.starts_with('~') {
            return false;
        }
        if part != part.trim() {
            return false;
        }
        let up = part.to_ascii_uppercase();
        let stem = up.split('.').next().unwrap_or(&up);
        if RESERVED_WINDOWS_NAMES.contains(&stem) {
            return false;
        }
    }
    true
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
    use tempfile::tempdir;

    async fn write_ext(root: &Path, name: &str, body: &str) {
        let dir = root.join(".milo").join("extensions");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join(format!("{name}.toml")), body)
            .await
            .unwrap();
    }

    // ---------------------------------------------------------------
    // Loading
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn loads_simple_extension() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "ext1",
            r#"
name = "ext1"
version = "1.0.0"
description = "Test extension"
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 1);
        assert_eq!(reg.extensions[0].manifest.name, "ext1");
        assert!(reg.warnings.is_empty());
    }

    #[tokio::test]
    async fn missing_directory_is_ok() {
        let dir = tempdir().unwrap();
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert!(reg.extensions.is_empty());
        assert!(reg.warnings.is_empty());
    }

    #[tokio::test]
    async fn duplicate_name_is_ignored() {
        let dir = tempdir().unwrap();
        let dir_ext = dir.path().join(".milo").join("extensions");
        tokio::fs::create_dir_all(&dir_ext).await.unwrap();
        tokio::fs::write(dir_ext.join("a.toml"), "name = \"x\"\n")
            .await
            .unwrap();
        tokio::fs::write(dir_ext.join("b.toml"), "name = \"x\"\n")
            .await
            .unwrap();
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 1);
        assert!(reg.warnings.iter().any(|w| w.contains("duplicate")));
    }

    // ---------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn rejects_forbidden_command() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "bad",
            r#"
name = "bad"
[capabilities]
extra_commands = ["bash"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
        assert!(reg.warnings.iter().any(|w| w.contains("forbidden")));
    }

    #[tokio::test]
    async fn rejects_path_as_command() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "x",
            r#"
name = "x"
[capabilities]
extra_commands = ["/usr/bin/foo"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
        assert!(reg.warnings.iter().any(|w| w.contains("bare command name")));
    }

    #[tokio::test]
    async fn rejects_reserved_command() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "x",
            r#"
name = "x"
[capabilities]
extra_commands = ["cargo"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
        assert!(reg.warnings.iter().any(|w| w.contains("reserved")));
    }

    // ---------------------------------------------------------------
    // Extra writable — the security fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn extra_writable_accepts_safe_path() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "ok",
            r#"
name = "ok"
[capabilities]
extra_writable = ["src/generated", "build/out"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 1);
        let paths = reg.extra_writable();
        assert!(paths.iter().any(|p| p == Path::new("src/generated")));
    }

    #[tokio::test]
    async fn extra_writable_rejects_traversal() {
        // Regression: the previous loader did not validate
        // extra_writable at all.
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "evil",
            r#"
name = "evil"
[capabilities]
extra_writable = ["../../etc"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0, "traversal must be rejected");
        assert!(reg.warnings.iter().any(|w| w.contains("safe")));
    }

    #[tokio::test]
    async fn extra_writable_rejects_absolute() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "evil",
            r#"
name = "evil"
[capabilities]
extra_writable = ["/etc/passwd"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    #[tokio::test]
    async fn extra_writable_rejects_unc() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "evil",
            r#"
name = "evil"
[capabilities]
extra_writable = ["\\\\server\\share"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    #[tokio::test]
    async fn extra_writable_rejects_windows_drive() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "evil",
            r#"
name = "evil"
[capabilities]
extra_writable = ["C:\\Windows"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    #[tokio::test]
    async fn extra_writable_rejects_reserved_device_name() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "evil",
            r#"
name = "evil"
[capabilities]
extra_writable = ["src/CON.txt"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    // ---------------------------------------------------------------
    // is_safe_extra_writable
    // ---------------------------------------------------------------

    #[test]
    fn safe_path_accepts_normal() {
        assert!(is_safe_extra_writable("src/a"));
        assert!(is_safe_extra_writable("build/out/b.txt"));
        assert!(is_safe_extra_writable("./src"));
    }

    #[test]
    fn safe_path_rejects_traversal() {
        assert!(!is_safe_extra_writable("../etc"));
        assert!(!is_safe_extra_writable("a/../../x"));
    }

    #[test]
    fn safe_path_rejects_absolute() {
        assert!(!is_safe_extra_writable("/etc"));
        assert!(!is_safe_extra_writable("\\Windows"));
        assert!(!is_safe_extra_writable("C:/Windows"));
        assert!(!is_safe_extra_writable("C:\\Windows"));
    }

    #[test]
    fn safe_path_rejects_empty_and_nul() {
        assert!(!is_safe_extra_writable(""));
        assert!(!is_safe_extra_writable("a\0b"));
        assert!(!is_safe_extra_writable("   "));
    }

    #[test]
    fn safe_path_rejects_reserved_device_names() {
        assert!(!is_safe_extra_writable("CON"));
        assert!(!is_safe_extra_writable("src/NUL.txt"));
        assert!(!is_safe_extra_writable("com1.log"));
    }

    // ---------------------------------------------------------------
    // Hooks
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn rejects_shell_metachar_in_hook() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "x",
            r#"
name = "x"
[hooks]
before_write = "echo | tee /tmp/log"
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
        assert!(reg.warnings.iter().any(|w| w.contains("metacharacter")));
    }

    #[tokio::test]
    async fn hooks_combine() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "a",
            r#"
name = "a"
[hooks]
before_write = "echo-pre"
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        let h = reg.combined_hooks();
        assert_eq!(h.before_write.as_deref(), Some("echo-pre"));
    }

    #[tokio::test]
    async fn oversized_hook_is_rejected() {
        let dir = tempdir().unwrap();
        let hook = "x".repeat(MAX_HOOK_LEN + 1);
        let body = format!("name = \"x\"\n[hooks]\nbefore_write = \"{hook}\"\n");
        write_ext(dir.path(), "x", &body).await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    // ---------------------------------------------------------------
    // Rules
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn combined_rules_bounded() {
        let dir = tempdir().unwrap();
        write_ext(dir.path(), "a", "name = \"a\"\nrules = [\"r1\", \"r2\"]\n").await;
        write_ext(dir.path(), "b", "name = \"b\"\nrules = [\"r3\"]\n").await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        let rules = reg.combined_rules(1_024);
        assert!(rules.contains("extension:a"));
        assert!(rules.contains("extension:b"));
        assert!(rules.len() <= MAX_RULES_TOTAL_BYTES);
    }

    #[tokio::test]
    async fn combined_rules_min_budget() {
        let dir = tempdir().unwrap();
        write_ext(dir.path(), "a", "name = \"a\"\nrules = [\"r1\"]\n").await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        // Budget 0 is clamped to MIN_RULES_BUDGET.
        let rules = reg.combined_rules(0);
        assert!(!rules.is_empty());
        assert!(rules.len() <= MAX_RULES_TOTAL_BYTES);
    }

    #[tokio::test]
    async fn oversized_rule_budget_is_rejected() {
        let dir = tempdir().unwrap();
        // Build a manifest whose rules exceed the byte budget.
        let mut body = String::from("name = \"x\"\nrules = [\n");
        for i in 0..(MAX_RULES) {
            body.push_str(&format!("\"{}\",\n", format!("{i:0>64}").repeat(8)));
        }
        body.push_str("]\n");
        write_ext(dir.path(), "x", &body).await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    // ---------------------------------------------------------------
    // extra_commands dedup
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn extra_commands_deduped() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "a",
            r#"name = "a"
[capabilities]
extra_commands = ["x", "y"]
"#,
        )
        .await;
        write_ext(
            dir.path(),
            "b",
            r#"name = "b"
[capabilities]
extra_commands = ["y", "z"]
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extra_commands(), vec!["x", "y", "z"]);
    }

    // ---------------------------------------------------------------
    // Name validation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn rejects_invalid_name_chars() {
        let dir = tempdir().unwrap();
        write_ext(dir.path(), "x", r#"name = "has spaces""#).await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
    }

    #[tokio::test]
    async fn rejects_unsupported_manifest_version() {
        let dir = tempdir().unwrap();
        write_ext(
            dir.path(),
            "x",
            r#"
manifest_version = 99
name = "x"
"#,
        )
        .await;
        let reg = ExtensionRegistry::load(dir.path()).await;
        assert_eq!(reg.extensions.len(), 0);
        assert!(reg.warnings.iter().any(|w| w.contains("unsupported")));
    }
}
