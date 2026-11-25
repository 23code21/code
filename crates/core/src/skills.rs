// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Skills — codified, reusable workflows.
//
// A skill is a directory containing a `SKILL.md` file with machine-
// readable front-matter (name, version, description) followed by
// Markdown instructions, plus optional supporting files
// (`scripts/`, `references/`, examples). Skills are the local-first
// answer to Codex-Skills/CLAUDE.md-style workflow bundles: versioned
// prompt packs the agent can load deterministically instead of
// re-deriving procedure from scratch every run.
//
// Layout:
//
//     <skills-root>/<pack-dir>/SKILL.md
//     <skills-root>/<pack-dir>/scripts/…      (optional)
//     <skills-root>/<pack-dir>/references/…   (optional)
//
// `SKILL.md` format:
//
//     ---
//     name: my-skill
//     version: 1.0.0
//     description: One line saying what this skill does.
//     ---
//     # Markdown instructions…
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; all strings byte-capped.
//   4. Loading is best-effort: an invalid pack produces a warning,
//      never a failure. `load` on a missing root yields an empty
//      registry, not an error.
//   5. Deterministic: same directories → same registry, same
//      fingerprint, byte for byte (sorted traversal, sorted maps).
//   6. Fail-closed paths: pack directories never escape the root
//      (no symlinks followed, no `..` in stored paths), duplicate
//      skill names resolve first-sorted-wins with a warning.
//   7. Licenses/attribution: a pack may ship its own LICENSE file;
//      the loader does not interpret it, only lists it.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of `SkillPack`/`SkillRegistry` serialization.
pub const SCHEMA_VERSION: u32 = 1;

/// File name that marks a skill pack directory.
pub const SKILL_FILE: &str = "SKILL.md";

/// Maximum skill packs per registry.
pub const MAX_SKILLS: usize = 256;

/// Maximum bytes of a `SKILL.md` file (front-matter + body).
pub const MAX_SKILL_FILE_BYTES: u64 = 256 * 1024;

/// Maximum bytes of the instruction body after front-matter.
pub const MAX_SKILL_BODY_BYTES: usize = 128 * 1024;

/// Maximum bytes of a rendered skill prompt.
pub const MAX_SKILL_RENDER_BYTES: usize = 32 * 1024;

/// Maximum skill name length.
pub const MAX_SKILL_NAME_LEN: usize = 64;

/// Maximum skill version length.
pub const MAX_SKILL_VERSION_LEN: usize = 32;

/// Maximum skill description length.
pub const MAX_SKILL_DESCRIPTION_LEN: usize = 512;

/// Maximum supporting files listed per pack.
pub const MAX_SKILL_FILES: usize = 64;

/// Maximum warnings per load.
pub const MAX_SKILL_WARNINGS: usize = 128;

/// Maximum walk depth under the skills root.
pub const MAX_SKILL_DEPTH: usize = 3;

/// Maximum directories visited per load (memory bound).
pub const MAX_SKILL_DIRS: usize = 4_096;

// ============================================================================
// SKILL PACK
// ============================================================================

/// A loaded, validated skill pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillPack {
    pub schema: u32,
    pub name: String,
    pub version: String,
    pub description: String,
    /// Instruction body (Markdown), byte-capped at load.
    pub body: String,
    /// Pack directory name (for humans; not identity — `name` is).
    pub dir_name: String,
    /// Supporting files, workspace-relative within the pack,
    /// sorted. Symlinks and escaped paths are never listed.
    pub files: Vec<String>,
}

impl SkillPack {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!("skill schema mismatch: {}", self.schema));
        }
        validate_name(&self.name)?;
        validate_version(&self.version)?;
        validate_description(&self.description)?;
        if self.body.len() > MAX_SKILL_BODY_BYTES {
            return Err(anyhow!("skill '{}' body exceeds cap", self.name));
        }
        if self.body.contains('\0') {
            return Err(anyhow!("skill '{}' body contains NUL", self.name));
        }
        if self.files.len() > MAX_SKILL_FILES {
            return Err(anyhow!("skill '{}' lists too many files", self.name));
        }
        Ok(())
    }

    /// Render the skill as agent instructions, bounded. The header
    /// pins name + version so the model cannot silently substitute
    /// a different skill's text.
    pub fn render_prompt(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# Skill: {} v{}\n{}\n\n",
            self.name, self.version, self.description
        ));
        out.push_str(&self.body);
        truncate_string(out, MAX_SKILL_RENDER_BYTES)
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SKILL_NAME_LEN {
        return Err(anyhow!("skill name length out of range"));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('-');
    if !first.is_ascii_alphanumeric() {
        return Err(anyhow!("skill name must start alphanumeric: '{name}'"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(anyhow!("skill name must be [a-z0-9-]: '{name}'"));
    }
    if name != name.to_ascii_lowercase() {
        return Err(anyhow!("skill name must be lowercase: '{name}'"));
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<()> {
    if version.is_empty() || version.len() > MAX_SKILL_VERSION_LEN {
        return Err(anyhow!("skill version length out of range"));
    }
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
    {
        return Err(anyhow!("skill version has illegal chars: '{version}'"));
    }
    Ok(())
}

fn validate_description(description: &str) -> Result<()> {
    if description.trim().is_empty() || description.len() > MAX_SKILL_DESCRIPTION_LEN {
        return Err(anyhow!("skill description length out of range"));
    }
    if description
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(anyhow!("skill description has control chars"));
    }
    Ok(())
}

// ============================================================================
// FRONT-MATTER PARSER
// ============================================================================

/// Parsed front-matter: (name, version, description, body, warnings).
/// Hand-rolled `key: value` lines — no YAML dependency, no surprises.
/// Unknown keys produce warnings, never errors.
fn parse_skill_file(text: &str) -> Result<(String, String, String, String, Vec<String>)> {
    let mut warnings: Vec<String> = Vec::new();
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    if first.trim() != "---" {
        return Err(anyhow!(
            "SKILL.md must start with a '---' front-matter fence"
        ));
    }
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut description: Option<String> = None;
    let mut closed = false;
    for line in lines.by_ref() {
        if line.trim() == "---" {
            closed = true;
            break;
        }
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let Some(colon) = line.find(':') else {
            warnings.push(truncate_string(
                format!("ignoring malformed header line: '{line}'"),
                256,
            ));
            continue;
        };
        let (key, value) = line.split_at(colon);
        let key = key.trim().to_ascii_lowercase();
        let value = value.get(1..).unwrap_or_default().trim().to_string();
        match key.as_str() {
            "name" => name = Some(value),
            "version" => version = Some(value),
            "description" => description = Some(value),
            other => warnings.push(truncate_string(
                format!("ignoring unknown header '{other}'"),
                256,
            )),
        }
        if warnings.len() >= 16 {
            break;
        }
    }
    if !closed {
        return Err(anyhow!("SKILL.md front-matter never closed with '---'"));
    }
    let name = name
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("SKILL.md misses 'name'"))?;
    let version = version
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("SKILL.md misses 'version'"))?;
    let description = description
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("SKILL.md misses 'description'"))?;
    let body: String = lines.collect::<Vec<_>>().join("\n");
    let body = truncate_string(body.trim().to_string(), MAX_SKILL_BODY_BYTES);
    Ok((name, version, description, body, warnings))
}

// ============================================================================
// REGISTRY
// ============================================================================

/// A loaded skill set: packs by name (sorted), load warnings, stats.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRegistry {
    pub schema: u32,
    pub packs: BTreeMap<String, SkillPack>,
    pub warnings: Vec<String>,
    pub dirs_scanned: u64,
}

impl SkillRegistry {
    pub fn empty() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            packs: BTreeMap::new(),
            warnings: Vec::new(),
            dirs_scanned: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.packs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&SkillPack> {
        self.packs.get(name)
    }

    /// Deterministic fingerprint over (name, version, body), sorted.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-skills-v1\x00");
        for (name, pack) in &self.packs {
            h.update(name.as_bytes());
            h.update(b"\x00");
            h.update(pack.version.as_bytes());
            h.update(b"\x00");
            h.update(pack.body.as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    /// Render every skill prompt, in name order, bounded in total.
    /// For injecting a skill set into an agent system prompt.
    pub fn render_all(&self, max_bytes: usize) -> String {
        let mut out = String::new();
        for pack in self.packs.values() {
            if out.len() >= max_bytes {
                break;
            }
            out.push_str(&pack.render_prompt());
            out.push_str("\n---\n");
        }
        truncate_string(out, max_bytes)
    }

    /// Load every skill pack under `root`. Best-effort: invalid
    /// packs warn, a missing root yields an empty registry.
    /// Synchronous local reads, all byte-capped.
    pub fn load(root: &Path) -> Self {
        let mut reg = Self::empty();
        let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        if !canon_root.is_dir() {
            return reg;
        }
        // Depth-limited walk, sorted for determinism.
        let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.clone(), 0)];
        let mut visited: Vec<PathBuf> = Vec::new();
        let mut pack_dirs: Vec<PathBuf> = Vec::new();
        'walk: while let Some((dir, depth)) = stack.pop() {
            // A silent `break` here would let the surface report "no
            // skills" as a conclusion when the search simply stopped
            // early. The pack cap already warns; these two did not, and
            // `dirs_scanned` is the only trace a caller could infer them
            // from.
            if depth > MAX_SKILL_DEPTH || visited.len() >= MAX_SKILL_DIRS {
                reg.warn(format!(
                    "skill search stopped early at depth {}/{} after {} directories; packs below that depth were not looked for",
                    depth, MAX_SKILL_DEPTH, visited.len()
                ));
                break 'walk;
            }
            if visited.iter().any(|d| d == &dir) {
                continue;
            }
            visited.push(dir.clone());
            reg.dirs_scanned = reg.dirs_scanned.saturating_add(1);
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            let mut has_skill = false;
            for path in &entries {
                if path.is_symlink() {
                    continue;
                }
                if path.is_file() && path.file_name().and_then(|n| n.to_str()) == Some(SKILL_FILE) {
                    has_skill = true;
                }
            }
            if has_skill {
                pack_dirs.push(dir.clone());
                continue;
            }
            if depth < MAX_SKILL_DEPTH {
                for path in entries {
                    if path.is_dir() && !path.is_symlink() {
                        stack.push((path, depth.saturating_add(1)));
                    }
                }
            }
        }
        pack_dirs.sort();
        for dir in pack_dirs {
            if reg.packs.len() >= MAX_SKILLS {
                reg.warn(format!("skill cap reached at {MAX_SKILLS}; rest skipped"));
                break;
            }
            // Containment: walk roots are canonical and symlink-free
            // by construction; re-check anyway (fail-closed).
            if !dir.starts_with(&canon_root) {
                continue;
            }
            match Self::load_pack(&dir) {
                Ok((pack, mut pack_warnings)) => {
                    if reg.packs.contains_key(&pack.name) {
                        reg.warn(format!(
                            "duplicate skill '{}' in '{}': first-sorted wins",
                            pack.name,
                            dir.display()
                        ));
                        continue;
                    }
                    reg.warnings.append(&mut pack_warnings);
                    reg.packs.insert(pack.name.clone(), pack);
                }
                Err(e) => reg.warn(format!("skipping '{}': {e:#}", dir.display())),
            }
        }
        reg.warnings.truncate(MAX_SKILL_WARNINGS);
        reg
    }

    fn load_pack(dir: &Path) -> Result<(SkillPack, Vec<String>)> {
        let file = dir.join(SKILL_FILE);
        let meta = std::fs::metadata(&file).map_err(|e| anyhow!("stat SKILL.md: {e}"))?;
        if !meta.is_file() || meta.len() > MAX_SKILL_FILE_BYTES {
            return Err(anyhow!("SKILL.md missing or oversized"));
        }
        let text = std::fs::read_to_string(&file).map_err(|e| anyhow!("read SKILL.md: {e}"))?;
        if text.contains('\0') {
            return Err(anyhow!("SKILL.md contains NUL"));
        }
        let (name, version, description, body, warnings) = parse_skill_file(&text)?;
        validate_name(&name)?;
        validate_version(&version)?;
        validate_description(&description)?;
        let dir_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("skill")
            .to_string();
        let files = list_pack_files(dir);
        let pack = SkillPack {
            schema: SCHEMA_VERSION,
            name,
            version,
            description,
            body,
            dir_name: truncate_string(dir_name, 128),
            files,
        };
        pack.validate()?;
        Ok((pack, warnings))
    }

    fn warn(&mut self, w: String) {
        if self.warnings.len() < MAX_SKILL_WARNINGS {
            self.warnings.push(truncate_string(w, 512));
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!("skill registry schema mismatch"));
        }
        if self.packs.len() > MAX_SKILLS {
            return Err(anyhow!("too many skills"));
        }
        for pack in self.packs.values() {
            pack.validate()?;
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "skills: {} pack(s) from {} dir(s), fingerprint {}\n",
            self.packs.len(),
            self.dirs_scanned,
            self.fingerprint()
                .get(..16.min(self.fingerprint().len()))
                .unwrap_or_default()
        ));
        for pack in self.packs.values() {
            out.push_str(&format!(
                "  {} v{} — {}\n",
                pack.name, pack.version, pack.description
            ));
        }
        if !self.warnings.is_empty() {
            out.push_str(&format!("  ({} warning(s))\n", self.warnings.len()));
        }
        truncate_string(out, 8192)
    }
}

/// List supporting files inside a pack dir (relative, sorted,
/// bounded). Never follows symlinks, never escapes.
fn list_pack_files(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = stack.pop() {
        if depth > 2 || out.len() >= MAX_SKILL_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if path.is_symlink() {
                continue;
            }
            if path.is_dir() {
                stack.push((path, depth.saturating_add(1)));
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some(SKILL_FILE) {
                continue;
            }
            let Ok(rel) = path.strip_prefix(dir) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            if rel.is_empty() || rel.contains("..") || rel.len() > 256 {
                continue;
            }
            out.push(rel);
            if out.len() >= MAX_SKILL_FILES {
                break;
            }
        }
    }
    out.sort();
    out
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

    fn write_pack(root: &Path, dir: &str, skill_md: &str) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(SKILL_FILE), skill_md).unwrap();
    }

    const GOOD: &str = "---\nname: review-queue\nversion: 1.2.0\ndescription: Review diffs fast.\n---\n# Review\nLook at diffs.\n";

    #[test]
    fn parse_valid_front_matter() {
        let (n, v, d, b, w) = parse_skill_file(GOOD).unwrap();
        assert_eq!(n, "review-queue");
        assert_eq!(v, "1.2.0");
        assert_eq!(d, "Review diffs fast.");
        assert!(b.contains("Look at diffs."));
        assert!(w.is_empty());
    }

    #[test]
    fn parse_rejects_missing_fence_and_fields() {
        assert!(parse_skill_file("# no fence\n").is_err());
        assert!(parse_skill_file("---\nname: x\n---\nbody\n").is_err());
        assert!(parse_skill_file("---\nname: x\nversion: 1\n---\n").is_err());
        assert!(
            parse_skill_file("---\nname: x\nversion: 1\ndescription: d\nbody without close")
                .is_err()
        );
    }

    #[test]
    fn parse_tolerates_unknown_headers_with_warning() {
        let text = "---\nname: x\nversion: 1\ndescription: d\nlicense: MIT\n---\nbody\n";
        let (_, _, _, _, w) = parse_skill_file(text).unwrap();
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn name_version_description_rules() {
        assert!(validate_name("ok-name-1").is_ok());
        assert!(validate_name("UPPER").is_err());
        assert!(validate_name("-lead").is_err());
        assert!(validate_name("has space").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_version("1.2.3-rc1").is_ok());
        assert!(validate_version("v 1").is_err());
        assert!(validate_description("does things").is_ok());
        assert!(validate_description("   ").is_err());
    }

    #[test]
    fn registry_loads_packs_and_skips_bad_dirs() {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a", GOOD);
        write_pack(
            dir.path(),
            "b",
            "---\nname: second\nversion: 0.1.0\ndescription: Second skill.\n---\nBody.\n",
        );
        write_pack(dir.path(), "bad", "no fence here\n");
        std::fs::create_dir_all(dir.path().join("empty")).unwrap();
        let reg = SkillRegistry::load(dir.path());
        assert_eq!(reg.len(), 2);
        assert!(reg.get("review-queue").is_some());
        assert!(reg.get("second").is_some());
        assert!(reg.warnings.iter().any(|w| w.contains("bad")));
        reg.validate().unwrap();
    }

    #[test]
    fn registry_duplicate_name_first_sorted_wins() {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a-first", GOOD);
        write_pack(dir.path(), "z-second", GOOD);
        let reg = SkillRegistry::load(dir.path());
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.get("review-queue").unwrap().dir_name, "a-first");
        assert!(reg.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn registry_missing_root_is_empty_not_error() {
        let reg = SkillRegistry::load(Path::new("/nonexistent-milo-skills-xyz"));
        assert!(reg.is_empty());
        reg.validate().unwrap();
    }

    #[test]
    fn render_prompt_pins_name_version_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a", GOOD);
        let reg = SkillRegistry::load(dir.path());
        let p = reg.get("review-queue").unwrap().render_prompt();
        assert!(p.starts_with("# Skill: review-queue v1.2.0"));
        assert!(p.len() <= MAX_SKILL_RENDER_BYTES);
    }

    #[test]
    fn fingerprint_is_deterministic_and_content_sensitive() {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a", GOOD);
        let a = SkillRegistry::load(dir.path());
        let b = SkillRegistry::load(dir.path());
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 64);
        std::fs::write(
            dir.path().join("a").join(SKILL_FILE),
            GOOD.replace("Look at diffs.", "Look carefully."),
        )
        .unwrap();
        let c = SkillRegistry::load(dir.path());
        assert_ne!(a.fingerprint(), c.fingerprint());
    }

    #[test]
    fn pack_files_list_skips_symlinks_and_skill_md() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            write_pack(dir.path(), "a", GOOD);
            std::fs::write(dir.path().join("a").join("notes.md"), "hi").unwrap();
            std::os::unix::fs::symlink("notes.md", dir.path().join("a").join("link.md")).unwrap();
            let reg = SkillRegistry::load(dir.path());
            let pack = reg.get("review-queue").unwrap();
            assert_eq!(pack.files, vec!["notes.md".to_string()]);
        }
        #[cfg(not(unix))]
        {
            let dir = tempfile::tempdir().unwrap();
            write_pack(dir.path(), "a", GOOD);
            std::fs::write(dir.path().join("a").join("notes.md"), "hi").unwrap();
            let reg = SkillRegistry::load(dir.path());
            let pack = reg.get("review-queue").unwrap();
            assert_eq!(pack.files, vec!["notes.md".to_string()]);
        }
    }

    #[test]
    fn render_all_is_bounded_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "b-pack", &GOOD.replace("review-queue", "zebra"));
        write_pack(dir.path(), "a-pack", GOOD);
        let reg = SkillRegistry::load(dir.path());
        let out = reg.render_all(200);
        assert!(out.len() <= 200);
        assert!(out.find("review-queue").unwrap() < out.find("zebra").unwrap());
    }

    #[test]
    fn shipped_docs_skills_load_clean() {
        // Self-hosting: the packs shipped in `docs/skills/` must load
        // with zero warnings — they are the format's reference.
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest.join("../../docs/skills");
        if !root.is_dir() {
            return;
        }
        let reg = SkillRegistry::load(&root);
        assert!(reg.get("review-queue").is_some());
        assert!(reg.get("commit-hygiene").is_some());
        assert!(reg.get("bench-run").is_some());
        assert!(
            reg.warnings.is_empty(),
            "shipped skills must warn about nothing: {:?}",
            reg.warnings
        );
        reg.validate().unwrap();
    }
}
