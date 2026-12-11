// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Project instruction loader. Reads every `AGENTS.md` found while walking
// from the workspace root up to the filesystem root, plus
// `<workspace>/.milo/AGENTS.md`. The result is injected into the system
// prompt.
//
// Ordering: least specific first. So `/AGENTS.md` appears before
// `/repo/AGENTS.md` before `/repo/sub/AGENTS.md`. The model sees the
// most specific instructions last, which matches how people read rules:
// local overrides global.
//
// No parsing beyond size-limit and UTF-8 validation. AGENTS.md is prose
// the model reads; it is not a configuration format.

use anyhow::Result;
use std::path::{Path, PathBuf};

const MAX_TOTAL_BYTES: usize = 16 * 1024;
const MAX_FILES: usize = 16;

#[derive(Debug, Clone, Default)]
pub struct ProjectInstructions {
    pub sources: Vec<String>,
    pub content: String,
}

impl ProjectInstructions {
    pub async fn load(root: &Path) -> Result<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();

        // 1. Walk up from the workspace root to the filesystem root,
        //    collecting every AGENTS.md. Reverse so root-most is first.
        let mut cur: Option<&Path> = Some(root);
        let mut ancestors: Vec<PathBuf> = Vec::new();
        while let Some(p) = cur {
            let candidate = p.join("AGENTS.md");
            if candidate.is_file() {
                ancestors.push(candidate);
            }
            cur = p.parent();
        }
        ancestors.reverse();
        candidates.extend(ancestors);

        // 2. `.milo/AGENTS.md` wins over the workspace-root AGENTS.md.
        let milo_md = root.join(".milo").join("AGENTS.md");
        if milo_md.is_file() {
            candidates.push(milo_md);
        }

        // 2b. `.code/AGENTS.md` + `.code/MEMORY.md` — the current
        //     canonical project-memory location. Appended last, so
        //     the most specific instructions win, per the ordering
        //     rule above.
        for name in ["AGENTS.md", "MEMORY.md"] {
            let code_md = root.join(".code").join(name);
            if code_md.is_file() {
                candidates.push(code_md);
            }
        }

        // 3. If the workspace itself is not the root, also look for a
        //    workspace-local AGENTS.md (already covered above) — the
        //    walk-up covers this.
        let _ = &candidates;

        candidates.truncate(MAX_FILES);

        let mut out = Self::default();

        for path in candidates {
            let bytes = match tokio::fs::read(&path).await {
                Ok(b) => b,
                Err(e) => {
                    out.sources
                        .push(format!("{} (skipped: {e})", path.display()));
                    continue;
                }
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                out.sources
                    .push(format!("{} (skipped: not utf8)", path.display()));
                continue;
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }

            let remaining = MAX_TOTAL_BYTES.saturating_sub(out.content.len());
            if remaining == 0 {
                out.sources
                    .push(format!("{} (skipped: budget)", path.display()));
                break;
            }

            // Reserve space for the separator we may add.
            let separator_len = if out.content.is_empty() { 0 } else { 7 };
            let budget_for_slice = remaining.saturating_sub(separator_len);
            let take = trimmed.len().min(budget_for_slice);
            let mut cut = take;
            while cut > 0 && !trimmed.is_char_boundary(cut) {
                cut -= 1;
            }
            let slice = trimmed.get(..cut).unwrap_or_default();
            if slice.is_empty() {
                out.sources
                    .push(format!("{} (skipped: budget)", path.display()));
                break;
            }

            if !out.content.is_empty() {
                out.content.push_str("\n\n---\n\n");
            }
            out.content.push_str(slice);
            out.sources.push(path.display().to_string());
        }

        Ok(out)
    }

    /// Wraps the content in the standard system-prompt block.
    pub fn to_system_block(&self) -> String {
        if self.content.trim().is_empty() {
            return String::new();
        }
        format!(
            "<project_instructions sources=\"{}\">\n{}\n</project_instructions>",
            self.sources.join(","),
            self.content
        )
    }

    /// Returns the number of files that contributed content.
    pub fn source_count(&self) -> usize {
        self.sources
            .iter()
            .filter(|s| !s.contains("skipped"))
            .count()
    }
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

    #[tokio::test]
    async fn loads_workspace_agents_md() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("AGENTS.md"), "Rule: always use tabs").unwrap();
        let pi = ProjectInstructions::load(dir.path()).await.unwrap();
        assert!(pi.content.contains("tabs"));
        assert!(pi.source_count() >= 1);
    }

    #[tokio::test]
    async fn loads_milo_agents_md_after_root() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("AGENTS.md"), "ROOT-MARKER").unwrap();
        let milo = dir.path().join(".milo");
        std::fs::create_dir(&milo).unwrap();
        std::fs::write(milo.join("AGENTS.md"), "MILO-MARKER").unwrap();

        let pi = ProjectInstructions::load(dir.path()).await.unwrap();
        assert!(pi.content.contains("ROOT-MARKER"));
        assert!(pi.content.contains("MILO-MARKER"));

        // .milo must come after the root so it wins on conflict.
        let root_pos = pi.content.find("ROOT-MARKER").unwrap();
        let milo_pos = pi.content.find("MILO-MARKER").unwrap();
        assert!(root_pos < milo_pos, "root must be first, .milo last");
    }

    #[tokio::test]
    async fn walks_up_ancestors() {
        // /tmp/xxx/AGENTS.md and /tmp/xxx/sub/AGENTS.md: both must load,
        // ancestor first.
        let dir = tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("AGENTS.md"), "ANCESTOR").unwrap();
        std::fs::write(sub.join("AGENTS.md"), "WORKSPACE").unwrap();

        let pi = ProjectInstructions::load(&sub).await.unwrap();
        let a = pi.content.find("ANCESTOR").expect("ancestor must load");
        let w = pi.content.find("WORKSPACE").expect("workspace must load");
        assert!(a < w, "ancestor must come before workspace");
    }

    #[tokio::test]
    async fn missing_files_yield_empty() {
        let dir = tempdir().unwrap();
        // Guarantee there is no AGENTS.md in any ancestor by using a
        // subdir of a fresh tempdir.
        let sub = dir.path().join("nothing");
        std::fs::create_dir(&sub).unwrap();
        let pi = ProjectInstructions::load(&sub).await.unwrap();
        assert!(pi.content.is_empty());
    }

    #[tokio::test]
    async fn budget_is_respected() {
        let dir = tempdir().unwrap();
        let big = "x".repeat(64 * 1024);
        std::fs::write(dir.path().join("AGENTS.md"), big).unwrap();
        let pi = ProjectInstructions::load(dir.path()).await.unwrap();
        assert!(pi.content.len() <= MAX_TOTAL_BYTES);
    }

    #[tokio::test]
    async fn respects_utf8_boundary_on_truncation() {
        let dir = tempdir().unwrap();
        // Lots of multibyte chars, so a naive byte truncation would split.
        let big = "ü".repeat(20 * 1024);
        std::fs::write(dir.path().join("AGENTS.md"), big).unwrap();
        let pi = ProjectInstructions::load(dir.path()).await.unwrap();
        // Must be valid UTF-8 (String guarantees) and within budget.
        assert!(pi.content.len() <= MAX_TOTAL_BYTES);
        // And must not contain a broken char (no way to test directly,
        // but the construction wouldn't compile otherwise).
        let _ = pi.to_system_block();
    }

    #[test]
    fn to_system_block_empty_when_no_content() {
        let pi = ProjectInstructions::default();
        assert!(pi.to_system_block().is_empty());
    }

    #[test]
    fn to_system_block_wraps() {
        let pi = ProjectInstructions {
            sources: vec!["AGENTS.md".into()],
            content: "hello".into(),
        };
        let s = pi.to_system_block();
        assert!(s.contains("<project_instructions"));
        assert!(s.contains("hello"));
        assert!(s.contains("AGENTS.md"));
    }

    #[test]
    fn source_count_excludes_skipped() {
        let pi = ProjectInstructions {
            sources: vec![
                "a/AGENTS.md".into(),
                "b/AGENTS.md (skipped: not utf8)".into(),
                "c/AGENTS.md".into(),
            ],
            content: "x".into(),
        };
        assert_eq!(pi.source_count(), 2);
    }
}
