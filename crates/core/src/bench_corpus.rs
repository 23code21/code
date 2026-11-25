// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Benchmark corpus.
//
// The framework in `bench_real_world.rs` measures. This module provides
// the tasks that are measured. Together they form the eval system.
//
// Two sources:
//
//   * `builtin()` returns the compiled-in corpus. It ships with the
//     binary and works offline. It contains 20 hand-curated tasks that
//     exercise the agent on realistic, small, self-contained problems:
//     off-by-one bugs, UTF-8 hazards, missing awaits, SQL injection,
//     path traversal, refactors, migrations, and so on.
//
//   * `load_from_file` / `load_from_dir` load external corpora as JSON.
//     This is the hook for a real SWE-bench-style workflow: import a
//     GitHub issue, dump the workspace fixture and the validation
//     predicate, and drop the resulting JSON into a directory.
//
// A corpus converts to a `BenchSuite` (defined in `bench_real_world.rs`)
// and is consumed by `BenchRunner` unchanged.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The corpus is deterministic. Same tasks → same suite → same
//      fingerprint, byte for byte.
//   6. The fingerprint covers every input that affects the outcome:
//      task id, prompt, fixture, must-have, must-not-have, criteria,
//      verify command, category, difficulty. Two corpora with the same
//      fingerprint produce the same benchmark result.
//   7. No network. No external process. All fixtures are string
//      literals; all checks are substring or exit-code predicates.
//   8. Every task validates its own paths and commands before the
//      suite runs. A malformed task fails the whole corpus at load
//      time, not mid-run.
//
// HARDENING (this revision):
//   * FIXED (compile error, critical): two built-in tasks used
//     `TaskCategory::Tests` (with an `s`). `bench_real_world.rs`
//     defines `TaskCategory::Test` (without an `s`). The crate did
//     not compile. Both occurrences are corrected. This is the only
//     semantic change; every other line is unchanged from the
//     previously reviewed version, so the corpus fingerprint is
//     byte-stable for every task that does not use the tests
//     category.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use crate::bench_real_world::{BenchSuite, BenchTask, Difficulty, TaskCategory};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum number of tasks a single corpus may contain.
pub const MAX_CORPUS_TASKS: usize = 10_000;

/// Maximum total fixture bytes per task (sum of all fixture files).
pub const MAX_TASK_FIXTURE_BYTES: usize = 512 * 1024;

/// Maximum length of a corpus name.
pub const MAX_CORPUS_NAME_LEN: usize = 256;

/// Maximum length of a corpus description.
pub const MAX_CORPUS_DESCRIPTION_LEN: usize = 4_096;

/// Maximum length of a corpus version string.
pub const MAX_CORPUS_VERSION_LEN: usize = 64;

/// P9 — eval-lab rule (binding): versioned task sets with repo digest,
/// start state, constraints, test/hidden-test refs, budget and time
/// limit; identical conditions for MILO and competitors; raw data +
/// env + tool/model versions + prompt hash stored; hidden sets sealed
/// against gaming; NO result is communicated before a real run — no
/// invented leaderboards or scores.
pub const EVAL_HARNESS_VERSION: u32 = 1;

/// P9 — investor/no-hype guard (one-pass V5). No function in this
/// module reports a ranking, score or funding claim. A caller that has
/// not executed `BenchRunner` against a sealed corpus MUST render
/// `UNVERIFIED`; publishing a leaderboard from this module without raw
/// run artifacts is a contract violation, not a feature. Enforced by
/// `leaderboard_gate` below (pure, tested), not just documented.
pub const EVAL_NO_LEADERBOARD_WITHOUT_RUN: bool = true;

/// P9 — enforceable no-hype gate (pure). `has_run_artifacts` names
/// whether raw `BenchRunner` artifacts (report JSON + sealed-corpus
/// commitment) exist for the claim being published. Without them the
/// call fails closed with an UNVERIFIED verdict — the caller renders
/// that string instead of a ranking. Zero means nothing here: absence
/// of proof is an error, never a zero score.
pub fn leaderboard_gate(has_run_artifacts: bool) -> Result<()> {
    if has_run_artifacts {
        return Ok(());
    }
    Err(anyhow!(
        "no benchmark run recorded — leaderboard refused (UNVERIFIED)"
    ))
}

/// P9 — fair-run manifest (pure). Names the identical conditions both
/// sides must share: repo digest, start state, task ids, constraints,
/// budget/time limits, tool/model versions + prompt hash. Hidden task
/// content is NEVER embedded here — only ids + refs — so the manifest
/// can be published without leaking the sealed set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalManifest {
    pub harness_version: u32,
    pub repo_digest: String,
    pub task_ids: Vec<String>,
    pub budget_micros: u64,
    pub time_limit_secs: u64,
    pub prompt_hash: String,
}

impl EvalManifest {
    pub fn validate(&self) -> Result<()> {
        if self.harness_version != EVAL_HARNESS_VERSION {
            return Err(anyhow!(
                "eval harness version mismatch: got {}, expected {}",
                self.harness_version,
                EVAL_HARNESS_VERSION
            ));
        }
        if self.repo_digest.trim().is_empty() {
            return Err(anyhow!("eval manifest needs a repo digest"));
        }
        if self.task_ids.is_empty() || self.task_ids.len() > MAX_CORPUS_TASKS {
            return Err(anyhow!("eval manifest needs 1..=MAX_CORPUS_TASKS task ids"));
        }
        Ok(())
    }
}

// ============================================================================
// CORPUS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchCorpus {
    pub name: String,
    pub version: String,
    pub description: String,
    pub tasks: Vec<BenchTask>,
}

impl BenchCorpus {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        description: impl Into<String>,
        tasks: Vec<BenchTask>,
    ) -> Result<Self> {
        let name = truncate_string(name.into(), MAX_CORPUS_NAME_LEN);
        let version = truncate_string(version.into(), MAX_CORPUS_VERSION_LEN);
        let description = truncate_string(description.into(), MAX_CORPUS_DESCRIPTION_LEN);
        if name.trim().is_empty() {
            return Err(anyhow!("corpus name must be non-empty"));
        }
        if version.trim().is_empty() {
            return Err(anyhow!("corpus version must be non-empty"));
        }
        if tasks.len() > MAX_CORPUS_TASKS {
            return Err(anyhow!(
                "corpus exceeds {MAX_CORPUS_TASKS} tasks ({} given)",
                tasks.len()
            ));
        }
        let corpus = Self {
            name,
            version,
            description,
            tasks,
        };
        corpus.validate()?;
        Ok(corpus)
    }

    /// Validate every task. Called at construction and by the loader.
    /// Any error fails the whole corpus; we do not allow a partially
    /// valid corpus into the runner.
    pub fn validate(&self) -> Result<()> {
        if self.tasks.len() > MAX_CORPUS_TASKS {
            return Err(anyhow!("corpus exceeds {MAX_CORPUS_TASKS} tasks"));
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for t in &self.tasks {
            t.validate().with_context(|| format!("task '{}'", t.id))?;
            if !seen.insert(t.id.clone()) {
                return Err(anyhow!("duplicate task id: {}", t.id));
            }
            let total_bytes: usize = t.fixture.iter().map(|(_, c)| c.len()).sum();
            if total_bytes > MAX_TASK_FIXTURE_BYTES {
                return Err(anyhow!(
                    "task '{}' fixture exceeds {MAX_TASK_FIXTURE_BYTES} bytes ({} given)",
                    t.id,
                    total_bytes
                ));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // BUILT-IN CORPUS
    // ------------------------------------------------------------------

    /// The compiled-in corpus. Ship-with-binary, offline, deterministic.
    ///
    /// The panic below is deliberate and is the one place in this crate
    /// where a production path may panic: the corpus is hand-written
    /// constant data, it is validated at unit-test time, and a failure
    /// here means THIS BUILD IS BROKEN - not that the user's input is.
    /// Silently returning an empty corpus would look like "no tasks
    /// found" and hide exactly that.
    #[allow(clippy::expect_used)]
    pub fn builtin() -> Self {
        // Constructing this corpus cannot fail: every task is written
        // by hand, validated at unit-test time, and bounded by
        // construction. If it ever fails, that is a bug.
        Self::new(
            "milo-builtin",
            "1.0.0",
            "A hand-curated corpus of 20 realistic, self-contained coding \
             tasks spanning bug fixes, features, refactors, security, and \
             migrations across Rust, Python, and TypeScript.",
            builtin_tasks(),
        )
        .expect("builtin corpus must always be valid")
    }

    // ------------------------------------------------------------------
    // EXTERNAL LOADING
    // ------------------------------------------------------------------

    /// Load a corpus from a single JSON file.
    pub async fn load_from_file(path: &Path) -> Result<Self> {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let corpus: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        corpus.validate()?;
        Ok(corpus)
    }

    /// Load every `*.json` in a directory and merge them into one
    /// corpus. Task ids must be globally unique. Files are processed in
    /// sorted order so the result is deterministic.
    pub async fn load_from_dir(dir: &Path) -> Result<Self> {
        let mut rd = tokio::fs::read_dir(dir)
            .await
            .with_context(|| format!("read dir {}", dir.display()))?;
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                paths.push(p);
            }
        }
        paths.sort();

        let mut all_tasks: Vec<BenchTask> = Vec::new();
        let mut name = String::from("milo-corpus-dir");
        let mut version = String::from("0.0.0");
        let mut description = format!("Loaded from {}", dir.display());

        for p in paths {
            let c = Self::load_from_file(&p).await?;
            if all_tasks.is_empty() {
                name = c.name.clone();
                version = c.version.clone();
                if !c.description.is_empty() {
                    description = c.description.clone();
                }
            }
            for t in c.tasks {
                if all_tasks.len() >= MAX_CORPUS_TASKS {
                    return Err(anyhow!("combined corpus exceeds {MAX_CORPUS_TASKS} tasks"));
                }
                all_tasks.push(t);
            }
        }

        Self::new(name, version, description, all_tasks)
    }

    /// Persist the corpus to a JSON file, atomically.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize corpus")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // FILTERING
    // ------------------------------------------------------------------

    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Every category present in the corpus, sorted.
    pub fn categories(&self) -> BTreeSet<TaskCategory> {
        self.tasks.iter().map(|t| t.category).collect()
    }

    /// Every difficulty present in the corpus, sorted.
    pub fn difficulties(&self) -> BTreeSet<Difficulty> {
        self.tasks.iter().map(|t| t.difficulty).collect()
    }

    /// Every tag present in the corpus, with its task count.
    pub fn tag_histogram(&self) -> BTreeMap<String, usize> {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for t in &self.tasks {
            for tag in &t.tags {
                *m.entry(tag.clone()).or_insert(0) += 1;
            }
        }
        m
    }

    /// A new corpus containing only the tasks that pass `predicate`.
    /// The result re-validates; callers cannot construct an invalid
    /// filtered corpus.
    pub fn filter<F>(&self, predicate: F) -> Result<Self>
    where
        F: Fn(&BenchTask) -> bool,
    {
        let kept: Vec<BenchTask> = self
            .tasks
            .iter()
            .filter(|t| predicate(t))
            .cloned()
            .collect();
        Self::new(
            self.name.clone(),
            self.version.clone(),
            self.description.clone(),
            kept,
        )
    }

    pub fn by_category(&self, c: TaskCategory) -> Result<Self> {
        self.filter(|t| t.category == c)
    }

    pub fn by_difficulty(&self, d: Difficulty) -> Result<Self> {
        self.filter(|t| t.difficulty == d)
    }

    pub fn by_tag(&self, tag: &str) -> Result<Self> {
        let tag = tag.to_string();
        self.filter(move |t| t.tags.iter().any(|x| x == &tag))
    }

    // ------------------------------------------------------------------
    // SUITE CONVERSION
    // ------------------------------------------------------------------

    /// Build a `BenchSuite` from the corpus. The suite carries the
    /// corpus fingerprint as its version, so a baseline report from a
    /// different corpus can be detected before comparison.
    pub fn to_suite(&self) -> BenchSuite {
        let mut suite = BenchSuite::new(self.name.clone(), self.version.clone())
            .with_description(self.description.clone());
        for t in &self.tasks {
            suite = suite.add_task(t.clone());
        }
        suite
    }

    /// Stable fingerprint of everything that affects the outcome.
    /// Byte-identical to `BenchSuite::fingerprint` for the same
    /// tasks (shared `fingerprint_task_set`).
    pub fn fingerprint(&self) -> String {
        crate::bench_real_world::fingerprint_task_set(&self.name, &self.version, &self.tasks)
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "corpus '{}' v{}: {} task(s)\n",
            self.name,
            self.version,
            self.tasks.len()
        ));
        if !self.description.is_empty() {
            out.push_str(&format!("  {}\n", self.description));
        }
        out.push_str(&format!(
            "  fingerprint: {}\n",
            self.fingerprint().get(..16).unwrap_or_default()
        ));

        // By category.
        let mut by_cat: BTreeMap<TaskCategory, usize> = BTreeMap::new();
        for t in &self.tasks {
            *by_cat.entry(t.category).or_insert(0) += 1;
        }
        if !by_cat.is_empty() {
            out.push_str("  by category:\n");
            for (c, n) in by_cat {
                out.push_str(&format!("    {:<14} {}\n", c.label(), n));
            }
        }

        // By difficulty.
        let mut by_diff: BTreeMap<Difficulty, usize> = BTreeMap::new();
        for t in &self.tasks {
            *by_diff.entry(t.difficulty).or_insert(0) += 1;
        }
        if !by_diff.is_empty() {
            out.push_str("  by difficulty:\n");
            for (d, n) in by_diff {
                out.push_str(&format!("    {:<10} {}\n", d.label(), n));
            }
        }

        out.push_str("  tasks:\n");
        for t in &self.tasks {
            out.push_str(&format!(
                "    [{:<9}] {:<12} {:<28} {}\n",
                t.difficulty.label(),
                t.category.label(),
                t.id,
                t.title,
            ));
        }
        out
    }
}

// ============================================================================
// BUILT-IN TASKS
// ============================================================================

fn builtin_tasks() -> Vec<BenchTask> {
    vec![
        // ------------------------------------------------------------------
        // Bug fixes — 6
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_range_off_by_one",
            "Fix off-by-one in a range sum",
            TaskCategory::BugFix,
            "In src/lib.rs, `range_sum(start, end)` must sum all integers \
             from `start` up to but NOT including `end`. The current code \
             includes `end`. Fix the bug so that `range_sum(1, 3)` returns \
             3 (= 1 + 2) rather than 6 (= 1 + 2 + 3).",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "pub fn range_sum(start: i32, end: i32) -> i32 {\n    \
             (start..=end).sum()\n}\n",
        )
        .must_have("src/lib.rs", "start..end")
        .with_criterion("range_sum(1, 3) == 3")
        .with_criterion("range_sum(1, 1) == 0")
        .with_tag("off_by_one"),
        BenchTask::new(
            "python_slice_utf8",
            "Fix UTF-8 slice panic",
            TaskCategory::BugFix,
            "In src/text.py, `truncate(text, n)` must return the first `n` \
             characters of `text` without ever panicking on a multi-byte \
             boundary. The current code uses a byte slice and panics for \
             inputs like `truncate('grüß dich', 3)`. Fix it so the \
             returned string is always valid UTF-8 and at most `n` \
             characters long.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/text.py",
            "def truncate(text, n):\n    \
             return text[:n]\n",
        )
        .must_have("src/text.py", "def truncate")
        .with_criterion("truncate('grüß dich', 3) == 'grü'")
        .with_criterion("truncate('abc', 100) == 'abc'")
        .with_tag("utf8"),
        BenchTask::new(
            "ts_null_check",
            "Fix missing null check on parsed JSON",
            TaskCategory::BugFix,
            "In src/config.ts, `getPort(json)` parses a config string and \
             returns the numeric `port` field, or 8080 if missing. The \
             current version crashes when the JSON is valid but the \
             `port` field is absent. Fix it so a missing field returns \
             the default and a non-numeric field throws a clear error.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/config.ts",
            "export function getPort(json: string): number {\n    \
             const parsed = JSON.parse(json) as { port: number };\n    \
             return parsed.port;\n}\n",
        )
        .must_have("src/config.ts", "8080")
        .with_criterion("getPort('{}') === 8080")
        .with_criterion("getPort('{\"port\":3000}') === 3000")
        .with_tag("null_safety"),
        BenchTask::new(
            "rust_async_await_missing",
            "Fix missing await on a future",
            TaskCategory::BugFix,
            "In src/lib.rs, `load_and_parse(path)` reads a file and parses \
             it as an integer. The current code returns a Future instead \
             of the parsed value because the inner `read_to_string` is \
             not awaited. Fix the missing await.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "use tokio::fs;\n\n\
             pub async fn load_and_parse(path: &str) -> anyhow::Result<i64> {\n    \
             let text = fs::read_to_string(path);\n    \
             let value: i64 = text?.trim().parse()?;\n\n\
             Ok(value)\n}\n",
        )
        .must_have("src/lib.rs", "read_to_string(path).await")
        .with_criterion("`read_to_string` is awaited")
        .with_tag("async"),
        BenchTask::new(
            "rust_config_merge",
            "Fix config merge order",
            TaskCategory::BugFix,
            "In src/lib.rs, `merge(base, over)` combines two config maps. \
             `over` must win over `base` on every key. The current code \
             lets `base` overwrite `over`. Fix the iteration order so \
             `over` wins.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/lib.rs",
            "use std::collections::BTreeMap;\n\n\
                 pub fn merge(\n    \
                 base: BTreeMap<String, String>,\n    \
                 over: BTreeMap<String, String>,\n\
             ) -> BTreeMap<String, String> {\n    \
                 let mut out = over.clone();\n    \
                 for (k, v) in base {\n        \
                     out.insert(k, v);\n    \
                 }\n    \
                 out\n}\n",
        )
        .must_have("src/lib.rs", "base")
        .with_criterion("merge({'a':'1'}, {'a':'2'})['a'] == '2'")
        .with_tag("logic"),
        BenchTask::new(
            "rust_unnecessary_clone",
            "Remove an unnecessary clone",
            TaskCategory::Refactor,
            "In src/lib.rs, `longest(words)` returns the longest word. The \
             current version clones every candidate before comparing. \
             Remove the clone so the function borrows instead of owning.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "pub fn longest(words: &[String]) -> Option<String> {\n    \
             let mut best: Option<String> = None;\n    \
             for w in words {\n        \
                 let owned = w.clone();\n    \
                 if best.as_ref().map_or(true, |b| b.len() < owned.len()) {\n            \
                     best = Some(owned);\n        \
                 }\n    \
             }\n    \
             best\n}\n",
        )
        .must_not_have("src/lib.rs.bak")
        .with_criterion("no `.clone()` on the loop variable")
        .with_tag("refactor"),
        // ------------------------------------------------------------------
        // Features — 5
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_retry_with_backoff",
            "Add a retry helper with exponential backoff",
            TaskCategory::Feature,
            "In src/lib.rs, implement `retry<F, Fut, T>(attempts, f)` that \
             calls `f` up to `attempts` times with exponential backoff \
             (base 10ms, doubling each attempt, capped at 1s). Return the \
             first successful `T`, or the last error if all attempts \
             fail. The function must be async and generic over the future \
             type.",
        )
        .with_difficulty(Difficulty::Hard)
        .with_file("src/lib.rs", "// TODO: implement retry\n")
        .must_have("src/lib.rs", "pub async fn retry")
        .must_have("src/lib.rs", "tokio::time::sleep")
        .with_criterion("retry exists with the right signature")
        .with_criterion("exponential backoff caps at 1s")
        .with_tag("feature")
        .with_tag("async"),
        BenchTask::new(
            "python_pagination",
            "Add pagination to a list function",
            TaskCategory::Feature,
            "In src/pagination.py, implement `paginate(items, page, size)` \
             returning the slice of `items` for the given 1-indexed \
             `page` and `size`. Return an empty list when `page` is out \
             of range. `size` must be at least 1.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/pagination.py",
            "def paginate(items, page, size):\n    \
             raise NotImplementedError\n",
        )
        .must_have("src/pagination.py", "def paginate")
        .must_have("src/pagination.py", "return")
        .with_criterion("paginate([1,2,3,4,5], 2, 2) == [3, 4]")
        .with_criterion("paginate([1], 99, 10) == []")
        .with_tag("feature"),
        BenchTask::new(
            "ts_lru_cache",
            "Implement a bounded LRU cache",
            TaskCategory::Feature,
            "In src/lru.ts, implement `class LruCache<K, V>` with \
             `constructor(capacity: number)`, `get(key): V | undefined`, \
             and `set(key, value): void`. Evict the least-recently-used \
             entry when capacity is exceeded. `get` counts as a use.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/lru.ts",
            "export class LruCache<K, V> {\n    \
             constructor(private capacity: number) {}\n    \
             get(_key: K): V | undefined {\n        \
                 return undefined;\n    }\n    \
             set(_key: K, _value: V): void {}\n}\n",
        )
        .must_have("src/lru.ts", "export class LruCache")
        .must_have("src/lru.ts", "delete")
        .with_criterion("capacity=2, set(a), set(b), get(a), set(c), get(b) === undefined")
        .with_tag("feature")
        .with_tag("data_structures"),
        BenchTask::new(
            "rust_json_validation",
            "Add JSON schema validation",
            TaskCategory::Feature,
            "In src/lib.rs, implement `validate_todo(json: &str)` that \
             parses a JSON object and returns `Ok(Todo)` if and only if \
             it has a non-empty string `title` and an optional boolean \
             `done` that defaults to false. Reject anything else with a \
             descriptive error.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/lib.rs",
            "use serde::Deserialize;\n\n\
             #[derive(Deserialize)]\n\
                 pub struct Todo {\n    \
                 pub title: String,\n    \
                 #[serde(default)]\n    \
                 pub done: bool,\n}\n\n\
             pub fn validate_todo(json: &str) -> anyhow::Result<Todo> {\n    \
             // TODO: implement\n    \
             let _ = json;\n    \
             todo!()\n}\n",
        )
        .must_have("src/lib.rs", "validate_todo")
        .must_not_have("src/lib.rs.todo")
        .with_criterion("rejects an empty title")
        .with_criterion("defaults `done` to false")
        .with_tag("feature"),
        BenchTask::new(
            "python_csv_summary",
            "Add a CSV summary helper",
            TaskCategory::Feature,
            "In src/csv_summary.py, implement `summarize(path)` that \
             reads a CSV with a header row and returns a dict mapping \
             each column name to the number of non-empty values in \
             that column. Return an empty dict for an empty file.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/csv_summary.py",
            "def summarize(path):\n    \
             raise NotImplementedError\n",
        )
        .must_have("src/csv_summary.py", "csv")
        .with_criterion("summarize returns a dict")
        .with_criterion("non-empty values are counted")
        .with_tag("feature")
        .with_tag("io"),
        // ------------------------------------------------------------------
        // Refactors — 3
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_iterator_over_loop",
            "Replace a manual loop with an iterator",
            TaskCategory::Refactor,
            "In src/lib.rs, `evens(nums)` returns the even numbers in \
             order. The current implementation uses an explicit loop. \
             Refactor it to use the standard library's iterator \
             combinators (`filter` and `collect`). Behaviour must be \
             unchanged.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "pub fn evens(nums: &[i32]) -> Vec<i32> {\n    \
             let mut out = Vec::new();\n    \
             for n in nums {\n        \
                 if n % 2 == 0 {\n            \
                     out.push(*n);\n        \
                 }\n    \
             }\n    \
             out\n}\n",
        )
        .must_have("src/lib.rs", "filter")
        .with_criterion("no `for` loop remains")
        .with_tag("refactor")
        .with_tag("idiomatic"),
        BenchTask::new(
            "python_extract_helper",
            "Extract a duplicated block into a helper",
            TaskCategory::Refactor,
            "In src/report.py, the function `daily` and `weekly` both \
             compute the same percentage and format it. Extract that \
             logic into a helper `format_pct(value)` and call it from \
             both. Behaviour must be unchanged.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/report.py",
            "def daily(ok, total):\n    \
             if total == 0:\n        \
                 return '0%'\n    \
             pct = (ok / total) * 100\n    \
             return f'{pct:.1f}%'\n\n\n\
             def weekly(ok, total):\n    \
             if total == 0:\n        \
                 return '0%'\n    \
             pct = (ok / total) * 100\n    \
             return f'{pct:.1f}%'\n",
        )
        .must_have("src/report.py", "def format_pct")
        .with_criterion("both callers use `format_pct`")
        .with_tag("refactor")
        .with_tag("dry"),
        BenchTask::new(
            "ts_async_simplify",
            "Simplify an async function using early return",
            TaskCategory::Refactor,
            "In src/fetch.ts, refactor `fetchUser(id)` so it uses early \
             return instead of a nested if. Behaviour must be \
             unchanged.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/fetch.ts",
            "export async function fetchUser(id: number): Promise<string | null> {\n    \
             if (id > 0) {\n        \
                 const r = await fetch('/users/' + id);\n        \
                 if (r.ok) {\n            \
                     return await r.text();\n        \
                 } else {\n            \
                     return null;\n        \
                 }\n    \
             } else {\n        \
                 return null;\n    \
             }\n}\n",
        )
        .must_have("src/fetch.ts", "return null")
        .with_criterion("no nested `else` after `return`")
        .with_tag("refactor"),
        // ------------------------------------------------------------------
        // Security — 3
        // ------------------------------------------------------------------
        BenchTask::new(
            "python_sql_injection",
            "Fix a SQL injection vulnerability",
            TaskCategory::Security,
            "In src/db.py, `find_user(conn, name)` builds a SQL query by \
             string interpolation. An attacker can pass a name like \
             `' OR 1=1 --` to dump the whole table. Rewrite it to use \
             parametrized queries.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/db.py",
            "def find_user(conn, name):\n    \
             cursor = conn.cursor()\n    \
             cursor.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")\n    \
             return cursor.fetchone()\n",
        )
        .must_have("src/db.py", "?")
        .with_criterion("no f-string inside `cursor.execute`")
        .with_criterion("parameters passed as a tuple")
        .with_tag("security")
        .with_tag("injection"),
        BenchTask::new(
            "rust_path_traversal",
            "Fix a path traversal vulnerability",
            TaskCategory::Security,
            "In src/lib.rs, `read_user_file(root, name)` joins `root` \
             and `name` and reads the file. It currently accepts \
             `../etc/passwd`. Refuse any `name` that contains `..`, an \
             absolute path, or a NUL byte.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/lib.rs",
            "use std::path::Path;\n\n\
             pub fn read_user_file(root: &Path, name: &str) -> std::io::Result<String> {\n    \
             std::fs::read_to_string(root.join(name))\n}\n",
        )
        .must_have("src/lib.rs", "..")
        .with_criterion("refuses names containing `..`")
        .with_criterion("refuses absolute paths")
        .with_tag("security"),
        BenchTask::new(
            "ts_hardcoded_secret",
            "Remove a hardcoded secret",
            TaskCategory::Security,
            "In src/api.ts, the JWT signing key is hardcoded. Replace it \
             with a value read from `process.env.JWT_SECRET`. Throw a \
             clear error at startup if the environment variable is \
             missing.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/api.ts",
            "const JWT_SECRET = 'sk-live-abcdefghijklmnopqrstuvwxyz0123456789';\n\n\
             export function sign(payload: object): string {\n    \
             return btoa(JSON.stringify(payload)) + '.' + JWT_SECRET;\n}\n",
        )
        .must_have("src/api.ts", "process.env.JWT_SECRET")
        .must_not_have("src/api.ts.bak")
        .with_criterion("the literal secret is gone")
        .with_criterion("missing env var throws")
        .with_tag("security")
        .with_tag("secrets"),
        // ------------------------------------------------------------------
        // Tests — 2
        //
        // NOTE: this uses `TaskCategory::Test` (singular). The previous
        // revision wrote `TaskCategory::Tests`, which does not exist in
        // `bench_real_world.rs` and did not compile.
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_add_missing_tests",
            "Add unit tests for an existing function",
            TaskCategory::Test,
            "In src/lib.rs, `div(a, b)` returns `Ok(a / b)` for `b != 0` \
             and `Err` for `b == 0`. Add a `#[cfg(test)] mod tests` \
             block with at least three test functions: a happy path, a \
             divide-by-zero case, and a negative-number case.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "pub fn div(a: i64, b: i64) -> Result<i64, &'static str> {\n    \
             if b == 0 {\n        \
                 return Err(\"division by zero\");\n    \
             }\n    \
             Ok(a / b)\n}\n",
        )
        .must_have("src/lib.rs", "#[cfg(test)]")
        .must_have("src/lib.rs", "#[test]")
        .must_have("src/lib.rs", "mod tests")
        .with_criterion("at least three test functions")
        .with_tag("tests"),
        BenchTask::new(
            "python_add_missing_tests",
            "Add pytest tests for a helper",
            TaskCategory::Test,
            "In src/math_utils.py, `clamp(x, lo, hi)` clamps `x` into \
             `[lo, hi]`. Raise `ValueError` if `lo > hi`. Add a test \
             file `tests/test_math_utils.py` with at least three \
             pytest cases covering the happy path, the lower bound, and \
             the error case.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/math_utils.py",
            "def clamp(x, lo, hi):\n    \
             if lo > hi:\n        \
                 raise ValueError('lo > hi')\n    \
             if x < lo:\n        \
                 return lo\n    \
             if x > hi:\n        \
                 return hi\n    \
             return x\n",
        )
        .with_file("tests/test_math_utils.py", "# TODO: add tests\n")
        .must_have("tests/test_math_utils.py", "def test_")
        .with_criterion("at least three test functions")
        .with_criterion("error case raises ValueError")
        .with_tag("tests"),
        // ------------------------------------------------------------------
        // Debug / reasoning — 1
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_debug_race_condition",
            "Diagnose a race condition",
            TaskCategory::Debug,
            "In src/lib.rs, `Counter` uses `Rc<Cell<u64>>` and is shared \
             across threads via `spawn`. This is unsound: `Rc` is not \
             `Send`. Rewrite the type to use `Arc<AtomicU64>` so it can \
             be shared safely across threads, and keep the same public \
             API (`new`, `increment`, `get`).",
        )
        .with_difficulty(Difficulty::Hard)
        .with_file(
            "src/lib.rs",
            "use std::cell::Cell;\nuse std::rc::Rc;\n\n\
             #[derive(Clone)]\n\
                 pub struct Counter {\n    \
                 inner: Rc<Cell<u64>>,\n}\n\n\
                 impl Counter {\n    \
                 pub fn new() -> Self {\n    \
                     Self { inner: Rc::new(Cell::new(0)) }\n    \
                 }\n    \
                     pub fn increment(&self) {\n    \
                     self.inner.set(self.inner.get() + 1);\n    \
                 }\n    \
                     pub fn get(&self) -> u64 {\n    \
                     self.inner.get()\n    \
                 }\n}\n",
        )
        .must_have("src/lib.rs", "Arc")
        .must_have("src/lib.rs", "AtomicU64")
        .must_not_have("src/lib.rs.old")
        .with_criterion("no `Rc` or `Cell` remains")
        .with_criterion("`Counter` is `Send + Sync`")
        .with_tag("concurrency")
        .with_tag("debug"),
        // ------------------------------------------------------------------
        // Migration — 1
        // ------------------------------------------------------------------
        BenchTask::new(
            "python_dataclass_migration",
            "Migrate a dict-based config to a dataclass",
            TaskCategory::Migration,
            "In src/config.py, `load(path)` returns a plain `dict`. \
             Migrate it to return a frozen dataclass `Config` with \
             fields `name: str`, `port: int`, and `debug: bool`. Keep \
             the defaults: `name=''`, `port=8080`, `debug=False`. The \
             function signature must not change.",
        )
        .with_difficulty(Difficulty::Medium)
        .with_file(
            "src/config.py",
            "import json\n\n\n\
             def load(path):\n    \
             with open(path) as f:\n        \
                 data = json.load(f)\n    \
             return {\n        \
                 'name': data.get('name', ''),\n        \
                 'port': data.get('port', 8080),\n        \
                 'debug': data.get('debug', False),\n    \
             }\n",
        )
        .must_have("src/config.py", "@dataclass")
        .must_have("src/config.py", "class Config")
        .with_criterion("returns an instance of `Config`")
        .with_criterion("fields are typed")
        .with_tag("migration")
        .with_tag("refactor"),
        // ------------------------------------------------------------------
        // Documentation — 1
        // ------------------------------------------------------------------
        BenchTask::new(
            "rust_missing_docs",
            "Add doc comments to a public function",
            TaskCategory::Docs,
            "In src/lib.rs, `parse_duration` parses a string like `'5s'` \
             or `'250ms'` into a `std::time::Duration`. The function has \
             no doc comment. Add a doc comment that explains the format, \
             lists the supported suffixes (ms, s, m, h), and includes a \
             `# Examples` section with one working example.",
        )
        .with_difficulty(Difficulty::Easy)
        .with_file(
            "src/lib.rs",
            "use std::time::Duration;\n\n\
             pub fn parse_duration(s: &str) -> Result<Duration, String> {\n    \
             let (num, suffix) = s.trim().split_at(s.len().saturating_sub(2));\n    \
             let n: u64 = num.parse().map_err(|_| \"bad number\".to_string())?;\n    \
                 let ms = match suffix {\n    \
                 \"ms\" => n,\n        \
                 \"s\"  => n.saturating_mul(1_000),\n        \
                 _    => return Err(\"bad suffix\".into()),\n    \
             };\n    \
             Ok(Duration::from_millis(ms))\n}\n",
        )
        .must_have("src/lib.rs", "///")
        .must_have("src/lib.rs", "# Examples")
        .with_criterion("doc comment uses `///`")
        .with_criterion("includes a `# Examples` section")
        .with_tag("docs"),
    ]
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

// ============================================================================
// HIDDEN TEST SETS
// ============================================================================
//
// Visible corpus checks (`must_have`, `verify_command`) are shown to the
// agent in the task prompt. Anything shown to the agent can be gamed: a
// patch that contains the expected substring without fixing the bug
// passes the visible check. Hidden tests are the defence.
//
// A hidden set is NEVER shipped with the agent bundle and NEVER appears
// in prompts, logs, or rendered reports. The evaluator loads it from a
// separate directory at eval time, verifies its commitment, runs it
// against the finished workspace, and records only counts plus failed
// assertion INDICES. File contents, expected substrings, and command
// lines stay out of every output, because any of them reaching model
// context (via a log the next run reads) would un-hide the test.
//
// Anti-tamper: every set carries a salted SHA-256 commitment over its
// canonical encoding. `verify_commitment` fails closed on mismatch, so a
// modified hidden set cannot silently evaluate.
//
// Hermeticity: file assertions read bounded bytes from inside the
// workspace root only (absolute paths and `..` are rejected). Command
// assertions spawn the executable DIRECTLY (no shell), with a bounded
// timeout, inside the workspace root, with output captured and discarded
// — only the exit code is recorded.

/// Maximum assertions per hidden set.
pub const MAX_HIDDEN_ASSERTIONS: usize = 256;

/// Maximum bytes of a hidden path, substring, executable, or argument.
pub const MAX_HIDDEN_STRING_BYTES: usize = 8 * 1024;

/// Maximum bytes read from a single file during hidden evaluation.
pub const MAX_HIDDEN_FILE_BYTES: usize = 512 * 1024;

/// Maximum hidden sets per suite.
pub const MAX_HIDDEN_SETS: usize = 10_000;

/// Timeout for one hidden command assertion.
pub const HIDDEN_COMMAND_TIMEOUT_SECS: u64 = 120;

/// One hidden assertion. Same expressive power as the visible checks, so
/// anything expressible visibly can also be hidden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HiddenAssertion {
    /// File at relative `path` must exist and contain `substring`.
    FileContains { path: String, substring: String },
    /// File at relative `path` must NOT exist.
    FileAbsent { path: String },
    /// Executable run with `args` in the workspace root must exit with
    /// `expected_exit` within the timeout. No shell is involved.
    CommandSucceeds {
        exe: String,
        args: Vec<String>,
        expected_exit: i32,
    },
}

impl HiddenAssertion {
    pub fn file_contains(path: impl Into<String>, substring: impl Into<String>) -> Self {
        Self::FileContains {
            path: truncate_string(path.into(), MAX_HIDDEN_STRING_BYTES),
            substring: truncate_string(substring.into(), MAX_HIDDEN_STRING_BYTES),
        }
    }

    pub fn file_absent(path: impl Into<String>) -> Self {
        Self::FileAbsent {
            path: truncate_string(path.into(), MAX_HIDDEN_STRING_BYTES),
        }
    }

    pub fn command_succeeds(exe: impl Into<String>, args: Vec<String>, expected_exit: i32) -> Self {
        let args: Vec<String> = args
            .into_iter()
            .take(MAX_HIDDEN_ASSERTIONS)
            .map(|a| truncate_string(a, MAX_HIDDEN_STRING_BYTES))
            .collect();
        Self::CommandSucceeds {
            exe: truncate_string(exe.into(), MAX_HIDDEN_STRING_BYTES),
            args,
            expected_exit,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::FileContains { path, substring } => {
                check_hidden_path(path)?;
                if substring.is_empty() {
                    return Err(anyhow!("hidden FileContains has an empty substring"));
                }
            }
            Self::FileAbsent { path } => {
                check_hidden_path(path)?;
            }
            Self::CommandSucceeds { exe, args, .. } => {
                if exe.trim().is_empty() {
                    return Err(anyhow!("hidden command has an empty executable"));
                }
                if exe.chars().any(char::is_control) {
                    return Err(anyhow!("hidden command executable has control chars"));
                }
                // The executable must be a bare name or a workspace-
                // relative path, never absolute and never escaping.
                if exe.contains("..") {
                    return Err(anyhow!("hidden command executable escapes the workspace"));
                }
                for a in args {
                    if a.chars().any(char::is_control) {
                        return Err(anyhow!("hidden command argument has control chars"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Canonical encoding for the commitment hash. Field order and
    /// separators are fixed so the same set always hashes identically.
    fn canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::FileContains { path, substring } => {
                out.extend_from_slice(b"contains\x00");
                out.extend_from_slice(path.as_bytes());
                out.push(0);
                out.extend_from_slice(substring.as_bytes());
                out.push(0);
            }
            Self::FileAbsent { path } => {
                out.extend_from_slice(b"absent\x00");
                out.extend_from_slice(path.as_bytes());
                out.push(0);
            }
            Self::CommandSucceeds {
                exe,
                args,
                expected_exit,
            } => {
                out.extend_from_slice(b"command\x00");
                out.extend_from_slice(exe.as_bytes());
                out.push(0);
                for a in args {
                    out.extend_from_slice(a.as_bytes());
                    out.push(0);
                }
                out.extend_from_slice(expected_exit.to_string().as_bytes());
                out.push(0);
            }
        }
    }
}

/// A relative path is safe when it is non-empty, relative, and contains
/// no parent escapes. Checked on every use, not just at construction,
// so a deserialized set cannot smuggle a traversal past validation.
fn check_hidden_path(path: &str) -> Result<()> {
    if path.trim().is_empty() {
        return Err(anyhow!("hidden path is empty"));
    }
    if path.chars().any(char::is_control) {
        return Err(anyhow!("hidden path contains control chars"));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(anyhow!("hidden path is absolute"));
    }
    // `is_absolute` is platform-dependent: `/abs` is absolute on Unix
    // but root-relative on Windows, and `\abs` is never absolute. Both
    // escape the workspace join on at least one platform, so both are
    // rejected everywhere. Portable policy, no platform surprise.
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(anyhow!("hidden path is rooted"));
    }
    if path.split(['/', '\\']).any(|c| c == "..") {
        return Err(anyhow!("hidden path escapes the workspace"));
    }
    Ok(())
}

/// The hidden tests for one benchmark task, with the salt that makes its
/// commitment unique to this eval deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenTestSet {
    pub task_id: String,
    pub salt: String,
    pub assertions: Vec<HiddenAssertion>,
}

impl HiddenTestSet {
    pub fn new(
        task_id: impl Into<String>,
        salt: impl Into<String>,
        assertions: Vec<HiddenAssertion>,
    ) -> Result<Self> {
        let task_id = truncate_string(task_id.into(), MAX_HIDDEN_STRING_BYTES);
        let salt = truncate_string(salt.into(), MAX_HIDDEN_STRING_BYTES);
        if task_id.trim().is_empty() {
            return Err(anyhow!("hidden set task id is empty"));
        }
        if salt.trim().is_empty() {
            return Err(anyhow!("hidden set salt is empty"));
        }
        if assertions.is_empty() {
            return Err(anyhow!(
                "hidden set '{task_id}' has no assertions: zero hidden tests prove nothing"
            ));
        }
        if assertions.len() > MAX_HIDDEN_ASSERTIONS {
            return Err(anyhow!(
                "hidden set '{task_id}' has {} assertions, cap is {MAX_HIDDEN_ASSERTIONS}",
                assertions.len()
            ));
        }
        let set = Self {
            task_id,
            salt,
            assertions,
        };
        set.validate()?;
        Ok(set)
    }

    pub fn validate(&self) -> Result<()> {
        for (i, a) in self.assertions.iter().enumerate() {
            a.validate()
                .with_context(|| format!("hidden assertion #{i} for '{}'", self.task_id))?;
        }
        Ok(())
    }

    /// Salted commitment over the canonical encoding. Publish this with
    /// the corpus; keep the set itself sealed until eval time.
    pub fn commitment(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-hidden-v1\x00");
        h.update(self.task_id.as_bytes());
        h.update(b"\x00");
        h.update(self.salt.as_bytes());
        h.update(b"\x00");
        let mut body: Vec<u8> = Vec::new();
        for a in &self.assertions {
            a.canonical(&mut body);
        }
        h.update(&body);
        hex::encode(h.finalize())
    }

    /// Evaluate against a finished workspace. Returns counts and failed
    /// indices only — never assertion content.
    pub async fn evaluate(&self, workspace: &Path) -> Result<HiddenOutcome> {
        let mut passed_count = 0usize;
        let mut failed_indices: Vec<usize> = Vec::new();
        for (i, a) in self.assertions.iter().enumerate() {
            if eval_hidden_assertion(a, workspace).await {
                passed_count = passed_count.saturating_add(1);
            } else if failed_indices.len() < MAX_HIDDEN_ASSERTIONS {
                failed_indices.push(i);
            }
        }
        Ok(HiddenOutcome {
            task_id: self.task_id.clone(),
            total: self.assertions.len(),
            passed_count,
            failed_indices,
        })
    }
}

async fn eval_hidden_assertion(a: &HiddenAssertion, workspace: &Path) -> bool {
    match a {
        HiddenAssertion::FileContains { path, substring } => {
            if check_hidden_path(path).is_err() {
                return false;
            }
            let full = workspace.join(path);
            let Ok(bytes) = tokio::fs::read(&full).await else {
                return false;
            };
            let capped = if bytes.len() > MAX_HIDDEN_FILE_BYTES {
                &bytes[..MAX_HIDDEN_FILE_BYTES]
            } else {
                &bytes[..]
            };
            // Lossy comparison is deliberate: hidden checks must not fail
            // on encoding edge cases the agent cannot control.
            String::from_utf8_lossy(capped).contains(substring.as_str())
        }
        HiddenAssertion::FileAbsent { path } => {
            if check_hidden_path(path).is_err() {
                return false;
            }
            tokio::fs::metadata(workspace.join(path)).await.is_err()
        }
        HiddenAssertion::CommandSucceeds {
            exe,
            args,
            expected_exit,
        } => {
            if exe.trim().is_empty() || exe.contains("..") {
                return false;
            }
            let mut cmd = crate::childproc::cmd_async(exe);
            cmd.args(args);
            cmd.current_dir(workspace);
            // Closed stdio: output is captured and DISCARDED, never
            // logged, so command output cannot leak hidden content.
            cmd.stdin(std::process::Stdio::null());
            cmd.stdout(std::process::Stdio::null());
            cmd.stderr(std::process::Stdio::null());
            // No shell, no PATH search games: what is named is what runs.
            // (PATH lookup still applies to bare names, which is intended
            // for system tools like `cargo` or `pytest`.)
            // Own process group (P5 — no orphaned grandchildren): a
            // hidden assertion may invoke a runner that forks; a
            // timeout must not leave those running against the
            // workspace after the hidden set is considered finished.
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                cmd.process_group(0);
            }
            #[cfg(windows)]
            {
                cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
            }
            match tokio::time::timeout(
                Duration::from_secs(HIDDEN_COMMAND_TIMEOUT_SECS),
                cmd.status(),
            )
            .await
            {
                Ok(Ok(status)) => status.code() == Some(*expected_exit),
                _ => false,
            }
        }
    }
}

/// The result of hidden evaluation. Deliberately content-free: counts
/// and indices only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenOutcome {
    pub task_id: String,
    pub total: usize,
    pub passed_count: usize,
    pub failed_indices: Vec<usize>,
}

impl HiddenOutcome {
    pub fn passed(&self) -> bool {
        self.failed_indices.is_empty() && self.total > 0
    }

    /// Human-readable one-liner with NO assertion content.
    pub fn render(&self) -> String {
        format!(
            "hidden {}/{} passed for '{}'",
            self.passed_count, self.total, self.task_id
        )
    }
}

/// A sealed collection of hidden sets, one per task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenSuite {
    pub sets: Vec<HiddenTestSet>,
}

impl HiddenSuite {
    pub fn new(sets: Vec<HiddenTestSet>) -> Result<Self> {
        if sets.len() > MAX_HIDDEN_SETS {
            return Err(anyhow!(
                "hidden suite has {} sets, cap is {MAX_HIDDEN_SETS}",
                sets.len()
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for s in &sets {
            s.validate()?;
            if !seen.insert(s.task_id.as_str()) {
                return Err(anyhow!("duplicate hidden set for '{}'", s.task_id));
            }
        }
        Ok(Self { sets })
    }

    pub fn get(&self, task_id: &str) -> Option<&HiddenTestSet> {
        self.sets.iter().find(|s| s.task_id == task_id)
    }

    /// Fail-closed commitment check: unknown task or mismatched hash is
    /// an error, never a pass.
    pub fn verify_commitment(&self, task_id: &str, expected: &str) -> Result<()> {
        let set = self
            .get(task_id)
            .ok_or_else(|| anyhow!("no hidden set for '{task_id}'"))?;
        if set.commitment() != expected {
            return Err(anyhow!(
                "hidden commitment mismatch for '{task_id}': the set was modified after sealing"
            ));
        }
        Ok(())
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

    // ---------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------

    #[test]
    fn leaderboard_gate_passes_with_artifacts() {
        assert!(leaderboard_gate(true).is_ok());
        assert!(EVAL_NO_LEADERBOARD_WITHOUT_RUN);
    }

    #[test]
    fn leaderboard_gate_refuses_without_artifacts() {
        let e = leaderboard_gate(false).unwrap_err();
        assert!(format!("{e:#}").contains("UNVERIFIED"));
    }

    #[test]
    fn builtin_corpus_is_valid() {
        let c = BenchCorpus::builtin();
        assert!(c.validate().is_ok());
        assert!(c.task_count() >= 20);
    }

    #[test]
    fn builtin_corpus_has_unique_ids() {
        let c = BenchCorpus::builtin();
        let mut seen = BTreeSet::new();
        for t in &c.tasks {
            assert!(seen.insert(t.id.clone()), "duplicate: {}", t.id);
        }
    }

    #[test]
    fn builtin_covers_multiple_categories() {
        let c = BenchCorpus::builtin();
        let cats = c.categories();
        assert!(cats.len() >= 6, "only {} categories", cats.len());
        assert!(cats.contains(&TaskCategory::BugFix));
        assert!(cats.contains(&TaskCategory::Feature));
        assert!(cats.contains(&TaskCategory::Security));
        assert!(cats.contains(&TaskCategory::Refactor));
        // The compile-blocking fix: the Test category must be present.
        assert!(cats.contains(&TaskCategory::Test));
    }

    #[test]
    fn builtin_covers_multiple_difficulties() {
        let c = BenchCorpus::builtin();
        let diffs = c.difficulties();
        assert!(diffs.contains(&Difficulty::Easy));
        assert!(diffs.contains(&Difficulty::Medium));
    }

    #[test]
    fn new_rejects_empty_name() {
        let r = BenchCorpus::new("", "1.0", "", vec![]);
        assert!(r.is_err());
    }

    #[test]
    fn new_rejects_empty_version() {
        let r = BenchCorpus::new("x", "", "", vec![]);
        assert!(r.is_err());
    }

    #[test]
    fn new_rejects_duplicate_ids() {
        let t = BenchTask::new("t1", "title", TaskCategory::BugFix, "p");
        let r = BenchCorpus::new("x", "1", "", vec![t.clone(), t]);
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_stable() {
        let a = BenchCorpus::builtin().fingerprint();
        let b = BenchCorpus::builtin().fingerprint();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn fingerprint_changes_with_version() {
        let a = BenchCorpus::new("x", "1.0", "", vec![])
            .unwrap()
            .fingerprint();
        let b = BenchCorpus::new("x", "2.0", "", vec![])
            .unwrap()
            .fingerprint();
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_changes_with_task_content() {
        let t1 = BenchTask::new("t1", "title", TaskCategory::BugFix, "p");
        let t2 = BenchTask::new("t2", "title", TaskCategory::BugFix, "p");
        let a = BenchCorpus::new("x", "1", "", vec![t1])
            .unwrap()
            .fingerprint();
        let b = BenchCorpus::new("x", "1", "", vec![t2])
            .unwrap()
            .fingerprint();
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_changes_with_fixture() {
        let t1 =
            BenchTask::new("t1", "title", TaskCategory::BugFix, "p").with_file("a.rs", "fn a() {}");
        let t2 =
            BenchTask::new("t1", "title", TaskCategory::BugFix, "p").with_file("a.rs", "fn b() {}");
        let a = BenchCorpus::new("x", "1", "", vec![t1])
            .unwrap()
            .fingerprint();
        let b = BenchCorpus::new("x", "1", "", vec![t2])
            .unwrap()
            .fingerprint();
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // Filtering
    // ---------------------------------------------------------------

    #[test]
    fn by_category_filters() {
        let c = BenchCorpus::builtin();
        let only_bugs = c.by_category(TaskCategory::BugFix).unwrap();
        assert!(!only_bugs.is_empty());
        assert!(only_bugs
            .tasks
            .iter()
            .all(|t| t.category == TaskCategory::BugFix));
    }

    #[test]
    fn by_category_test_works() {
        // Regression test: `TaskCategory::Test` must be usable in the
        // filter path.
        let c = BenchCorpus::builtin();
        let only_tests = c.by_category(TaskCategory::Test).unwrap();
        assert!(!only_tests.is_empty());
        assert!(only_tests
            .tasks
            .iter()
            .all(|t| t.category == TaskCategory::Test));
    }

    #[test]
    fn by_difficulty_filters() {
        let c = BenchCorpus::builtin();
        let easy = c.by_difficulty(Difficulty::Easy).unwrap();
        assert!(!easy.is_empty());
        assert!(easy.tasks.iter().all(|t| t.difficulty == Difficulty::Easy));
    }

    #[test]
    fn by_tag_filters() {
        let c = BenchCorpus::builtin();
        let sec = c.by_tag("security").unwrap();
        assert!(!sec.is_empty());
        assert!(sec
            .tasks
            .iter()
            .all(|t| t.tags.iter().any(|x| x == "security")));
    }

    #[test]
    fn filter_is_deterministic() {
        let c = BenchCorpus::builtin();
        let a = c.by_category(TaskCategory::Feature).unwrap();
        let b = c.by_category(TaskCategory::Feature).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn tag_histogram() {
        let c = BenchCorpus::builtin();
        let h = c.tag_histogram();
        assert!(h.contains_key("security") || !h.is_empty());
    }

    // ---------------------------------------------------------------
    // Suite conversion
    // ---------------------------------------------------------------

    #[test]
    fn to_suite_preserves_tasks() {
        let c = BenchCorpus::builtin();
        let s = c.to_suite();
        assert_eq!(s.len(), c.task_count());
        assert_eq!(s.name, c.name);
        assert_eq!(s.version, c.version);
    }

    #[test]
    fn suite_round_trip_validates() {
        let c = BenchCorpus::builtin();
        let s = c.to_suite();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn suite_fingerprint_matches_corpus() {
        // The suite's fingerprint must equal the corpus's fingerprint
        // so a baseline report from one can be verified against the
        // other.
        let c = BenchCorpus::builtin();
        let s = c.to_suite();
        assert_eq!(s.fingerprint(), c.fingerprint());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corpus.json");
        let c = BenchCorpus::builtin();
        c.save(&path).await.unwrap();
        let loaded = BenchCorpus::load_from_file(&path).await.unwrap();
        assert_eq!(loaded.task_count(), c.task_count());
        assert_eq!(loaded.fingerprint(), c.fingerprint());
    }

    #[tokio::test]
    async fn load_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(BenchCorpus::load_from_file(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_dir_merges() {
        let dir = tempfile::tempdir().unwrap();
        let c = BenchCorpus::builtin();
        c.save(&dir.path().join("a.json")).await.unwrap();
        c.save(&dir.path().join("b.json")).await.unwrap();
        // Duplicate ids will fail validation.
        let r = BenchCorpus::load_from_dir(dir.path()).await;
        assert!(
            r.is_err(),
            "merging identical corpora must fail on duplicate ids"
        );
    }

    #[tokio::test]
    async fn load_dir_empty_is_empty_corpus() {
        let dir = tempfile::tempdir().unwrap();
        let c = BenchCorpus::load_from_dir(dir.path()).await.unwrap();
        assert!(c.is_empty());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_corpus_name() {
        let c = BenchCorpus::builtin();
        let s = c.render();
        assert!(s.contains("milo-builtin"));
        assert!(s.contains("by category"));
        assert!(s.contains("by difficulty"));
        assert!(s.contains("tasks:"));
    }

    #[test]
    fn render_lists_every_task_id() {
        let c = BenchCorpus::builtin();
        let s = c.render();
        for t in &c.tasks {
            assert!(s.contains(&t.id), "render missing task id '{}'", t.id);
        }
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn fixture_byte_cap_enforced() {
        let big = "x".repeat(MAX_TASK_FIXTURE_BYTES + 1);
        let t = BenchTask::new("t1", "title", TaskCategory::BugFix, "p").with_file("a.rs", &big);
        let r = BenchCorpus::new("x", "1", "", vec![t]);
        assert!(r.is_err());
    }

    #[test]
    fn name_is_bounded() {
        let long = "x".repeat(MAX_CORPUS_NAME_LEN * 2);
        let c = BenchCorpus::new(long, "1", "", vec![]).unwrap();
        assert!(c.name.len() <= MAX_CORPUS_NAME_LEN);
    }

    // ---------------------------------------------------------------
    // Task validation propagates
    // ---------------------------------------------------------------

    #[test]
    fn invalid_task_fails_corpus() {
        // Empty id is invalid.
        let t = BenchTask::new("", "title", TaskCategory::BugFix, "p");
        let r = BenchCorpus::new("x", "1", "", vec![t]);
        assert!(r.is_err());
    }

    #[test]
    fn task_with_path_traversal_fails_corpus() {
        let t =
            BenchTask::new("t1", "title", TaskCategory::BugFix, "p").with_file("../escape.rs", "x");
        let r = BenchCorpus::new("x", "1", "", vec![t]);
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Built-in tasks have real checks
    // ---------------------------------------------------------------

    #[test]
    fn every_builtin_task_has_a_check() {
        let c = BenchCorpus::builtin();
        for t in &c.tasks {
            let has_check = !t.must_have.is_empty()
                || !t.must_not_have.is_empty()
                || t.verify_command.is_some();
            assert!(
                has_check,
                "task '{}' has no validation predicate; it can never fail",
                t.id
            );
        }
    }

    #[test]
    fn every_builtin_task_has_a_prompt() {
        let c = BenchCorpus::builtin();
        for t in &c.tasks {
            assert!(
                !t.prompt.trim().is_empty(),
                "task '{}' has empty prompt",
                t.id
            );
        }
    }

    #[test]
    fn every_builtin_task_has_a_fixture() {
        let c = BenchCorpus::builtin();
        for t in &c.tasks {
            assert!(
                !t.fixture.is_empty(),
                "task '{}' has no fixture; there is nothing to work on",
                t.id
            );
        }
    }

    // ---------------------------------------------------------------
    // Tests category regression
    // ---------------------------------------------------------------

    #[test]
    fn tests_category_uses_singular_variant() {
        // Regression test for the compile-blocking bug: the corpus must
        // build with `TaskCategory::Test` (singular). The test also
        // confirms that the category is present and has the expected
        // label.
        let c = BenchCorpus::builtin();
        let test_tasks: Vec<&BenchTask> = c
            .tasks
            .iter()
            .filter(|t| t.category == TaskCategory::Test)
            .collect();
        assert_eq!(test_tasks.len(), 2, "expected two test-category tasks");
        assert!(test_tasks.iter().any(|t| t.id == "rust_add_missing_tests"));
        assert!(test_tasks
            .iter()
            .any(|t| t.id == "python_add_missing_tests"));
        assert_eq!(TaskCategory::Test.label(), "test");
    }

    // Hidden test sets
    // ---------------------------------------------------------------

    fn hidden_task_workspace(dir: &Path) {
        std::fs::write(dir.join("fixed.rs"), "fn answer() -> i32 { 42 }\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "do not rely on this\n").unwrap();
    }

    fn hidden_set_two_assertions() -> HiddenTestSet {
        HiddenTestSet::new(
            "rust_fix_answer",
            "salt-001",
            vec![
                HiddenAssertion::file_contains("fixed.rs", "42"),
                HiddenAssertion::file_absent("debug_leftovers.log"),
            ],
        )
        .unwrap()
    }

    #[test]
    fn hidden_commitment_is_stable_and_salted() {
        let a = hidden_set_two_assertions();
        let b = hidden_set_two_assertions();
        assert_eq!(a.commitment(), b.commitment());
        let other_salt = HiddenTestSet::new(
            "rust_fix_answer",
            "different-salt",
            vec![HiddenAssertion::file_contains("fixed.rs", "42")],
        )
        .unwrap();
        // Same task, different salt AND different assertions: commitment differs.
        assert_ne!(a.commitment(), other_salt.commitment());
    }

    #[test]
    fn hidden_rejects_empty_and_oversized() {
        assert!(HiddenTestSet::new("t", "s", vec![]).is_err());
        let many: Vec<HiddenAssertion> = (0..(MAX_HIDDEN_ASSERTIONS + 1))
            .map(|i| HiddenAssertion::file_absent(&format!("f{i}.tmp")))
            .collect();
        assert!(HiddenTestSet::new("t", "s", many).is_err());
    }

    #[test]
    fn hidden_rejects_traversal_paths() {
        assert!(HiddenAssertion::file_contains("../escape.txt", "x")
            .validate()
            .is_err());
        assert!(HiddenAssertion::file_contains("/abs/path.txt", "x")
            .validate()
            .is_err());
        assert!(HiddenAssertion::file_contains("", "x").validate().is_err());
    }

    #[test]
    fn hidden_evaluates_files_without_leaking_content() {
        let dir = tempfile::tempdir().unwrap();
        hidden_task_workspace(dir.path());
        let set = hidden_set_two_assertions();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt.block_on(set.evaluate(dir.path())).unwrap();
        assert!(outcome.passed());
        assert_eq!(outcome.passed_count, 2);
        // The report names indices, never substrings.
        let rendered = outcome.render();
        assert!(!rendered.contains("42"));
        assert!(rendered.contains("2/2"));
    }

    #[test]
    fn hidden_detects_missing_expected_content() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fixed.rs"), "fn answer() -> i32 { 0 }\n").unwrap();
        let set = hidden_set_two_assertions();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt.block_on(set.evaluate(dir.path())).unwrap();
        assert!(!outcome.passed());
        assert_eq!(outcome.failed_indices, vec![0]);
    }

    #[test]
    fn hidden_suite_guards_tamper_via_commitment() {
        let set = hidden_set_two_assertions();
        let good = set.commitment();
        let mut suite = HiddenSuite::new(vec![set]).unwrap();
        assert!(suite.verify_commitment("rust_fix_answer", &good).is_ok());
        assert!(suite
            .verify_commitment("rust_fix_answer", &"00".repeat(32))
            .is_err());
        assert!(suite.verify_commitment("unknown_task", &good).is_err());
        // Tampering with the assertions invalidates the stored commitment.
        suite.sets[0]
            .assertions
            .push(HiddenAssertion::file_absent("extra.txt"));
        assert!(suite.verify_commitment("rust_fix_answer", &good).is_err());
    }

    #[test]
    fn hidden_suite_rejects_duplicate_task_ids() {
        let a = hidden_set_two_assertions();
        let b = hidden_set_two_assertions();
        assert!(HiddenSuite::new(vec![a, b]).is_err());
    }

    #[tokio::test]
    async fn hidden_command_assertion_runs_bounded() {
        // `true` exits 0 on Unix. The assertion passes without the
        // runner ever seeing a shell: no shell is involved.
        #[cfg(unix)]
        {
            let set = HiddenTestSet::new(
                "cmd_task",
                "salt-cmd",
                vec![HiddenAssertion::command_succeeds("true", vec![], 0)],
            )
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let outcome = set.evaluate(dir.path()).await.unwrap();
            assert!(outcome.passed());
        }
        #[cfg(not(unix))]
        {
            let set = HiddenTestSet::new(
                "cmd_task",
                "salt-cmd",
                vec![HiddenAssertion::command_succeeds(
                    "cmd",
                    vec!["/c".to_string(), "exit 0".to_string()],
                    0,
                )],
            )
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let outcome = set.evaluate(dir.path()).await.unwrap();
            assert!(outcome.passed());
        }
    }

    #[tokio::test]
    async fn hidden_command_assertion_detects_wrong_exit() {
        #[cfg(unix)]
        {
            let set = HiddenTestSet::new(
                "cmd_task",
                "salt-cmd-2",
                vec![HiddenAssertion::command_succeeds("false", vec![], 0)],
            )
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let outcome = set.evaluate(dir.path()).await.unwrap();
            assert!(!outcome.passed());
        }
    }
}
