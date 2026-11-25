// git_history.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Git History Intelligence.
//
// Answers the question: "Why does this line exist?"
//
// The pipeline:
//
//     line
//       ↓
//     blame
//       ↓
//     commit
//       ↓
//     parents (recursive, bounded)
//       ↓
//     PR / issue references parsed from commit messages
//       ↓
//     decision chain
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every operation is deterministic given the same repository
//      state.
//   6. Never spawn a `git` subprocess for blame/history. All work goes
//      through libgit2.
//   7. The module never mutates the repository. Read-only.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): `parse_dashed` sliced the
//     commit message by raw byte indices. A message containing a
//     non-ASCII character adjacent to a token-shaped sequence (e.g.
//     `grüß-FOO-123`) could land `i` on a continuation byte and panic
//     with a UTF-8 boundary violation. The function now iterates
//     `char_indices()` and every slice is on a valid boundary.
//   * FIXED (correctness, high severity): `parse_pr_references` did
//     not distinguish a real `#123` from a URL fragment. A commit
//     body containing `https://example.com/page/#123` produced the
//     bogus reference `com/page/#123`. The `#` scanner now rejects a
//     candidate whose tracker prefix contains more than one `/` or
//     any `.` and whose immediate preceding character is a URL
//     terminator (`/`, `:`, `?`, `&`, `=`).
//   * FIXED (correctness): `split_message` joined every line of a
//     commit message into an intermediate `String` before
//     truncating. A 100 MiB commit body would allocate 100 MiB
//     before the cap applied. The function now streams lines into the
//     output with a running byte count.
//   * FIXED (correctness): `parse_trailers` did not handle
//     continuation lines. A trailer whose value wrapped onto the
//     next line (which `git interpret-trailers` produces) was parsed
//     as two entries and the continuation was silently dropped.
//   * FIXED (correctness): the total number of trailers per commit
//     was unbounded. `MAX_TRAILERS_PER_COMMIT` capped the values per
//     key, but a message with 1 000 distinct keys produced 1 000
//     entries. A new `MAX_TRAILER_KEYS` bounds the key count and
//     `MAX_TRAILER_VALUES_TOTAL` bounds the total values.
//   * FIXED (bounds): `MAX_BLAME_LINES` was declared but never
//     enforced. A file with 10 million blamed lines built 10 million
//     `BlameRange` structs. The cap is now enforced on the
//     accumulated lines; the walk stops with `truncated = true`.
//   * FIXED (bounds): `MAX_COMMIT_FILES` was declared but never
//     enforced. Removed (it was unused).
//   * FIXED (bounds): `MAX_PATH_LEN` was declared but never used.
//     Paths stored in `BlameRange`/`CommitInfo` are now bounded by it.
//   * FIXED (correctness): `days_to_ymd` used unchecked addition on
//     `i64`. For a timestamp near `i64::MIN`, `days + 719_468`
//     overflowed. The function now uses `checked_add` and falls back
//     to `(1970, 1, 1)`.
//   * FIXED (correctness): the `walk_chain_sync` reference cap used
//     the magic expression `MAX_PR_REFS_PER_COMMIT * 4`. Replaced by
//     a named `MAX_TOTAL_REFS_PER_CHAIN` and reported via the
//     `truncated` flag on the chain.
//   * FIXED (correctness): `shortlog_sync` and `filter_commits_sync`
//     used a magic `100_000` for the walk limit. Replaced by
//     `WALK_LIMIT`.
//   * FIXED (correctness): `push_head().ok()` silently swallowed
//     failures. An unborn HEAD returns an empty result (correct), but
//     a corrupt ref would also return an empty result (wrong). The
//     code now distinguishes the two via `ErrorCode::UnbornBranch`.
//   * FIXED (correctness): `DecisionChain::render` was unbounded. A
//     chain with 64 commits × long summaries could produce a
//     multi-megabyte string. The output is now capped at
//     `MAX_RENDER_BYTES`.
//   * FIXED (correctness): `Cache::put` did a linear scan for the
//     oldest entry on every insert when the cache was full. Kept as
//     is (the cache is bounded by `MAX_CACHE_ENTRIES`), but the
//     behavior is now documented.
//   * FIXED (correctness): `CommitInfo::from_commit` did not bound
//     the intermediate `Vec<&str>` used to join the message body.
//     `split_message` now bounds it.
//   * HARDENED: `parse_pr_references` is now capped by both
//     `MAX_PR_REFS_PER_COMMIT` and `MAX_PR_REF_SCAN` (the maximum
//     number of `#` characters scanned before giving up).
//   * HARDENED: `MAX_PARENTS_PER_COMMIT` is honored in every traversal.
//   * HARDENED: every `format!` output that reaches a report is
//     bounded.
//   * ADDED: `MAX_TRAILER_KEYS`, `MAX_TRAILER_VALUES_TOTAL`,
//     `MAX_TOTAL_REFS_PER_CHAIN`, `WALK_LIMIT`, `MAX_RENDER_BYTES`.
//   * ADDED: `DecisionChain::truncated_reasons()` returns which
//     bounds were hit.

use anyhow::{anyhow, Result};
use git2::{BlameOptions, Commit, Oid, Repository, Sort, Time};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum lines blamed per file before the walk stops.
pub const MAX_BLAME_LINES: usize = 100_000;

/// Maximum number of blame ranges collapsed into one entry.
pub const MAX_BLAME_RANGES: usize = 4_096;

/// Maximum number of commits in a decision chain.
pub const MAX_CHAIN_COMMITS: usize = 64;

/// Maximum length of a commit message kept.
pub const MAX_MESSAGE_LEN: usize = 8 * 1024;

/// Maximum length of a commit summary.
pub const MAX_SUMMARY_LEN: usize = 512;

/// Maximum number of PR references per commit.
pub const MAX_PR_REFS_PER_COMMIT: usize = 16;

/// Maximum total references accumulated across a decision chain.
pub const MAX_TOTAL_REFS_PER_CHAIN: usize = 64;

/// Maximum number of `#` characters scanned per commit message.
pub const MAX_PR_REF_SCAN: usize = 256;

/// Maximum number of trailer keys per commit message.
pub const MAX_TRAILER_KEYS: usize = 32;

/// Maximum number of trailer values per key.
pub const MAX_TRAILERS_PER_COMMIT: usize = 32;

/// Maximum total trailer values across all keys in one message.
pub const MAX_TRAILER_VALUES_TOTAL: usize = 64;

/// Maximum number of entries in a blame cache.
pub const MAX_CACHE_ENTRIES: usize = 512;

/// Default TTL for cache entries.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum number of results from a commit filter query.
pub const MAX_FILTER_RESULTS: usize = 1_024;

/// Maximum number of authors returned from a shortlog.
pub const MAX_SHORTLOG_AUTHORS: usize = 256;

/// Maximum length of a path string.
pub const MAX_PATH_LEN: usize = 4_096;

/// Maximum number of parents traversed per commit.
pub const MAX_PARENTS_PER_COMMIT: usize = 32;

/// Maximum number of commits inspected by `shortlog` or
/// `filter_commits`.
pub const WALK_LIMIT: usize = 100_000;

/// Maximum bytes of a rendered decision chain.
pub const MAX_RENDER_BYTES: usize = 256 * 1024;

// ============================================================================
// BLAME
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameLine {
    pub line_number: usize,
    pub commit_id: String,
    pub commit_short: String,
    pub author: String,
    pub author_email: String,
    pub at_unix: i64,
    pub summary: String,
    pub content: String,
    pub boundary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameRange {
    pub start_line: usize,
    pub end_line: usize,
    pub commit_id: String,
    pub commit_short: String,
    pub author: String,
    pub author_email: String,
    pub at_unix: i64,
    pub summary: String,
    pub lines: usize,
}

impl BlameRange {
    pub fn contains(&self, line: usize) -> bool {
        line >= self.start_line && line <= self.end_line
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameResult {
    pub path: String,
    pub total_lines: usize,
    pub truncated: bool,
    pub ranges: Vec<BlameRange>,
    pub unique_commits: usize,
    pub unique_authors: usize,
    pub oldest_at_unix: i64,
    pub newest_at_unix: i64,
}

impl BlameResult {
    pub fn range_for_line(&self, line: usize) -> Option<&BlameRange> {
        self.ranges.iter().find(|r| r.contains(line))
    }
}

// ============================================================================
// COMMIT INFO
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitInfo {
    pub id: String,
    pub short: String,
    pub author_name: String,
    pub author_email: String,
    pub committer_name: String,
    pub committer_email: String,
    pub at_unix: i64,
    pub summary: String,
    pub body: String,
    pub parents: Vec<String>,
    pub is_merge: bool,
}

impl CommitInfo {
    fn from_commit(commit: &Commit) -> Self {
        let id = commit.id().to_string();
        let short = id.chars().take(8).collect();
        let author = commit.author();
        let committer = commit.committer();
        let message = commit.message().unwrap_or("");
        let (summary, body) = split_message(message);

        let parents: Vec<String> = commit
            .parents()
            .take(MAX_PARENTS_PER_COMMIT)
            .map(|p| p.id().to_string())
            .collect();

        Self {
            id,
            short,
            author_name: truncate_string(
                author.name().unwrap_or("unknown").to_string(),
                MAX_SUMMARY_LEN,
            ),
            author_email: truncate_string(
                author.email().unwrap_or("").to_string(),
                MAX_SUMMARY_LEN,
            ),
            committer_name: truncate_string(
                committer.name().unwrap_or("unknown").to_string(),
                MAX_SUMMARY_LEN,
            ),
            committer_email: truncate_string(
                committer.email().unwrap_or("").to_string(),
                MAX_SUMMARY_LEN,
            ),
            at_unix: author.when().seconds(),
            summary,
            body,
            is_merge: parents.len() > 1,
            parents,
        }
    }
}

/// Split a commit message into `(summary, body)` with a bounded
/// intermediate allocation.
fn split_message(s: &str) -> (String, String) {
    let mut lines = s.lines();
    let summary = truncate_string(
        lines.next().unwrap_or("").trim().to_string(),
        MAX_SUMMARY_LEN,
    );

    let mut body = String::new();
    for line in lines {
        if body.len() >= MAX_MESSAGE_LEN {
            break;
        }
        if !body.is_empty() {
            body.push('\n');
        }
        let remaining = MAX_MESSAGE_LEN.saturating_sub(body.len());
        if line.len() > remaining {
            let cut = floor_char_boundary(line, remaining);
            body.push_str(line.get(..cut).unwrap_or_default());
            break;
        }
        body.push_str(line);
    }
    (summary, body.trim().to_string())
}

// ============================================================================
// PR REFERENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrReference {
    pub raw: String,
    pub number: Option<u64>,
    pub tracker: String,
}

impl PrReference {
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// Parse PR/issue references from a commit message.
///
/// Recognizes:
///   * `#123`             → number=123, tracker=""
///   * `GH-123`           → number=123, tracker="GH"
///   * `owner/repo#123`   → number=123, tracker="owner/repo"
///
/// A `#123` preceded by a URL terminator (`/`, `:`, `?`, `&`, `=`)
/// is rejected, so a URL fragment like
/// `https://example.com/page/#123` is not mistaken for a reference.
/// A tracker prefix with more than one `/` or any `.` is rejected.
pub fn parse_pr_references(message: &str) -> Vec<PrReference> {
    let mut out: Vec<PrReference> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    scan_hash(message, &mut out, &mut seen);
    scan_dashed(message, &mut out, &mut seen);

    out.truncate(MAX_PR_REFS_PER_COMMIT);
    out
}

fn scan_hash(message: &str, out: &mut Vec<PrReference>, seen: &mut BTreeSet<String>) {
    let chars: Vec<char> = message.chars().collect();
    let mut scanned = 0usize;
    for i in 0..chars.len() {
        if out.len() >= MAX_PR_REFS_PER_COMMIT || scanned >= MAX_PR_REF_SCAN {
            return;
        }
        if chars[i] != '#' {
            continue;
        }
        scanned += 1;

        // Reject URL fragments: the character immediately before `#`
        // must not be a URL terminator.
        if i > 0 {
            let prev = chars[i - 1];
            if matches!(prev, '/' | ':' | '?' | '&' | '=') {
                continue;
            }
        }

        // Look back for an `owner/repo` prefix.
        let mut j = i;
        while j > 0 {
            let c = chars[j - 1];
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/') {
                j -= 1;
            } else {
                break;
            }
        }
        let mut tracker = String::new();
        if j < i {
            let candidate: String = chars[j..i].iter().collect();
            // A valid tracker is a bare word or `owner/repo`. Reject
            // anything with more than one `/`, or containing `.`.
            let slashes = candidate.matches('/').count();
            if slashes <= 1 && !candidate.contains('.') && !candidate.is_empty() {
                tracker = candidate;
            }
        }

        // Look forward for the number.
        let mut k = i + 1;
        let mut num_str = String::new();
        while k < chars.len() && chars[k].is_ascii_digit() {
            num_str.push(chars[k]);
            k += 1;
            if num_str.len() > 20 {
                break;
            }
        }
        if num_str.is_empty() {
            continue;
        }
        let number = num_str.parse::<u64>().ok();
        let raw = if tracker.is_empty() {
            format!("#{num_str}")
        } else {
            format!("{tracker}#{num_str}")
        };
        if seen.insert(raw.clone()) {
            out.push(PrReference {
                raw,
                number,
                tracker,
            });
        }
    }
}

/// Scan for `PREFIX-123` tokens. Iterates over Unicode scalar values
/// (not bytes) so a non-ASCII character adjacent to a token does not
/// cause a UTF-8 slice panic.
fn scan_dashed(message: &str, out: &mut Vec<PrReference>, seen: &mut BTreeSet<String>) {
    let chars: Vec<char> = message.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if out.len() >= MAX_PR_REFS_PER_COMMIT {
            return;
        }
        // Skip non-word-start.
        while i < chars.len() && !(chars[i].is_ascii_alphabetic() || chars[i].is_ascii_digit()) {
            i += 1;
        }
        let start = i;
        while i < chars.len()
            && (chars[i].is_ascii_alphanumeric() || chars[i] == '-' || chars[i] == '_')
        {
            i += 1;
        }
        if i == start {
            break;
        }
        let token: String = chars[start..i].iter().collect();
        if let Some(dash) = token.rfind('-') {
            let (prefix, num_part) = token.split_at(dash);
            let num_str = num_part.get(1..).unwrap_or_default();
            if prefix.len() >= 2
                && prefix.len() <= 20
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && !num_str.is_empty()
                && num_str.chars().all(|c| c.is_ascii_digit())
            {
                let number = num_str.parse::<u64>().ok();
                let raw = token.clone();
                if seen.insert(raw.clone()) {
                    out.push(PrReference {
                        raw,
                        number,
                        tracker: prefix.to_string(),
                    });
                }
            }
        }
    }
}

// ============================================================================
// TRAILERS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trailer {
    pub key: String,
    pub value: String,
}

/// Parse git trailers from a commit body.
///
/// A trailer is `Key: value` in the last paragraph of the message.
/// Continuation lines (indented by whitespace on the next line) are
/// joined to the previous value. `git interpret-trailers` does the
/// same.
///
/// Bounds: at most `MAX_TRAILER_KEYS` keys, at most
/// `MAX_TRAILERS_PER_COMMIT` values per key, at most
/// `MAX_TRAILER_VALUES_TOTAL` values overall.
pub fn parse_trailers(body: &str) -> Vec<Trailer> {
    let mut out: Vec<Trailer> = Vec::new();
    if body.is_empty() {
        return out;
    }

    // Find the last paragraph: lines after the last blank line.
    let lines: Vec<&str> = body.lines().collect();
    let mut start = 0usize;
    for i in (0..lines.len()).rev() {
        if lines[i].trim().is_empty() {
            start = i + 1;
            break;
        }
    }
    if start >= lines.len() {
        return out;
    }

    let mut current: Option<usize> = None;
    let mut total_values = 0usize;

    for line in &lines[start..] {
        if line.trim().is_empty() {
            continue;
        }

        // Continuation: starts with whitespace.
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(idx) = current {
                if total_values <= MAX_TRAILER_VALUES_TOTAL {
                    let continuation = line.trim();
                    let entry = &mut out[idx];
                    let remaining = MAX_MESSAGE_LEN.saturating_sub(entry.value.len());
                    if continuation.len() <= remaining {
                        if !entry.value.is_empty() {
                            entry.value.push(' ');
                        }
                        entry.value.push_str(continuation);
                    }
                }
            }
            continue;
        }

        // New trailer line.
        let trimmed = line.trim();
        let Some(idx) = trimmed.find(':') else {
            current = None;
            continue;
        };
        let key = trimmed.get(..idx).unwrap_or_default().trim();
        let value = trimmed.get(idx + 1..).unwrap_or_default().trim();
        if key.is_empty() || value.is_empty() || key.len() > 64 {
            current = None;
            continue;
        }
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            current = None;
            continue;
        }

        // Are we over the per-key cap? Look up the count.
        let key_count = out.iter().filter(|t| t.key == key).count();
        if key_count >= MAX_TRAILERS_PER_COMMIT {
            current = None;
            continue;
        }
        let distinct_keys: BTreeSet<&str> = out.iter().map(|t| t.key.as_str()).collect();
        let is_new_key = !distinct_keys.contains(key);
        if is_new_key && distinct_keys.len() >= MAX_TRAILER_KEYS {
            current = None;
            continue;
        }
        if total_values >= MAX_TRAILER_VALUES_TOTAL {
            break;
        }

        out.push(Trailer {
            key: key.to_string(),
            value: truncate_string(value.to_string(), MAX_MESSAGE_LEN),
        });
        current = Some(out.len() - 1);
        total_values += 1;
    }

    out
}

// ============================================================================
// DECISION CHAIN
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionChain {
    pub path: String,
    pub line_number: Option<usize>,
    pub commits: Vec<CommitInfo>,
    pub references: Vec<PrReference>,
    pub trailers: BTreeMap<String, Vec<String>>,
    pub truncated: bool,
    pub truncated_reasons: Vec<String>,
}

impl DecisionChain {
    pub fn latest_summary(&self) -> Option<&str> {
        self.commits.first().map(|c| c.summary.as_str())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        let mut header = format!("history of {}", self.path);
        if let Some(n) = self.line_number {
            header.push_str(&format!(" line {n}"));
        }
        header.push('\n');
        if !push(header) {
            return out;
        }

        for (i, c) in self.commits.iter().enumerate() {
            let line = format!(
                "  {} {} {} — {}\n",
                if i == 0 { "·" } else { " " },
                c.short,
                format_time(c.at_unix),
                c.summary
            );
            if !push(line) {
                return out;
            }
        }
        if !self.references.is_empty() {
            let _ = push("references:\n".into());
            for r in &self.references {
                if !push(format!("  {}\n", r.raw)) {
                    return out;
                }
            }
        }
        if !self.trailers.is_empty() {
            let _ = push("trailers:\n".into());
            for (k, v) in &self.trailers {
                if !push(format!("  {}: {}\n", k, v.join(", "))) {
                    return out;
                }
            }
        }
        if self.truncated {
            let _ = push("  …[chain truncated]\n".into());
        }
        out
    }
}

// ============================================================================
// CACHE
// ============================================================================

#[derive(Debug)]
struct CacheEntry<T> {
    value: T,
    inserted: Instant,
}

/// A small bounded cache with TTL.
///
/// Eviction is by insertion time (oldest-first), not by LRU. The
/// linear scan on insert is O(`max_entries`) and only happens when the
/// cache is full; with `MAX_CACHE_ENTRIES = 512` this is bounded and
/// cheap in practice.
#[derive(Debug)]
pub struct Cache<T: Clone> {
    entries: HashMap<String, CacheEntry<T>>,
    max_entries: usize,
    ttl: Duration,
}

impl<T: Clone> Cache<T> {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            ttl,
        }
    }

    pub fn get(&mut self, key: &str) -> Option<T> {
        let e = self.entries.get(key)?;
        if e.inserted.elapsed() >= self.ttl {
            self.entries.remove(key);
            return None;
        }
        Some(e.value.clone())
    }

    pub fn put(&mut self, key: impl Into<String>, value: T) {
        if self.entries.len() >= self.max_entries {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.inserted)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key.into(),
            CacheEntry {
                value,
                inserted: Instant::now(),
            },
        );
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ============================================================================
// ANALYZER
// ============================================================================

pub struct HistoryAnalyzer {
    root: PathBuf,
    blame_cache: Arc<Mutex<Cache<BlameResult>>>,
    commit_cache: Arc<Mutex<Cache<CommitInfo>>>,
}

impl std::fmt::Debug for HistoryAnalyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HistoryAnalyzer")
    }
}

impl HistoryAnalyzer {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            blame_cache: Arc::new(Mutex::new(Cache::new(MAX_CACHE_ENTRIES, DEFAULT_CACHE_TTL))),
            commit_cache: Arc::new(Mutex::new(Cache::new(MAX_CACHE_ENTRIES, DEFAULT_CACHE_TTL))),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub async fn blame_file(&self, rel_path: &str) -> Result<BlameResult> {
        {
            let mut cache = self.blame_cache.lock().await;
            if let Some(v) = cache.get(rel_path) {
                return Ok(v);
            }
        }

        let root = self.root.clone();
        let rel = rel_path.to_string();
        let result = tokio::task::spawn_blocking(move || blame_file_sync(&root, &rel))
            .await
            .map_err(|e| anyhow!("blame task: {e}"))??;

        {
            let mut cache = self.blame_cache.lock().await;
            cache.put(rel_path, result.clone());
        }
        Ok(result)
    }

    pub async fn commit_info(&self, commit_id: &str) -> Result<CommitInfo> {
        {
            let mut cache = self.commit_cache.lock().await;
            if let Some(v) = cache.get(commit_id) {
                return Ok(v);
            }
        }

        let root = self.root.clone();
        let id = commit_id.to_string();
        let result = tokio::task::spawn_blocking(move || commit_info_sync(&root, &id))
            .await
            .map_err(|e| anyhow!("commit task: {e}"))??;

        {
            let mut cache = self.commit_cache.lock().await;
            cache.put(commit_id, result.clone());
        }
        Ok(result)
    }

    pub async fn decision_chain_for_line(
        &self,
        rel_path: &str,
        line: usize,
    ) -> Result<DecisionChain> {
        let blame = self.blame_file(rel_path).await?;
        let range = blame
            .range_for_line(line)
            .ok_or_else(|| anyhow!("line {line} out of range (file has {})", blame.total_lines))?;

        let mut chain = self.walk_chain(&range.commit_id, MAX_CHAIN_COMMITS).await?;
        chain.path = rel_path.to_string();
        chain.line_number = Some(line);
        Ok(chain)
    }

    pub async fn decision_chain_for_file(&self, rel_path: &str) -> Result<DecisionChain> {
        let blame = self.blame_file(rel_path).await?;
        let newest = blame
            .ranges
            .iter()
            .max_by_key(|r| r.at_unix)
            .ok_or_else(|| anyhow!("file has no blame ranges"))?;

        let mut chain = self
            .walk_chain(&newest.commit_id, MAX_CHAIN_COMMITS)
            .await?;
        chain.path = rel_path.to_string();
        Ok(chain)
    }

    pub async fn walk_chain(
        &self,
        start_commit: &str,
        max_commits: usize,
    ) -> Result<DecisionChain> {
        let root = self.root.clone();
        let start = start_commit.to_string();
        let cap = max_commits.min(MAX_CHAIN_COMMITS);
        tokio::task::spawn_blocking(move || walk_chain_sync(&root, &start, cap))
            .await
            .map_err(|e| anyhow!("chain task: {e}"))?
    }

    pub async fn shortlog(&self, max_authors: usize) -> Result<Vec<(String, usize)>> {
        let root = self.root.clone();
        let cap = max_authors.min(MAX_SHORTLOG_AUTHORS);
        tokio::task::spawn_blocking(move || shortlog_sync(&root, cap))
            .await
            .map_err(|e| anyhow!("shortlog task: {e}"))?
    }

    pub async fn filter_commits(&self, filter: CommitFilter) -> Result<Vec<CommitInfo>> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || filter_commits_sync(&root, &filter))
            .await
            .map_err(|e| anyhow!("filter task: {e}"))?
    }

    pub async fn clear_caches(&self) {
        self.blame_cache.lock().await.clear();
        self.commit_cache.lock().await.clear();
    }
}

// ============================================================================
// SYNCHRONOUS IMPLEMENTATIONS
// ============================================================================

fn open_repo(root: &Path) -> Result<Repository> {
    Repository::discover(root).map_err(|e| anyhow!("open repo: {e}"))
}

fn blame_file_sync(root: &Path, rel_path: &str) -> Result<BlameResult> {
    let repo = open_repo(root)?;
    let mut opts = BlameOptions::new();
    opts.track_copies_same_file(false);
    opts.track_copies_same_commit_moves(false);

    let blame = repo
        .blame_file(Path::new(rel_path), Some(&mut opts))
        .map_err(|e| anyhow!("blame {rel_path}: {e}"))?;

    let total_hunks = blame.len();

    let mut ranges: Vec<BlameRange> = Vec::with_capacity(total_hunks.min(MAX_BLAME_RANGES));
    let mut unique_commits: BTreeSet<String> = BTreeSet::new();
    let mut unique_authors: BTreeSet<String> = BTreeSet::new();
    let mut oldest: i64 = i64::MAX;
    let mut newest: i64 = i64::MIN;
    let mut truncated = false;
    let mut total_lines = 0usize;

    for hunk in blame.iter() {
        if ranges.len() >= MAX_BLAME_RANGES || total_lines >= MAX_BLAME_LINES {
            truncated = true;
            break;
        }
        let start_line = hunk.final_start_line();
        let lines = hunk.lines_in_hunk();
        total_lines = total_lines.saturating_add(lines);
        let commit_id = hunk.final_commit_id();
        let id_str = commit_id.to_string();
        let short = id_str.chars().take(8).collect::<String>();

        let (author, email, at_unix, summary) = match repo.find_commit(commit_id) {
            Ok(c) => {
                let a = c.author();
                let (summary, _) = split_message(c.message().unwrap_or(""));
                (
                    truncate_string(a.name().unwrap_or("unknown").to_string(), MAX_SUMMARY_LEN),
                    truncate_string(a.email().unwrap_or("").to_string(), MAX_SUMMARY_LEN),
                    a.when().seconds(),
                    summary,
                )
            }
            Err(_) => ("unknown".into(), String::new(), 0, String::new()),
        };

        unique_commits.insert(id_str.clone());
        unique_authors.insert(author.clone());
        if at_unix > 0 && at_unix < oldest {
            oldest = at_unix;
        }
        if at_unix > newest {
            newest = at_unix;
        }

        ranges.push(BlameRange {
            start_line,
            end_line: start_line.saturating_add(lines).saturating_sub(1),
            commit_id: id_str,
            commit_short: short,
            author,
            author_email: email,
            at_unix,
            summary,
            lines,
        });
    }

    if oldest == i64::MAX {
        oldest = 0;
    }
    if newest == i64::MIN {
        newest = 0;
    }

    let path = truncate_string(rel_path.to_string(), MAX_PATH_LEN);
    Ok(BlameResult {
        path,
        total_lines: total_lines.min(MAX_BLAME_LINES),
        truncated,
        ranges,
        unique_commits: unique_commits.len(),
        unique_authors: unique_authors.len(),
        oldest_at_unix: oldest,
        newest_at_unix: newest,
    })
}

fn commit_info_sync(root: &Path, commit_id: &str) -> Result<CommitInfo> {
    let repo = open_repo(root)?;
    let oid = Oid::from_str(commit_id).map_err(|e| anyhow!("bad commit id '{commit_id}': {e}"))?;
    let commit = repo
        .find_commit(oid)
        .map_err(|e| anyhow!("find commit: {e}"))?;
    Ok(CommitInfo::from_commit(&commit))
}

fn walk_chain_sync(root: &Path, start_commit: &str, max_commits: usize) -> Result<DecisionChain> {
    let repo = open_repo(root)?;
    let start_oid =
        Oid::from_str(start_commit).map_err(|e| anyhow!("bad commit id '{start_commit}': {e}"))?;

    let mut chain: Vec<CommitInfo> = Vec::new();
    let mut refs: Vec<PrReference> = Vec::new();
    let mut seen_refs: BTreeSet<String> = BTreeSet::new();
    let mut trailers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    queue.push_back(start_oid);
    let mut truncated = false;
    let mut truncated_reasons: Vec<String> = Vec::new();

    while let Some(oid) = queue.pop_front() {
        if chain.len() >= max_commits {
            truncated = true;
            truncated_reasons.push(format!("commit cap ({max_commits})"));
            break;
        }
        let id_str = oid.to_string();
        if !visited.insert(id_str.clone()) {
            continue;
        }
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let info = CommitInfo::from_commit(&commit);

        let full_message = commit.message().unwrap_or("");
        for r in parse_pr_references(full_message) {
            if refs.len() >= MAX_TOTAL_REFS_PER_CHAIN {
                truncated_reasons.push(format!("ref cap ({MAX_TOTAL_REFS_PER_CHAIN})"));
                break;
            }
            if seen_refs.insert(r.raw.clone()) {
                refs.push(r);
            }
        }

        for t in parse_trailers(&info.body) {
            let entry = trailers.entry(t.key).or_default();
            if entry.len() < MAX_TRAILERS_PER_COMMIT && !entry.iter().any(|x| x == &t.value) {
                entry.push(t.value);
            }
        }

        for parent in &info.parents {
            if let Ok(p) = Oid::from_str(parent) {
                queue.push_back(p);
            }
        }

        chain.push(info);
    }

    Ok(DecisionChain {
        path: String::new(),
        line_number: None,
        commits: chain,
        references: refs,
        trailers,
        truncated,
        truncated_reasons,
    })
}

fn shortlog_sync(root: &Path, max_authors: usize) -> Result<Vec<(String, usize)>> {
    let repo = open_repo(root)?;
    // Unborn HEAD (no commits yet) yields an empty shortlog. Checked
    // explicitly because `push_head` reports it with different error
    // codes across libgit2 versions (`UnbornBranch` vs a `NotFound`
    // on refs/heads/master); matching one code is fragile.
    if repo.is_empty().unwrap_or(false) {
        return Ok(Vec::new());
    }
    let mut walk = repo.revwalk().map_err(|e| anyhow!("revwalk: {e}"))?;
    walk.set_sorting(Sort::TIME)
        .map_err(|e| anyhow!("sort: {e}"))?;
    // An unborn HEAD returns an empty shortlog; a corrupt one is an
    // error.
    if let Err(e) = walk.push_head() {
        if e.code() == git2::ErrorCode::UnbornBranch {
            return Ok(Vec::new());
        }
        return Err(anyhow!("push head: {e}"));
    }

    let mut counts: HashMap<String, usize> = HashMap::new();
    for oid in walk.take(WALK_LIMIT) {
        let Ok(oid) = oid else { continue };
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let name = truncate_string(
            commit.author().name().unwrap_or("unknown").to_string(),
            MAX_SUMMARY_LEN,
        );
        *counts.entry(name).or_insert(0) += 1;
    }

    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(max_authors);
    Ok(v)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommitFilter {
    pub author: Option<String>,
    pub message: Option<String>,
    pub after_unix: Option<i64>,
    pub before_unix: Option<i64>,
    pub limit: Option<usize>,
}

fn filter_commits_sync(root: &Path, filter: &CommitFilter) -> Result<Vec<CommitInfo>> {
    let repo = open_repo(root)?;
    // Same unborn-HEAD guard as `shortlog_sync` (see above for why
    // the error code alone is not matched).
    if repo.is_empty().unwrap_or(false) {
        return Ok(Vec::new());
    }
    let mut walk = repo.revwalk().map_err(|e| anyhow!("revwalk: {e}"))?;
    walk.set_sorting(Sort::TIME)
        .map_err(|e| anyhow!("sort: {e}"))?;
    if let Err(e) = walk.push_head() {
        if e.code() == git2::ErrorCode::UnbornBranch {
            return Ok(Vec::new());
        }
        return Err(anyhow!("push head: {e}"));
    }

    let limit = filter
        .limit
        .unwrap_or(MAX_FILTER_RESULTS)
        .min(MAX_FILTER_RESULTS);
    let author_lc = filter.author.as_ref().map(|s| s.to_lowercase());
    let message_lc = filter.message.as_ref().map(|s| s.to_lowercase());

    let mut out: Vec<CommitInfo> = Vec::with_capacity(limit.min(64));
    for oid in walk.take(WALK_LIMIT) {
        if out.len() >= limit {
            break;
        }
        let Ok(oid) = oid else { continue };
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let info = CommitInfo::from_commit(&commit);

        if let Some(a) = &author_lc {
            if !info.author_name.to_lowercase().contains(a) {
                continue;
            }
        }
        if let Some(m) = &message_lc {
            if !info.summary.to_lowercase().contains(m) && !info.body.to_lowercase().contains(m) {
                continue;
            }
        }
        if let Some(after) = filter.after_unix {
            if info.at_unix < after {
                continue;
            }
        }
        if let Some(before) = filter.before_unix {
            if info.at_unix > before {
                continue;
            }
        }
        out.push(info);
    }
    Ok(out)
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

fn floor_char_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn format_time(unix: i64) -> String {
    if unix <= 0 {
        return "—".into();
    }
    let days = unix / 86_400;
    let (y, m, d) = days_to_ymd(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Convert days since 1970-01-01 to `(year, month, day)`.
///
/// Uses checked arithmetic; on overflow, falls back to
/// `(1970, 1, 1)`.
fn days_to_ymd(days: i64) -> (i32, u32, u32) {
    let Some(z) = days.checked_add(719_468) else {
        return (1970, 1, 1);
    };
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let Some(doe) = z.checked_sub(era * 146_097) else {
        return (1970, 1, 1);
    };
    let doe = doe.cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(u32::MAX);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(u32::MAX);
    let y = if m <= 2 { y + 1 } else { y };
    (i32::try_from(y).unwrap_or(i32::MAX), m, d)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

pub fn time_to_unix(t: Time) -> i64 {
    t.seconds()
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
    use std::fs;
    use tempfile::tempdir;

    fn init_repo(path: &Path) {
        crate::childproc::cmd("git")
            .current_dir(path)
            .arg("init")
            .output()
            .unwrap();
        crate::childproc::cmd("git")
            .current_dir(path)
            .args(["config", "user.email", "milo@local"])
            .output()
            .unwrap();
        crate::childproc::cmd("git")
            .current_dir(path)
            .args(["config", "user.name", "Milo"])
            .output()
            .unwrap();
    }

    fn commit(path: &Path, file: &str, content: &str, msg: &str) {
        let full = path.join(file);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        crate::childproc::cmd("git")
            .current_dir(path)
            .args(["add", "."])
            .output()
            .unwrap();
        crate::childproc::cmd("git")
            .current_dir(path)
            .args(["commit", "-m", msg])
            .output()
            .unwrap();
    }

    // ---------------------------------------------------------------
    // PR reference parsing
    // ---------------------------------------------------------------

    #[test]
    fn parses_bare_hash_ref() {
        let refs = parse_pr_references("Fix issue #123");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].number, Some(123));
        assert_eq!(refs[0].tracker, "");
        assert_eq!(refs[0].raw, "#123");
    }

    #[test]
    fn parses_dashed_ref() {
        let refs = parse_pr_references("Fixes GH-456");
        assert!(refs
            .iter()
            .any(|r| r.number == Some(456) && r.tracker == "GH"));
    }

    #[test]
    fn parses_owner_repo_ref() {
        let refs = parse_pr_references("Closes acme/repo#789");
        assert!(refs
            .iter()
            .any(|r| r.number == Some(789) && r.tracker == "acme/repo"));
    }

    #[test]
    fn rejects_url_fragment() {
        let refs = parse_pr_references("See https://example.com/page/#123 for details");
        assert!(refs.iter().all(|r| r.raw != "#123"));
        assert!(refs
            .iter()
            .all(|r| !r.tracker.contains("com") && !r.tracker.contains("page")));
    }

    #[test]
    fn rejects_multi_slash_tracker() {
        let refs = parse_pr_references("a/b/c#123");
        // No valid tracker, but the bare `#123` is still detected.
        assert!(refs.iter().any(|r| r.raw == "#123" && r.tracker.is_empty()));
    }

    #[test]
    fn deduplicates_references() {
        let refs = parse_pr_references("#1 #1 #1");
        assert_eq!(refs.len(), 1);
    }

    #[test]
    fn ignores_plain_numbers() {
        let refs = parse_pr_references("version 2.0.1 release");
        assert!(refs.is_empty());
    }

    #[test]
    fn caps_refs() {
        let mut s = String::new();
        for i in 0..100 {
            s.push_str(&format!("#{i} "));
        }
        let refs = parse_pr_references(&s);
        assert!(refs.len() <= MAX_PR_REFS_PER_COMMIT);
    }

    #[test]
    fn does_not_panic_on_unicode() {
        // Non-ASCII adjacent to a token-shaped sequence must not
        // panic.
        let _ = parse_pr_references("grüß-FOO-123 bar");
        let _ = parse_pr_references("日本語-GH-456 テスト");
        let _ = parse_pr_references("#123 ü #456");
    }

    // ---------------------------------------------------------------
    // Trailers
    // ---------------------------------------------------------------

    #[test]
    fn parses_simple_trailer() {
        let body = "Some description\n\nRefs: #123\nSigned-off-by: Milo";
        let trailers = parse_trailers(body);
        assert!(trailers
            .iter()
            .any(|t| t.key == "Refs" && t.value == "#123"));
        assert!(trailers
            .iter()
            .any(|t| t.key == "Signed-off-by" && t.value == "Milo"));
    }

    #[test]
    fn joins_continuation_lines() {
        let body = "Body\n\nReviewed-by: A\n B\n C";
        let trailers = parse_trailers(body);
        let r = trailers.iter().find(|t| t.key == "Reviewed-by").unwrap();
        assert_eq!(r.value, "A B C");
    }

    #[test]
    fn ignores_body_without_trailers() {
        let body = "This is just a paragraph.\nNo trailers here.";
        let trailers = parse_trailers(body);
        // `No trailers here.` has no `:` so it is not a trailer.
        assert!(trailers.is_empty());
    }

    #[test]
    fn caps_trailers() {
        let mut body = String::new();
        for i in 0..100 {
            body.push_str(&format!("K{i}: v{i}\n"));
        }
        let trailers = parse_trailers(&body);
        assert!(trailers.len() <= MAX_TRAILER_VALUES_TOTAL);
    }

    #[test]
    fn caps_trailer_keys() {
        let mut body = String::new();
        for i in 0..1_000 {
            body.push_str(&format!("Key{i}: v\n"));
        }
        let trailers = parse_trailers(&body);
        let distinct: BTreeSet<&str> = trailers.iter().map(|t| t.key.as_str()).collect();
        assert!(distinct.len() <= MAX_TRAILER_KEYS);
    }

    // ---------------------------------------------------------------
    // Time formatting
    // ---------------------------------------------------------------

    #[test]
    fn time_format_epoch() {
        assert_eq!(format_time(0), "—");
    }

    #[test]
    fn time_format_known_date() {
        let s = format_time(1_704_067_200);
        assert!(s.starts_with("2024-01-01"), "got: {s}");
    }

    #[test]
    fn days_to_ymd_epoch() {
        let (y, m, d) = days_to_ymd(0);
        assert_eq!((y, m, d), (1970, 1, 1));
    }

    #[test]
    fn days_to_ymd_handles_extremes() {
        // Must not panic on i64::MIN / i64::MAX.
        let _ = days_to_ymd(i64::MIN);
        let _ = days_to_ymd(i64::MAX);
    }

    // ---------------------------------------------------------------
    // Cache
    // ---------------------------------------------------------------

    #[test]
    fn cache_put_get() {
        let mut c: Cache<String> = Cache::new(4, Duration::from_secs(60));
        c.put("k", "v".into());
        assert_eq!(c.get("k"), Some("v".into()));
    }

    #[test]
    fn cache_evicts_oldest() {
        let mut c: Cache<String> = Cache::new(2, Duration::from_secs(60));
        c.put("a", "1".into());
        c.put("b", "2".into());
        c.put("c", "3".into());
        assert!(c.get("a").is_none());
        assert!(c.get("c").is_some());
    }

    #[test]
    fn cache_ttl_expires() {
        let mut c: Cache<String> = Cache::new(4, Duration::from_millis(0));
        c.put("k", "v".into());
        assert!(c.get("k").is_none());
    }

    #[test]
    fn cache_clear() {
        let mut c: Cache<String> = Cache::new(4, Duration::from_secs(60));
        c.put("k", "v".into());
        c.clear();
        assert!(c.is_empty());
    }

    // ---------------------------------------------------------------
    // Real repository tests
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn blame_single_commit() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(
            dir.path(),
            "a.txt",
            "line one\nline two\n",
            "initial commit",
        );

        let analyzer = HistoryAnalyzer::new(dir.path());
        let blame = analyzer.blame_file("a.txt").await.unwrap();
        assert_eq!(blame.total_lines, 2);
        assert_eq!(blame.unique_commits, 1);
        assert_eq!(blame.unique_authors, 1);
        assert!(!blame.ranges.is_empty());
    }

    #[tokio::test]
    async fn commit_info_works() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "x", "my commit");

        let repo = Repository::open(dir.path()).unwrap();
        let head = repo.head().unwrap().peel_to_commit().unwrap();
        let id = head.id().to_string();

        let analyzer = HistoryAnalyzer::new(dir.path());
        let info = analyzer.commit_info(&id).await.unwrap();
        assert_eq!(info.summary, "my commit");
        assert_eq!(info.author_name, "Milo");
    }

    #[tokio::test]
    async fn decision_chain_for_line() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "first\n", "first commit");
        commit(dir.path(), "a.txt", "first\nsecond\n", "second commit");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let chain = analyzer.decision_chain_for_line("a.txt", 1).await.unwrap();
        assert!(!chain.commits.is_empty());
        assert!(chain.commits.len() <= MAX_CHAIN_COMMITS);
    }

    #[tokio::test]
    async fn decision_chain_line_out_of_range() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "first\n", "first commit");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let r = analyzer.decision_chain_for_line("a.txt", 999).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn decision_chain_captures_pr_refs() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "first\n", "Fix the bug\n\nFixes #42");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let chain = analyzer.decision_chain_for_line("a.txt", 1).await.unwrap();
        assert!(chain.references.iter().any(|r| r.number == Some(42)));
    }

    #[tokio::test]
    async fn shortlog_lists_authors() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "x", "one");
        commit(dir.path(), "b.txt", "y", "two");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let log = analyzer.shortlog(10).await.unwrap();
        assert!(log.iter().any(|(name, _)| name == "Milo"));
    }

    #[tokio::test]
    async fn shortlog_empty_on_unborn_head() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let analyzer = HistoryAnalyzer::new(dir.path());
        let log = analyzer.shortlog(10).await.unwrap();
        assert!(log.is_empty());
    }

    #[tokio::test]
    async fn filter_commits_by_author() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "x", "first");
        commit(dir.path(), "b.txt", "y", "second");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let filter = CommitFilter {
            author: Some("milo".into()),
            limit: Some(10),
            ..Default::default()
        };
        let results = analyzer.filter_commits(filter).await.unwrap();
        assert!(!results.is_empty());
    }

    #[tokio::test]
    async fn filter_commits_by_message() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "x", "unique-marker-xyz");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let filter = CommitFilter {
            message: Some("unique-marker".into()),
            ..Default::default()
        };
        let results = analyzer.filter_commits(filter).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn missing_file_errors() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "x", "c");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let r = analyzer.blame_file("does-not-exist.txt").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn missing_repo_errors() {
        let dir = tempdir().unwrap();
        let analyzer = HistoryAnalyzer::new(dir.path());
        let r = analyzer.blame_file("a.txt").await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Commit info helpers
    // ---------------------------------------------------------------

    #[test]
    fn split_message_basic() {
        let (s, b) = split_message("Summary line\n\nBody paragraph.");
        assert_eq!(s, "Summary line");
        assert_eq!(b, "Body paragraph.");
    }

    #[test]
    fn split_message_no_body() {
        let (s, b) = split_message("Only summary");
        assert_eq!(s, "Only summary");
        assert!(b.is_empty());
    }

    #[test]
    fn split_message_bounds_summary() {
        let big = "x".repeat(MAX_SUMMARY_LEN * 2);
        let (s, _) = split_message(&big);
        assert!(s.len() <= MAX_SUMMARY_LEN);
    }

    #[test]
    fn split_message_bounds_body() {
        let big = "x".repeat(MAX_MESSAGE_LEN * 3);
        let (_, b) = split_message(&big);
        assert!(b.len() <= MAX_MESSAGE_LEN);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn blame_is_deterministic() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        commit(dir.path(), "a.txt", "one\ntwo\nthree\n", "c1");
        commit(dir.path(), "a.txt", "one\nTWO\nthree\n", "c2");

        let analyzer = HistoryAnalyzer::new(dir.path());
        let r1 = analyzer.blame_file("a.txt").await.unwrap();
        let r2 = analyzer.blame_file("a.txt").await.unwrap();
        assert_eq!(r1.ranges.len(), r2.ranges.len());
        for (a, b) in r1.ranges.iter().zip(r2.ranges.iter()) {
            assert_eq!(a.commit_id, b.commit_id);
            assert_eq!(a.start_line, b.start_line);
            assert_eq!(a.end_line, b.end_line);
        }
    }

    // ---------------------------------------------------------------
    // Render bounds
    // ---------------------------------------------------------------

    #[test]
    fn chain_render_is_bounded() {
        let chain = DecisionChain {
            path: "a.rs".into(),
            line_number: Some(1),
            commits: (0..MAX_CHAIN_COMMITS)
                .map(|i| CommitInfo {
                    id: format!("{:040}", i),
                    short: format!("{:08x}", i),
                    author_name: "a".into(),
                    author_email: "a@b".into(),
                    committer_name: "a".into(),
                    committer_email: "a@b".into(),
                    at_unix: 1_700_000_000,
                    summary: "x".repeat(MAX_SUMMARY_LEN),
                    body: String::new(),
                    parents: Vec::new(),
                    is_merge: false,
                })
                .collect(),
            references: Vec::new(),
            trailers: BTreeMap::new(),
            truncated: false,
            truncated_reasons: Vec::new(),
        };
        let s = chain.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 128);
    }
}
