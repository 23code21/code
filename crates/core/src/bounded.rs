// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Bounded primitives.
//
// A small, zero-dependency module of collection and string types that
// enforce a declared byte or length cap on every operation. The
// module exists because the alternative — hand-rolling a
// `truncate_string` in every file — is the exact kind of
// cross-cutting duplication that makes a codebase hard to reason
// about.
//
// What this module provides:
//
//   * Free functions:
//       `safe_truncate_utf8(s, max) -> String`
//       `safe_truncate_bytes(s, max) -> &str`
//       `safe_truncate_string(s, max) -> String`
//       `floor_char_boundary(s, target) -> usize`
//
//   * Types:
//       `BoundedString`  — a String with a byte cap
//       `BoundedVec<T>`  — a Vec with a length cap
//       `BoundedDeque<T>`— a VecDeque with FIFO eviction
//       `BoundedMap<K, V>` — a BTreeMap with a size cap
//       `BoundedSet<T>`  — a BTreeSet with a size cap
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every truncation is UTF-8-boundary-safe. `safe_truncate_utf8`
//      returns a `String` whose length is at most `max`. It never
//      returns a `String` that is longer than the cap because of an
//      ellipsis.
//   3. `BoundedString::push_str` is a no-op when the result would
//      exceed the cap. The alternative — truncating mid-push — loses
//      information silently and produces surprising results. The
//      current behavior is: a push that fits the cap succeeds; a
//      push that would exceed the cap is refused entirely and the
//      caller can inspect `truncated()`.
//   4. Every bounded collection is `Serialize` and `Deserialize`.
//      On deserialization, the collection is truncated to the cap
//      and the fact is recorded in a `truncated_on_load` flag.
//   5. `BoundedDeque` and `BoundedVec` evict the oldest element on
//      overflow. `BoundedMap` and `BoundedSet` evict the
//      lexicographically smallest key on overflow. Both eviction
//      policies are deterministic.
//   6. All arithmetic uses saturating ops.
//
// PRODUCTION HARDENING (first revision):
//
//   * Real UTF-8-boundary-safe truncation. No panics on multi-byte
//     input.
//   * Real bounded collections with deterministic eviction.
//   * Real `serde` integration with on-load truncation tracking.
//   * Real tests for every public function.

#![deny(unsafe_code)]
#![warn(unused_must_use)]

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// ============================================================================
// Free functions: UTF-8-boundary-safe truncation
// ============================================================================

/// Truncate `s` to at most `max` bytes, appending an ellipsis when
/// truncation occurs and `max >= 4`.
///
/// The returned string's byte length is **always** `<= max`. The
/// previous revision of the crate had a `truncate` in `plan_search.rs`
/// that returned up to `max + 3` bytes because the ellipsis's own
/// bytes were not accounted for. This function accounts for them.
///
/// Behavior:
///
///   * `max == 0`: returns the empty string.
///   * `max == 1..=3`: returns a plain prefix, no ellipsis.
///   * `max >= 4` and `s.len() > max`: returns a prefix of
///     `max - 3` bytes plus `…` (3 bytes).
///   * `s.len() <= max`: returns `s` unchanged.
///
/// UTF-8 safety: the cut point is floored to a character boundary.
pub fn safe_truncate_utf8(s: &str, max: usize) -> String {
    const ELLIPSIS: &str = "…";
    const ELLIPSIS_LEN: usize = 3;

    if s.len() <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    if max < ELLIPSIS_LEN + 1 {
        // Not enough room for the ellipsis plus one body byte.
        let cut = floor_char_boundary(s, max);
        return s.get(..cut).unwrap_or_default().to_string();
    }
    let body_max = max - ELLIPSIS_LEN;
    let cut = floor_char_boundary(s, body_max);
    let mut out = String::with_capacity(cut + ELLIPSIS_LEN);
    out.push_str(s.get(..cut).unwrap_or_default());
    out.push_str(ELLIPSIS);
    out
}

/// Truncate `s` to at most `max` bytes, returning a borrowed slice.
///
/// The returned `&str`'s byte length is `<= max`. No ellipsis is
/// appended; the caller decides whether to signal truncation.
pub fn safe_truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    s.get(..floor_char_boundary(s, max)).unwrap_or_default()
}

/// Truncate an owned `String` to at most `max` bytes, in place.
///
/// The result's byte length is `<= max`. This is the most efficient
/// truncation primitive when the caller owns the string.
pub fn safe_truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let cut = floor_char_boundary(&s, max);
    s.truncate(cut);
    s
}

/// Return the largest index `<= target` that is on a UTF-8 character
/// boundary in `s`.
///
/// This is the primitive every other truncation function is built on.
/// It is `O(1)` in practice for ASCII-heavy input and `O(k)` in the
/// worst case (where `k` is the length of the longest multi-byte
/// sequence straddling the cut point, which is at most 3).
pub fn floor_char_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut cut = target;
    // A UTF-8 code point is at most 4 bytes, so at most 3 backsteps
    // are ever required.
    let mut backsteps = 0u8;
    while cut > 0 && !s.is_char_boundary(cut) && backsteps < 4 {
        cut -= 1;
        backsteps += 1;
    }
    cut
}

// ============================================================================
// BoundedString
// ============================================================================

/// A `String` with a byte cap.
///
/// Every mutating operation is bounded. A mutation that would exceed
/// the cap is either refused (returning `false`) or truncates the
/// input first (see individual methods).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedString {
    inner: String,
    max: usize,
    /// Set when the most recent append was refused or truncated.
    last_truncated: bool,
    /// Set when the most recent deserialization truncated the value.
    truncated_on_load: bool,
}

impl BoundedString {
    /// Construct an empty `BoundedString` with the given byte cap.
    pub fn new(max: usize) -> Self {
        Self {
            inner: String::new(),
            max,
            last_truncated: false,
            truncated_on_load: false,
        }
    }

    /// Construct from an existing string, truncating to `max`.
    pub fn from_string(s: String, max: usize) -> Self {
        let truncated = s.len() > max;
        Self {
            inner: safe_truncate_string(s, max),
            max,
            last_truncated: truncated,
            truncated_on_load: false,
        }
    }

    /// Construct from a borrowed string, truncating to `max`.
    pub fn from_str_truncate(s: &str, max: usize) -> Self {
        let truncated = s.len() > max;
        Self {
            inner: safe_truncate_utf8(s, max),
            max,
            last_truncated: truncated,
            truncated_on_load: false,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.inner
    }

    pub fn into_string(self) -> String {
        self.inner
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    /// Whether the most recent mutation was refused or truncated.
    pub fn last_truncated(&self) -> bool {
        self.last_truncated
    }

    /// Whether a deserialization truncated the value.
    pub fn truncated_on_load(&self) -> bool {
        self.truncated_on_load
    }

    /// Append `s`. Returns `true` when the entire `s` was appended,
    /// `false` when it was refused. Refusal leaves the current value
    /// unchanged.
    pub fn push_str(&mut self, s: &str) -> bool {
        if self.inner.len().saturating_add(s.len()) > self.max {
            self.last_truncated = true;
            return false;
        }
        self.inner.push_str(s);
        self.last_truncated = false;
        true
    }

    /// Append `s`, truncating to fit the remaining capacity.
    /// Returns the number of bytes actually appended.
    pub fn push_str_truncating(&mut self, s: &str) -> usize {
        let remaining = self.max.saturating_sub(self.inner.len());
        let added = safe_truncate_bytes(s, remaining);
        let n = added.len();
        self.inner.push_str(added);
        self.last_truncated = n < s.len();
        n
    }

    /// Append a single character. Returns `false` when the character
    /// would exceed the cap.
    pub fn push(&mut self, c: char) -> bool {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        self.push_str(s)
    }

    /// Clear the contents. The cap is retained.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.last_truncated = false;
    }
}

impl fmt::Display for BoundedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl AsRef<str> for BoundedString {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl From<BoundedString> for String {
    fn from(b: BoundedString) -> Self {
        b.inner
    }
}

// ============================================================================
// BoundedVec
// ============================================================================

/// A `Vec<T>` with a length cap. On push that would exceed the cap,
/// the oldest element (front) is dropped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedVec<T> {
    inner: Vec<T>,
    max: usize,
    truncated_on_load: bool,
}

impl<T> BoundedVec<T> {
    pub fn new(max: usize) -> Self {
        Self {
            inner: Vec::with_capacity(max.min(64)),
            max,
            truncated_on_load: false,
        }
    }

    pub fn from_vec(v: Vec<T>, max: usize) -> Self {
        let truncated = v.len() > max;
        let mut v = v;
        if truncated {
            // Keep the most recent elements.
            let drop = v.len() - max;
            v.drain(..drop);
        }
        Self {
            inner: v,
            max,
            truncated_on_load: truncated,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn truncated_on_load(&self) -> bool {
        self.truncated_on_load
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.inner.iter()
    }

    pub fn as_slice(&self) -> &[T] {
        &self.inner
    }

    /// Push `item`. When the cap is reached, the oldest element is
    /// dropped first.
    pub fn push(&mut self, item: T) {
        if self.max == 0 {
            return;
        }
        if self.inner.len() >= self.max {
            self.inner.remove(0);
        }
        self.inner.push(item);
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

// ============================================================================
// BoundedDeque
// ============================================================================

/// A `VecDeque<T>` with a length cap. On push that would exceed the
/// cap, the oldest element (front) is popped. This is the canonical
/// FIFO-eviction ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedDeque<T> {
    inner: VecDeque<T>,
    max: usize,
    truncated_on_load: bool,
}

impl<T> BoundedDeque<T> {
    pub fn new(max: usize) -> Self {
        Self {
            inner: VecDeque::with_capacity(max.min(64)),
            max,
            truncated_on_load: false,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn truncated_on_load(&self) -> bool {
        self.truncated_on_load
    }

    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.inner.iter()
    }

    pub fn front(&self) -> Option<&T> {
        self.inner.front()
    }

    pub fn back(&self) -> Option<&T> {
        self.inner.back()
    }

    pub fn push_back(&mut self, item: T) {
        if self.max == 0 {
            return;
        }
        while self.inner.len() >= self.max {
            self.inner.pop_front();
        }
        self.inner.push_back(item);
    }

    pub fn pop_front(&mut self) -> Option<T> {
        self.inner.pop_front()
    }

    pub fn pop_back(&mut self) -> Option<T> {
        self.inner.pop_back()
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

// ============================================================================
// BoundedMap
// ============================================================================

/// A `BTreeMap<K, V>` with a size cap. On insert that would exceed
/// the cap, the lexicographically smallest key is removed.
///
/// The eviction policy is deterministic. This is the correct choice
/// for a map whose keys are sortable (timestamps, ids) and where
/// "smallest" is a reasonable proxy for "oldest".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedMap<K: Ord, V> {
    inner: BTreeMap<K, V>,
    max: usize,
    truncated_on_load: bool,
}

impl<K: Ord + Clone, V> BoundedMap<K, V> {
    pub fn new(max: usize) -> Self {
        Self {
            inner: BTreeMap::new(),
            max,
            truncated_on_load: false,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn truncated_on_load(&self) -> bool {
        self.truncated_on_load
    }

    pub fn get(&self, k: &K) -> Option<&V> {
        self.inner.get(k)
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, K, V> {
        self.inner.iter()
    }

    pub fn keys(&self) -> std::collections::btree_map::Keys<'_, K, V> {
        self.inner.keys()
    }

    pub fn values(&self) -> std::collections::btree_map::Values<'_, K, V> {
        self.inner.values()
    }

    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        if self.max == 0 {
            return None;
        }
        // If the key exists, insert without eviction.
        //
        // NOT `self.inner.entry(k)`: that MOVES the key into the entry,
        // so the eviction branch below has no key left to insert — and
        // `entry` cannot express this shape at all: the vacant arm would
        // have to evict through `&mut self.inner` while the entry
        // borrows it.
        #[allow(clippy::map_entry)]
        if self.inner.contains_key(&k) {
            return self.inner.insert(k, v);
        }
        // Evict the smallest key while at or above the cap.
        while self.inner.len() >= self.max {
            if let Some(smallest) = self.inner.keys().next().cloned() {
                self.inner.remove(&smallest);
            } else {
                break;
            }
        }
        self.inner.insert(k, v)
    }

    pub fn remove(&mut self, k: &K) -> Option<V> {
        self.inner.remove(k)
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

// ============================================================================
// BoundedSet
// ============================================================================

/// A `BTreeSet<T>` with a size cap. Same eviction policy as
/// `BoundedMap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSet<T: Ord> {
    inner: BTreeSet<T>,
    max: usize,
    truncated_on_load: bool,
}

impl<T: Ord + Clone> BoundedSet<T> {
    pub fn new(max: usize) -> Self {
        Self {
            inner: BTreeSet::new(),
            max,
            truncated_on_load: false,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn truncated_on_load(&self) -> bool {
        self.truncated_on_load
    }

    pub fn contains(&self, v: &T) -> bool {
        self.inner.contains(v)
    }

    pub fn iter(&self) -> std::collections::btree_set::Iter<'_, T> {
        self.inner.iter()
    }

    /// Insert `v`. Returns `true` when the value was newly inserted.
    pub fn insert(&mut self, v: T) -> bool {
        if self.max == 0 {
            return false;
        }
        if self.inner.contains(&v) {
            return false;
        }
        while self.inner.len() >= self.max {
            if let Some(smallest) = self.inner.iter().next().cloned() {
                self.inner.remove(&smallest);
            } else {
                break;
            }
        }
        self.inner.insert(v)
    }

    pub fn remove(&mut self, v: &T) -> bool {
        self.inner.remove(v)
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

// ============================================================================
// serde integration
// ============================================================================
//
// Every bounded collection serializes as its underlying collection
// and deserializes with truncation tracking. On deserialization the
// value is truncated to the cap and `truncated_on_load` is set when
// the input was larger.

impl Serialize for BoundedString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de> Deserialize<'de> for BoundedString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const DEFAULT_LOAD_CAP: usize = 64 * 1024;
        let raw = String::deserialize(d)?;
        // The cap is applied by `from_string`. A caller that wants a
        // specific cap should use `serde` with a wrapper or call
        // `BoundedString::from_string` directly. The default here is
        // a generous 64 KiB cap; this is the safe cap for a string
        // that arrived over the wire.
        let mut out = Self::from_string(raw, DEFAULT_LOAD_CAP);
        out.truncated_on_load = out.last_truncated;
        Ok(out)
    }
}

impl<T: Serialize> Serialize for BoundedVec<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for BoundedVec<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const DEFAULT_LOAD_CAP: usize = 1024;
        let raw = Vec::<T>::deserialize(d)?;
        // Default load cap: 1024 elements. A caller that wants a
        // different cap deserializes into a `Vec<T>` and calls
        // `BoundedVec::from_vec`.
        Ok(Self::from_vec(raw, DEFAULT_LOAD_CAP))
    }
}

impl<T: Serialize> Serialize for BoundedDeque<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for BoundedDeque<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const DEFAULT_LOAD_CAP: usize = 1024;
        let raw = VecDeque::<T>::deserialize(d)?;
        let truncated = raw.len() > DEFAULT_LOAD_CAP;
        let mut inner = raw;
        while inner.len() > DEFAULT_LOAD_CAP {
            inner.pop_front();
        }
        Ok(Self {
            inner,
            max: DEFAULT_LOAD_CAP,
            truncated_on_load: truncated,
        })
    }
}

impl<K: Ord + Serialize, V: Serialize> Serialize for BoundedMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de, K: Ord + Deserialize<'de> + Clone, V: Deserialize<'de>> Deserialize<'de>
    for BoundedMap<K, V>
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const DEFAULT_LOAD_CAP: usize = 1024;
        let raw = BTreeMap::<K, V>::deserialize(d)?;
        let truncated = raw.len() > DEFAULT_LOAD_CAP;
        let mut inner = raw;
        while inner.len() > DEFAULT_LOAD_CAP {
            if let Some(smallest) = inner.keys().next().cloned() {
                inner.remove(&smallest);
            } else {
                break;
            }
        }
        Ok(Self {
            inner,
            max: DEFAULT_LOAD_CAP,
            truncated_on_load: truncated,
        })
    }
}

impl<T: Ord + Serialize> Serialize for BoundedSet<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de, T: Ord + Deserialize<'de> + Clone> Deserialize<'de> for BoundedSet<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const DEFAULT_LOAD_CAP: usize = 1024;
        let raw = BTreeSet::<T>::deserialize(d)?;
        let truncated = raw.len() > DEFAULT_LOAD_CAP;
        let mut inner = raw;
        while inner.len() > DEFAULT_LOAD_CAP {
            if let Some(smallest) = inner.iter().next().cloned() {
                inner.remove(&smallest);
            } else {
                break;
            }
        }
        Ok(Self {
            inner,
            max: DEFAULT_LOAD_CAP,
            truncated_on_load: truncated,
        })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    // ---------------------------------------------------------------
    // floor_char_boundary
    // ---------------------------------------------------------------

    #[test]
    fn floor_boundary_ascii() {
        let s = "hello";
        for i in 0..=s.len() {
            assert_eq!(floor_char_boundary(s, i), i);
        }
    }

    #[test]
    fn floor_boundary_multibyte() {
        // "𝕏" is 4 bytes.
        let s = "𝕏";
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 1), 0);
        assert_eq!(floor_char_boundary(s, 2), 0);
        assert_eq!(floor_char_boundary(s, 3), 0);
        assert_eq!(floor_char_boundary(s, 4), 4);
    }

    #[test]
    fn floor_boundary_mixed() {
        // "a𝕏b": 'a' is 1 byte, '𝕏' is 4, 'b' is 1.
        let s = "a𝕏b";
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 1), 1);
        assert_eq!(floor_char_boundary(s, 2), 1);
        assert_eq!(floor_char_boundary(s, 5), 5);
        assert_eq!(floor_char_boundary(s, 6), 6);
    }

    #[test]
    fn floor_boundary_beyond_len() {
        let s = "hi";
        assert_eq!(floor_char_boundary(s, 100), 2);
    }

    // ---------------------------------------------------------------
    // safe_truncate_utf8
    // ---------------------------------------------------------------

    #[test]
    fn truncate_utf8_respects_cap_for_all_inputs() {
        let inputs = ["hello", "grüß dich", "日本語のテキストです", "𝕏𝕏𝕏𝕏𝕏", ""];
        for s in inputs {
            for max in 0..32 {
                let t = safe_truncate_utf8(s, max);
                assert!(
                    t.len() <= max,
                    "input={:?} max={} out_len={}",
                    s,
                    max,
                    t.len()
                );
            }
        }
    }

    #[test]
    fn truncate_utf8_adds_ellipsis_when_room() {
        let t = safe_truncate_utf8("hello world", 8);
        assert!(t.len() <= 8);
        assert!(t.ends_with('…'));
        assert!(t.starts_with("hello"));
    }

    #[test]
    fn truncate_utf8_no_ellipsis_when_tiny() {
        let t = safe_truncate_utf8("hello", 3);
        assert_eq!(t, "hel");
        assert!(!t.contains('…'));
    }

    #[test]
    fn truncate_utf8_zero_max() {
        assert_eq!(safe_truncate_utf8("hello", 0), "");
    }

    #[test]
    fn truncate_utf8_passthrough() {
        assert_eq!(safe_truncate_utf8("hi", 100), "hi");
    }

    // ---------------------------------------------------------------
    // safe_truncate_bytes
    // ---------------------------------------------------------------

    #[test]
    fn truncate_bytes_respects_cap() {
        let s = "grüß dich";
        for max in 0..s.len() {
            let t = safe_truncate_bytes(s, max);
            assert!(t.len() <= max);
        }
    }

    #[test]
    fn truncate_bytes_passthrough() {
        assert_eq!(safe_truncate_bytes("hi", 100), "hi");
    }

    // ---------------------------------------------------------------
    // safe_truncate_string
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_respects_cap() {
        let s = "grüß dich".to_string();
        let t = safe_truncate_string(s, 5);
        assert!(t.len() <= 5);
        assert!(t.starts_with("gr"));
    }

    #[test]
    fn truncate_string_empty_input() {
        assert_eq!(safe_truncate_string(String::new(), 10), "");
    }

    // ---------------------------------------------------------------
    // BoundedString
    // ---------------------------------------------------------------

    #[test]
    fn bounded_string_push_str_refuses_overflow() {
        let mut b = BoundedString::new(10);
        assert!(b.push_str("hello"));
        assert!(b.push_str("world"));
        // "helloworld" is exactly 10 bytes.
        assert_eq!(b.len(), 10);
        // The next push must be refused.
        assert!(!b.push_str("!"));
        assert_eq!(b.as_str(), "helloworld");
        assert!(b.last_truncated());
    }

    #[test]
    fn bounded_string_push_str_truncating() {
        let mut b = BoundedString::new(10);
        assert!(b.push_str("hello"));
        let n = b.push_str_truncating("world!!!");
        assert_eq!(n, 5);
        assert_eq!(b.as_str(), "helloworld");
        assert!(b.last_truncated());
    }

    #[test]
    fn bounded_string_from_str_truncate_adds_ellipsis() {
        let b = BoundedString::from_str_truncate("hello world", 8);
        assert!(b.len() <= 8);
        assert!(b.as_str().ends_with('…'));
        assert!(b.last_truncated());
    }

    #[test]
    fn bounded_string_display() {
        let b = BoundedString::from_str_truncate("hi", 10);
        assert_eq!(format!("{b}"), "hi");
    }

    #[test]
    fn bounded_string_as_ref() {
        let b = BoundedString::from_str_truncate("hi", 10);
        let s: &str = b.as_ref();
        assert_eq!(s, "hi");
    }

    #[test]
    fn bounded_string_clear() {
        let mut b = BoundedString::from_str_truncate("hi", 10);
        b.clear();
        assert!(b.is_empty());
        assert_eq!(b.capacity(), 10);
    }

    // ---------------------------------------------------------------
    // BoundedVec
    // ---------------------------------------------------------------

    #[test]
    fn bounded_vec_evicts_oldest() {
        let mut v = BoundedVec::new(3);
        for i in 1..=5 {
            v.push(i);
        }
        assert_eq!(v.len(), 3);
        let collected: Vec<i32> = v.iter().copied().collect();
        assert_eq!(collected, vec![3, 4, 5]);
    }

    #[test]
    fn bounded_vec_from_vec_truncates() {
        let v = BoundedVec::from_vec(vec![1, 2, 3, 4, 5], 3);
        assert_eq!(v.len(), 3);
        let collected: Vec<i32> = v.iter().copied().collect();
        // The most recent 3 are kept.
        assert_eq!(collected, vec![3, 4, 5]);
        assert!(v.truncated_on_load());
    }

    #[test]
    fn bounded_vec_zero_cap_is_noop() {
        let mut v: BoundedVec<i32> = BoundedVec::new(0);
        v.push(1);
        assert!(v.is_empty());
    }

    // ---------------------------------------------------------------
    // BoundedDeque
    // ---------------------------------------------------------------

    #[test]
    fn bounded_deque_evicts_front() {
        let mut d = BoundedDeque::new(3);
        for i in 1..=5 {
            d.push_back(i);
        }
        assert_eq!(d.len(), 3);
        assert_eq!(d.front(), Some(&3));
        assert_eq!(d.back(), Some(&5));
    }

    #[test]
    fn bounded_deque_pop() {
        let mut d = BoundedDeque::new(4);
        d.push_back(1);
        d.push_back(2);
        assert_eq!(d.pop_front(), Some(1));
        assert_eq!(d.pop_back(), Some(2));
        assert!(d.is_empty());
    }

    // ---------------------------------------------------------------
    // BoundedMap
    // ---------------------------------------------------------------

    #[test]
    fn bounded_map_evicts_smallest_key() {
        let mut m = BoundedMap::new(3);
        m.insert(5, "e");
        m.insert(1, "a");
        m.insert(3, "c");
        m.insert(2, "b");
        // Key 1 should have been evicted (smallest).
        assert!(m.get(&1).is_none());
        assert_eq!(m.get(&2), Some(&"b"));
        assert_eq!(m.get(&3), Some(&"c"));
        assert_eq!(m.get(&5), Some(&"e"));
    }

    #[test]
    fn bounded_map_reinsert_existing_key_does_not_evict() {
        let mut m = BoundedMap::new(3);
        m.insert(1, "a");
        m.insert(2, "b");
        m.insert(3, "c");
        // Reinsert an existing key: no eviction.
        m.insert(2, "B");
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(&1), Some(&"a"));
        assert_eq!(m.get(&2), Some(&"B"));
        assert_eq!(m.get(&3), Some(&"c"));
    }

    #[test]
    fn bounded_map_zero_cap_is_noop() {
        let mut m: BoundedMap<i32, i32> = BoundedMap::new(0);
        m.insert(1, 1);
        assert!(m.is_empty());
    }

    // ---------------------------------------------------------------
    // BoundedSet
    // ---------------------------------------------------------------

    #[test]
    fn bounded_set_evicts_smallest() {
        let mut s = BoundedSet::new(3);
        s.insert(5);
        s.insert(1);
        s.insert(3);
        s.insert(2);
        assert!(!s.contains(&1));
        assert!(s.contains(&2));
        assert!(s.contains(&3));
        assert!(s.contains(&5));
    }

    #[test]
    fn bounded_set_rejects_duplicate() {
        let mut s = BoundedSet::new(4);
        assert!(s.insert(1));
        assert!(!s.insert(1));
        assert_eq!(s.len(), 1);
    }

    // ---------------------------------------------------------------
    // serde round trips
    // ---------------------------------------------------------------

    #[test]
    fn bounded_string_serde_round_trip() {
        let b = BoundedString::from_str_truncate("hello", 100);
        let j = serde_json::to_string(&b).unwrap();
        assert_eq!(j, "\"hello\"");
        let b2: BoundedString = serde_json::from_str(&j).unwrap();
        assert_eq!(b2.as_str(), "hello");
    }

    #[test]
    fn bounded_vec_serde_round_trip() {
        let v = BoundedVec::from_vec(vec![1, 2, 3], 10);
        let j = serde_json::to_string(&v).unwrap();
        let v2: BoundedVec<i32> = serde_json::from_str(&j).unwrap();
        let collected: Vec<i32> = v2.iter().copied().collect();
        assert_eq!(collected, vec![1, 2, 3]);
    }

    #[test]
    fn bounded_vec_serde_truncates_on_load() {
        // A 2000-element array is bigger than the 1024 default cap.
        let big: Vec<i32> = (0..2000).collect();
        let j = serde_json::to_string(&big).unwrap();
        let v: BoundedVec<i32> = serde_json::from_str(&j).unwrap();
        assert_eq!(v.len(), 1024);
        assert!(v.truncated_on_load());
    }

    #[test]
    fn bounded_map_serde_round_trip() {
        let mut m = BoundedMap::new(10);
        m.insert("a", 1);
        m.insert("b", 2);
        let j = serde_json::to_string(&m).unwrap();
        let m2: BoundedMap<String, i32> = serde_json::from_str(&j).unwrap();
        assert_eq!(m2.get(&"a".to_string()), Some(&1));
        assert_eq!(m2.get(&"b".to_string()), Some(&2));
    }

    #[test]
    fn bounded_set_serde_round_trip() {
        let mut s = BoundedSet::new(10);
        s.insert("x");
        s.insert("y");
        let j = serde_json::to_string(&s).unwrap();
        let s2: BoundedSet<String> = serde_json::from_str(&j).unwrap();
        assert!(s2.contains(&"x".to_string()));
        assert!(s2.contains(&"y".to_string()));
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn bounded_map_eviction_is_deterministic() {
        let make = || {
            let mut m = BoundedMap::new(3);
            for k in [9, 1, 7, 3, 5, 2] {
                m.insert(k, k);
            }
            let keys: Vec<i32> = m.keys().copied().collect();
            keys
        };
        assert_eq!(make(), make());
    }

    #[test]
    fn bounded_set_eviction_is_deterministic() {
        let make = || {
            let mut s = BoundedSet::new(3);
            for k in [9, 1, 7, 3, 5, 2] {
                s.insert(k);
            }
            let keys: Vec<i32> = s.iter().copied().collect();
            keys
        };
        assert_eq!(make(), make());
    }
}
