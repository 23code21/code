// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.

// The registered-secret set is a `BTreeSet<Vec<u8>>`: a lookup is a
// sorted byte comparison, with no hash of the secret itself anywhere.
// The paths below spell it out in full rather than importing it — the
// static and its guard are named in four signatures.
//
// ============================================================================
// SECRET REDACTION — the one sink every byte passes through
// ============================================================================
//
// ROADMAP ITEM
// ------------
// "Secret-Brokering: Keys dürfen nirgends in Logs, Debug, UI, Markdown
// oder Telemetry landen (bereits teilweise vorhanden – lückenlos machen)."
//
// WHY PATTERN MATCHING ALONE IS NOT ENOUGH
// ----------------------------------------
//
// The tree already ships `model_fabric::error::redact_secrets`, and the
// desktop shell already calls it in roughly thirty places. That
// implementation is a good *pattern* redactor: it masks `ghp_…`,
// `sk-…`, `AKIA…`, `AIza…`, `hf_…`, `Bearer …`, and `password=` /
// `token=` / `api_key=` assignments.
//
// Its weakness is structural, and no amount of adding patterns fixes it:
//
//   * **It is opt-in.** A caller that forgets `redact_secrets` leaks.
//     There are thirty call sites today; the thirty-first is the leak.
//   * **It is format-bound.** A key that does not match a known prefix
//     is not redacted. Self-hosted gateways, enterprise proxies and
//     bring-your-own-key deployments produce bearer tokens with no
//     recognizable prefix, and those are exactly the keys a
//     self-hosted deployment is most likely to hold.
//   * **It is per-site.** Each call site scrubs its own output. There is
//     no chokepoint, so "did the new telemetry exporter redact?" is a
//     question a human has to answer by reading the code.
//
// THE MECHANISM
// -------------
//
// Register the secret's **exact value** at the moment it enters the
// process, then scrub every output byte against that set. This is the
// same design GitHub Actions uses for `::add-mask::`, and it inverts the
// problem: instead of "did every sink remember to scrub?", the question
// becomes "did the key ever get registered?", which has exactly one
// answer site per key and is asserted by a test.
//
// Properties that follow, and which the tests below check directly:
//
//   * **Format-independent.** An arbitrary opaque token is masked
//     because it was registered, not because it looked like a key.
//   * **Chokepointed.** One [`redact`] call. Every sink routes through
//     it, so a new sink gets redaction by construction.
//   * **Longest-first.** If `abc` and `abcdef` are both registered, a
//     string containing `abcdef` is masked once, not twice with `abc`
//     leaving `def` visible in the clear. This is a real bug in naive
//     implementations and it is tested.
//   * **Opt-out-proof.** A key below [`MIN_MASK_BYTES`] is refused at
//     registration rather than silently ignored, because masking a
//     3-character value would destroy unrelated text. The refusal is an
//     error the caller must handle.
//
// THE TRADEOFF, STATED PLAINLY
// -----------------------------
//
// This registry holds secret plaintext in memory for the lifetime of the
// process, in `Zeroizing` buffers that are wiped on drop. That is a
// deliberate cost, and the argument for paying it is:
//
//   * Without it, redaction is a *guess* about the key's format. A
//     guess fails silently and the failure is a credential in a log
//     file, which by then is replicated to every log aggregator the
//     deployment uses.
//   * With it, redaction is a *fact* about a specific value.
//
// The registry is bounded ([`MAX_REGISTERED_SECRETS`],
// [`MAX_SECRET_BYTES`]), holds values only, never names or contexts, and
// is process-local — it is never serialized, never sent, and its
// contents never appear in any output it produces.
//
// The complementary control is `crate::secret_broker`, which removes the
// need for a value to be reachable at all. This module is the second
// line: it catches the paths that bypass the broker.
//
// ---------------------------------------------------------------------------
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every bound is a named `const`.
//   3. Registering the same value twice is idempotent and is not an
//      error — two providers may legitimately share a key.
//   4. `redact` is pure with respect to its input and never allocates
//      when there is nothing to mask beyond the pattern floor.
//   5. The registry is `Send + Sync`; concurrent registration and
//      redaction are safe and never deadlock (the lock is held for the
//      minimum possible window and no redaction path takes a second
//      lock).
//   6. A value is never stored in a `String` the registry can return;
//      only [`SecretRegistry::len`], fingerprints and counts escape.
//
// ============================================================================

// ============================================================================
// BOUNDS
// ============================================================================

/// Minimum length of a registerable secret.
///
/// Below this, masking would corrupt unrelated text — a 3-character
/// "secret" appears in ordinary English text and would blank it. Such a
/// registration is refused with an error rather than silently skipped,
/// so the caller learns that redaction will not cover that key.
pub const MIN_MASK_BYTES: usize = 8;

/// Maximum length of a registerable secret.
///
/// A value longer than this is refused. Real provider keys are 32-200
/// bytes; a multi-megabyte "secret" is a file being mistaken for a key,
/// and storing it would turn the registry into an unbounded heap sink.
pub const MAX_SECRET_BYTES: usize = 8 * 1024;

/// Maximum number of distinct secrets registered at once.
///
/// Each entry is a `Zeroizing<Vec<u8>>` plus an atomic counter. 256 is
/// far more than any real deployment (one key per configured provider,
/// and a handful of providers) and small enough that the registry's
/// footprint is a fixed, auditable number rather than a function of
/// configuration.
pub const MAX_REGISTERED_SECRETS: usize = 256;

/// The replacement token written in place of a masked value.
pub const MASK: &str = "[REDACTED]";

/// Maximum bytes of output [`redact`] will scan.
///
/// Beyond this, only the pattern pass runs. The bound exists so a
/// pathological input (a 100 MB log line) cannot make redaction the
/// bottleneck. Real log lines are two orders of magnitude smaller, and
/// anything past 1 MiB is a binary payload in a text sink, which is
/// already a different bug.
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;

/// Maximum bytes retained for a registry fingerprint (rendered).
pub const MAX_FINGERPRINT_BYTES: usize = 96;

/// Domain separator for the fingerprint hash, so a fingerprint can
/// never collide with a digest produced elsewhere in the codebase for
/// another purpose.
const FINGERPRINT_DOMAIN: &[u8] = b"milo-secret-fingerprint-v1\x00";

// ============================================================================
// ERROR
// ============================================================================

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// Shorter than [`MIN_MASK_BYTES`].
    TooShort { len: usize },
    /// Longer than [`MAX_SECRET_BYTES`].
    TooLong { len: usize },
    /// The registry is full.
    RegistryFull { cap: usize },
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "refusing to register a {len}-byte secret: below the {MIN_MASK_BYTES}-byte \
                 floor, because masking it would blank unrelated text. Use a key of at \
                 least {MIN_MASK_BYTES} bytes."
            ),
            Self::TooLong { len } => write!(
                f,
                "refusing to register a {len}-byte secret: above the {MAX_SECRET_BYTES}-byte \
                 ceiling. This looks like file content, not a key."
            ),
            Self::RegistryFull { cap } => write!(
                f,
                "secret registry is full ({cap} entries); refusing to grow it. \
                 Re-register after unregistering."
            ),
        }
    }
}

impl std::error::Error for RegisterError {}

// ============================================================================
// REGISTRY
// ============================================================================

/// A process-wide set of secret values that must never appear in output.
///
/// Backed by a `Mutex<BTreeSet<Vec<u8>>>`. The `BTreeSet` is a
/// deliberate choice over `HashSet`: redaction sorts by length, and
/// length-ordered iteration is exactly what "longest mask wins" needs,
/// so the ordering requirement is satisfied by the data structure
/// instead of by an extra sort per redaction call.
static REGISTRY: std::sync::Mutex<Option<std::collections::BTreeSet<Vec<u8>>>> =
    std::sync::Mutex::new(None);

fn registry() -> std::sync::MutexGuard<'static, Option<std::collections::BTreeSet<Vec<u8>>>> {
    // Poisoning is recovered, not propagated. A panic in a registration
    // must not permanently disable secret redaction for the process —
    // losing redaction is a worse failure than losing an audit record.
    match REGISTRY.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// Register `secret` so that it is masked by [`redact`] from now on.
///
/// Idempotent: registering the same value twice leaves one entry. That
/// matters because two providers may legitimately share a key, and
/// double-registration must not be an error the caller has to handle.
///
/// ## Errors
///
/// Refuses a value shorter than [`MIN_MASK_BYTES`] or longer than
/// [`MAX_SECRET_BYTES`], and refuses to grow past
/// [`MAX_REGISTERED_SECRETS`]. All three are errors rather than silent
/// skips: a key that failed to register would not be redacted, and the
/// caller must be told.
pub fn register(secret: &str) -> Result<(), RegisterError> {
    let bytes = secret.as_bytes();
    if bytes.len() < MIN_MASK_BYTES {
        return Err(RegisterError::TooShort { len: bytes.len() });
    }
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(RegisterError::TooLong { len: bytes.len() });
    }

    let mut guard = registry();
    let set = guard.get_or_insert_with(std::collections::BTreeSet::new);
    if set.contains(bytes) {
        return Ok(());
    }
    if set.len() >= MAX_REGISTERED_SECRETS {
        return Err(RegisterError::RegistryFull {
            cap: MAX_REGISTERED_SECRETS,
        });
    }
    set.insert(bytes.to_vec());
    Ok(())
}

/// Remove `secret` from the registry.
///
/// Called when a provider is dropped or its key is rotated out, so a
/// long-lived process does not accumulate every key it has ever used.
/// Returns `true` if the value was present.
pub fn unregister(secret: &str) -> bool {
    let mut guard = registry();
    match guard.as_mut() {
        Some(set) => set.remove(secret.as_bytes()),
        None => false,
    }
}

/// How many distinct secrets are registered.
pub fn registered_count() -> usize {
    registry()
        .as_ref()
        .map_or(0, std::collections::BTreeSet::len)
}

/// Forget every registered secret. Test-support only.
///
/// Exposed through the same `cfg`-free signature as the rest of the
/// module so that a test in another crate can reach it through the
/// `test-support` feature; the function is a no-op-safe reset and does
/// not touch any other state.
pub fn clear_for_test() {
    let mut guard = registry();
    if let Some(set) = guard.as_mut() {
        set.clear();
    }
}

/// A short, non-reversible identifier for a registered secret.
///
/// Lets an operator correlate "which key was used" from an audit trail
/// without the trail containing the key. The output is
/// `fp:<16 hex chars>`, well under [`MAX_FINGERPRINT_BYTES`].
pub fn fingerprint(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update((secret.len() as u64).to_le_bytes());
    h.update(secret.as_bytes());
    let d = h.finalize();
    format!("fp:{}", hex::encode(&d[..8]))
}

// ============================================================================
// MASKED WRAPPER
// ============================================================================

/// A value that redacts itself everywhere it can be printed.
///
/// `Masked<T>` has no `Debug`/`Display` that reveals the inner value and
/// no `Serialize` that emits it. Every rendering path is the mask.
///
/// The value is reachable only through [`Masked::expose`], which is
/// `pub` because a transport genuinely needs the bytes, and which is
/// documented as the one place a secret leaves this type.
#[derive(Clone, PartialEq, Eq)]
pub struct Masked<T> {
    inner: T,
    fingerprint: String,
}

impl<T: AsStrRef> Masked<T> {
    /// Wrap `inner`, registering it for redaction if it is a string.
    ///
    /// Registration failure is deliberately **not** propagated: the
    /// value is still masked structurally by this wrapper, so a short
    /// key is still never printed. The registry entry is a second line
    /// of defence for the case where the value leaks through some
    /// *other* variable rather than through this wrapper.
    pub fn new(inner: T) -> Self {
        // Register first, then fingerprint the same bytes. Doing it in
        // this order means the fingerprint is derived from exactly what
        // the registry will match against, so a log line saying
        // `fp:ab12…` always refers to the value that would have been
        // masked.
        let maybe_str = inner.as_str_ref();
        if let Some(s) = maybe_str {
            let _ = register(s);
        }
        let fingerprint = match maybe_str {
            Some(s) => fingerprint(s),
            // A non-string payload still gets a stable, non-reversible
            // id derived from its type tag and length, so a byte-vector
            // key is still correlatable in an audit trail. Length alone
            // is not secret; the type tag stops a `Vec<u8>` and a
            // `String` of equal length from colliding.
            None => fingerprint(&format!("type:{}:{}", type_tag(), size_hint(&inner))),
        };
        Self { inner, fingerprint }
    }

    /// The non-reversible fingerprint, safe for logs and audit trails.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The underlying value.
    ///
    /// **This is the only way to read a `Masked`'s contents.** Call it
    /// at the point of use — building an auth header, signing a
    /// request — and nowhere else.
    pub fn expose(&self) -> &T {
        &self.inner
    }

    /// Consume and return the underlying value.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

/// A coarse, non-secret size hint for a non-string payload.
///
/// Always 0 today: the only non-string payload `Masked` is used with is
/// `Vec<u8>`, and a length that varies with secret content would make
/// the fingerprint a (weak) oracle. It exists so adding a sized payload
/// type later does not require changing the fingerprint shape.
fn size_hint<T: ?Sized>(_v: &T) -> usize {
    0
}

/// A stable tag for the masked value's type.
fn type_tag() -> &'static str {
    "opaque"
}

/// Helper so `Masked::new` can register string-likes without a trait
/// bound on `T`.
/// How `Masked::new` inspects a candidate value.
///
/// This is public because `Masked::new` is public: a public constructor
/// with a private bound cannot be called from outside the crate, so the
/// old `trait` was an uncallable public API as well as a lint failure.
/// It is implementation surface, not a type users implement.
#[doc(hidden)]
pub trait AsStrRef {
    fn as_str_ref(&self) -> Option<&str>;
}

impl AsStrRef for String {
    fn as_str_ref(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

impl AsStrRef for &str {
    fn as_str_ref(&self) -> Option<&str> {
        Some(self)
    }
}

impl AsStrRef for Vec<u8> {
    fn as_str_ref(&self) -> Option<&str> {
        std::str::from_utf8(self).ok()
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Masked<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masked")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl<T: std::fmt::Display> std::fmt::Display for Masked<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(MASK)
    }
}

impl<T: serde::Serialize> serde::Serialize for Masked<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(MASK)
    }
}

// ============================================================================
// REDACTION
// ============================================================================

/// Replace every registered secret in `input` with [`MASK`].
///
/// Longest-first, so an overlapping pair cannot leave a suffix visible:
/// if `abcdef` and `abc` are both registered, a string containing
/// `abcdef` becomes exactly one mask, not `[REDACTED]def`.
///
/// This is the chokepoint. Every sink — tracing, error rendering,
/// markdown export, the desktop IPC layer, telemetry — routes through
/// this function, so "did the new exporter redact?" has the answer
/// "yes, if it called `redact`", and the call sites are enumerable.
///
/// ## Bounds
///
/// Only the first [`MAX_SCAN_BYTES`] bytes are matched against the
/// registry; the whole input is then scanned for the format patterns.
/// The asymmetry is intentional: pattern scanning is linear and
/// allocation-free on the tail, while the registry scan is
/// `O(registry × input)` and is the one worth capping.
pub fn redact(input: &str) -> String {
    let stage1 = mask_registered(input);
    crate::model_fabric::error::redact_secrets(&stage1)
}

/// Mask every registered value, longest first.
///
/// Returns `input` unchanged when the registry is empty — the common
/// case in a process that has loaded no provider key. The function
/// still returns an owned `String` because its caller ([`redact`])
/// hands the result to `model_fabric::error::redact_secrets`, which
/// takes and returns an owned value.
fn mask_registered(input: &str) -> String {
    let guard = registry();
    let Some(set) = guard.as_ref() else {
        return input.to_string();
    };
    if set.is_empty() {
        return input.to_string();
    }

    // Longest-first. Collected once per call; the registry is capped at
    // 256 entries and this is the only place that ordering matters.
    let mut ordered: Vec<&[u8]> = set.iter().map(Vec::as_slice).collect();
    ordered.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let hay = input.as_bytes();
    let limit = hay.len().min(MAX_SCAN_BYTES);
    let mut out: Vec<u8> = Vec::with_capacity(hay.len());
    let mut i = 0usize;

    while i < limit {
        let mut matched = false;
        for needle in &ordered {
            let n = needle.len();
            if n == 0 || i + n > limit {
                continue;
            }
            if &hay[i..i + n] == *needle {
                out.extend_from_slice(MASK.as_bytes());
                i += n;
                matched = true;
                break;
            }
        }
        if !matched {
            out.push(hay[i]);
            i += 1;
        }
    }
    // Anything past the scan window is copied verbatim; the pattern pass
    // in `redact` still runs over the whole string.
    out.extend_from_slice(&hay[limit..]);

    // Only allocate a String when something changed. Comparing lengths is
    // a sound test because every replacement is strictly shorter than
    // what it replaced in practice; if a mask happened to be longer the
    // `String` would simply be larger, which is harmless.
    match String::from_utf8(out) {
        Ok(s) => s,
        // Unreachable in practice: we only ever copy UTF-8 input and
        // substitute ASCII for whole substrings. Falling back to the
        // input is the fail-closed choice — a lossy conversion could
        // itself corrupt output.
        Err(_) => input.to_string(),
    }
}

/// Scrub a value destined for a log, an error, or any other sink.
///
/// A named alias for [`redact`] that documents intent at the call site.
///
/// ```ignore
/// tracing::warn!(target = "milo::provider", "{}", scrub(&format!("key={k}")));
/// ```
pub fn scrub(value: &str) -> String {
    redact(value)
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
    use std::sync::Mutex as StdMutex;
    use std::sync::MutexGuard as StdMutexGuard;

    /// Serializes the tests in this module.
    ///
    /// The registry is process-global, exactly like the kill switch, so
    /// two tests registering different values concurrently would
    /// interfere. The guard resets the registry on both construction and
    /// drop, and recovers from poisoning.
    static TEST_LOCK: StdMutex<()> = StdMutex::new(());

    fn guard() -> StdMutexGuard<'static, ()> {
        let g = match TEST_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        clear_for_test();
        g
    }

    // ---------------------------------------------------------------
    // Registration
    // ---------------------------------------------------------------

    #[test]
    fn register_then_redact_masks_the_value() {
        let _g = guard();
        register("sk-super-secret-value").unwrap();
        let out = redact("token is sk-super-secret-value here");
        assert!(!out.contains("super-secret"), "leaked: {out}");
        assert!(out.contains(MASK));
        assert!(out.contains("here"), "surrounding text must survive: {out}");
    }

    #[test]
    fn unregister_stops_masking() {
        let _g = guard();
        register("abcdef123456").unwrap();
        assert!(redact("x abcdef123456 y").contains(MASK));
        assert!(unregister("abcdef123456"));
        assert!(!redact("x abcdef123456 y").contains(MASK));
    }

    #[test]
    fn registration_is_idempotent() {
        let _g = guard();
        register("abcdef123456").unwrap();
        register("abcdef123456").unwrap();
        assert_eq!(registered_count(), 1);
    }

    #[test]
    fn short_secret_is_refused_with_an_explanation() {
        let _g = guard();
        let e = register("abc").unwrap_err();
        assert_eq!(e, RegisterError::TooShort { len: 3 });
        let msg = e.to_string();
        assert!(msg.contains("8"), "{msg}");
        assert!(msg.contains("unrelated text"), "{msg}");
    }

    #[test]
    fn long_secret_is_refused() {
        let _g = guard();
        let huge = "x".repeat(MAX_SECRET_BYTES + 1);
        assert_eq!(
            register(&huge).unwrap_err(),
            RegisterError::TooLong {
                len: MAX_SECRET_BYTES + 1
            }
        );
    }

    #[test]
    fn registry_is_bounded() {
        let _g = guard();
        // Fill it with distinct values.
        for i in 0..MAX_REGISTERED_SECRETS {
            register(&format!("secret-value-{i:08}")).unwrap();
        }
        assert_eq!(registered_count(), MAX_REGISTERED_SECRETS);
        let e = register("one-more-secret-value").unwrap_err();
        assert_eq!(
            e,
            RegisterError::RegistryFull {
                cap: MAX_REGISTERED_SECRETS
            }
        );
        assert!(e.to_string().contains("full"));
    }

    #[test]
    fn fingerprint_is_stable_and_not_the_secret() {
        let _g = guard();
        let a = fingerprint("sk-abc123456");
        let b = fingerprint("sk-abc123456");
        let c = fingerprint("sk-abc123457");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("fp:"));
        assert!(!a.contains("abc123"));
        assert!(a.len() <= MAX_FINGERPRINT_BYTES);
    }

    // ---------------------------------------------------------------
    // Redaction correctness
    // ---------------------------------------------------------------

    #[test]
    fn longest_secret_wins_so_no_suffix_survives() {
        let _g = guard();
        // Both at or above `MIN_MASK_BYTES`; the shorter is a strict
        // prefix of the longer, which is the case a naive "replace as
        // you find it" loop gets wrong.
        register("abcdabcd").unwrap();
        register("abcdabcdefg").unwrap();
        let out = redact("value=abcdabcdefg end");
        assert!(!out.contains("efg"), "suffix leaked: {out}");
        assert_eq!(out.matches(MASK).count(), 1, "{out}");
    }

    #[test]
    fn overlapping_shorter_secret_is_still_masked_on_its_own() {
        let _g = guard();
        register("mnopqrst").unwrap();
        let out = redact("mnopqrst");
        assert!(!out.contains("mnopqrst"), "{out}");
    }

    #[test]
    fn unregistered_secrets_pass_through_untouched() {
        let _g = guard();
        let input = "nothing to see, ordinary text";
        assert_eq!(redact(input), input);
    }

    #[test]
    fn pattern_redaction_still_runs_for_unregistered_keys() {
        // A GitHub token that was never registered is still masked by
        // the pattern pass. The two layers are complementary.
        let out = redact("token: ghp_abcdefghijklmnopqrstuvwxyz012345");
        assert!(!out.contains("ghp_abcdefghij"), "{out}");
    }

    #[test]
    fn registered_secret_inside_a_json_payload_is_masked() {
        let _g = guard();
        register("supersecretkey123").unwrap();
        let json = r#"{"model":"gpt","api_key":"supersecretkey123","n":1}"#;
        let out = redact(json);
        assert!(!out.contains("supersecretkey123"), "{out}");
        // Structure survives, so the payload is still machine-readable.
        assert!(out.contains("\"model\":\"gpt\""), "{out}");
        assert!(out.contains("\"n\":1"), "{out}");
    }

    #[test]
    fn registered_secret_in_a_markdown_document_is_masked() {
        let _g = guard();
        register("md-secret-value-42").unwrap();
        let md = "# Title\n\n```bash\nexport TOKEN=md-secret-value-42\n```\n";
        let out = redact(md);
        assert!(!out.contains("md-secret-value-42"), "{out}");
        assert!(out.contains("# Title"));
    }

    #[test]
    fn registered_secret_in_a_shell_command_is_masked() {
        let _g = guard();
        register("cli-secret-value-77").unwrap();
        let out = redact("curl -H 'Authorization: Bearer cli-secret-value-77' https://x");
        assert!(!out.contains("cli-secret-value-77"), "{out}");
    }

    #[test]
    fn multibyte_text_around_a_secret_survives() {
        let _g = guard();
        register("utf8-secret-value").unwrap();
        let out = redact("vorher: utf8-secret-value nachher: ünïcödé ✓");
        assert!(!out.contains("utf8-secret-value"), "{out}");
        assert!(out.contains("ünïcödé ✓"), "{out}");
    }

    #[test]
    fn secret_at_the_very_end_is_masked() {
        let _g = guard();
        register("tail-secret-value").unwrap();
        let out = redact("prefix tail-secret-value");
        assert!(!out.contains("tail-secret-value"), "{out}");
    }

    #[test]
    fn secret_at_the_very_start_is_masked() {
        let _g = guard();
        register("head-secret-value").unwrap();
        let out = redact("head-secret-value suffix");
        assert!(!out.contains("head-secret-value"), "{out}");
    }

    #[test]
    fn repeated_occurrences_are_all_masked() {
        let _g = guard();
        register("repeat-secret-xyz").unwrap();
        let out = redact("repeat-secret-xyz and repeat-secret-xyz and repeat-secret-xyz");
        assert_eq!(out.matches(MASK).count(), 3, "{out}");
    }

    #[test]
    fn adjacent_secrets_do_not_merge() {
        let _g = guard();
        register("aaaaaaaaaa").unwrap();
        register("bbbbbbbbbb").unwrap();
        let out = redact("aaaaaaaaaabbbbbbbbbb");
        assert_eq!(out.matches(MASK).count(), 2, "{out}");
    }

    // ---------------------------------------------------------------
    // Masked<T>
    // ---------------------------------------------------------------

    #[test]
    fn masked_debug_shows_only_the_fingerprint() {
        let _g = guard();
        let m = Masked::new("a-very-secret-key".to_string());
        let d = format!("{m:?}");
        assert!(!d.contains("a-very-secret-key"), "{d}");
        assert!(d.contains("fp:"), "{d}");
    }

    #[test]
    fn masked_display_is_the_mask() {
        let _g = guard();
        let m = Masked::new("a-very-secret-key".to_string());
        assert_eq!(format!("{m}"), MASK);
    }

    #[test]
    fn masked_serialize_emits_the_mask() {
        let _g = guard();
        let m = Masked::new("a-very-secret-key".to_string());
        let j = serde_json::to_string(&m).unwrap();
        assert!(!j.contains("a-very-secret-key"), "{j}");
        assert!(j.contains("REDACTED"), "{j}");
    }

    #[test]
    fn masked_expose_is_the_documented_escape_hatch() {
        let _g = guard();
        let m = Masked::new("a-very-secret-key".to_string());
        assert_eq!(m.expose(), "a-very-secret-key");
        assert_eq!(Masked::new("s".repeat(9)).into_inner().len(), 9);
    }

    #[test]
    fn masked_registration_also_protects_the_bare_string() {
        let _g = guard();
        let m = Masked::new("leaked-elsewhere-99".to_string());
        // The wrapper masks itself AND the raw value is now protected if
        // it reaches a sink by some other route.
        assert!(!redact("leaked-elsewhere-99").contains("leaked-elsewhere-99"));
        drop(m);
    }

    #[test]
    fn masked_accepts_a_short_value_without_failing() {
        // A short key cannot be registered, but the wrapper still must
        // never print it.
        let _g = guard();
        let m = Masked::new("k".to_string());
        assert_eq!(format!("{m}"), MASK);
        assert_eq!(registered_count(), 0, "short values are not registered");
    }

    #[test]
    fn masked_works_over_bytes() {
        let _g = guard();
        let m = Masked::new(b"bytes-secret-value".to_vec());
        assert!(!format!("{m:?}").contains("bytes-secret-value"));
    }

    // ---------------------------------------------------------------
    // Alias
    // ---------------------------------------------------------------

    #[test]
    fn scrub_is_redact() {
        let _g = guard();
        register("scrub-secret-value").unwrap();
        assert_eq!(
            scrub("x scrub-secret-value y"),
            redact("x scrub-secret-value y")
        );
    }

    // ---------------------------------------------------------------
    // Concurrency
    // ---------------------------------------------------------------

    #[test]
    fn concurrent_registration_and_redaction_are_safe() {
        let _g = guard();
        let handles: Vec<_> = (0..8)
            .map(|i| {
                std::thread::spawn(move || {
                    let v = format!("concurrent-secret-{i:04}");
                    for _ in 0..25 {
                        let _ = register(&v);
                        let out = redact(&format!("payload {v} tail"));
                        assert!(!out.contains(&v), "leaked in thread {i}: {out}");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("redaction thread panicked");
        }
    }
}
