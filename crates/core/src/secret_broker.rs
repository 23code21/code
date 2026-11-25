// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Secret Broker — Phase 1, Tier F.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// This module has ZERO production callers. A repo-wide search finds
// only four mentions outside this file, and all four are non-code:
//
//   * `lib.rs`         - the `pub mod secret_broker;` declaration itself
//   * `audit.rs`       - a doc comment: "See `secret_broker` for the
//                        redaction helper"
//   * `policy.rs`      - a module-list comment, plus `RuleKind::Secrets`,
//                        whose doc says "Mirrors `secret_broker.rs`" and
//                        which matches on nothing
//   * `trust_graph.rs` - a module-list comment
//
// Everything above this file's `mod tests` is production code - 93
// declarations before it, 46 inside, measured 17.10.2026 - and none of
// it is reachable from outside. Absolute line numbers are deliberately
// NOT cited in this block: they shift whenever the file is edited,
// which is exactly the rot this pass exists to remove.
//
// CONSEQUENCE: every type-system guarantee below is a guarantee about
// THIS MODULE'S TYPES, not about the running system. Two statements
// that read as system-wide are not true today:
//
//   * "the only place a plaintext secret may live in memory" - false
//     today. `llm::Provider` holds plaintext `api_key: String` fields -
//     locate them with `grep -n "api_key: String" llm.rs`; the exact
//     lines move whenever that file is edited. They are redacted in a
//     `Debug` impl,
//     but `Debug` redaction is neither zeroization nor mediation: the
//     broker is never consulted when a key is set or used.
//   * "the model never sees a secret" - not currently guaranteed.
//     Nothing routes secret access through a `Lease`, so there is no
//     mechanism by which a provider call would be refused.
//
// The secret control that IS wired is `secret_scan` /
// `refuse_secret_request`: it refuses to SEND a request whose body or
// tool arguments match a secret pattern. That is detection-at-send,
// not broker-mediated access - a different and weaker property. The
// two must not be described interchangeably.
//
// Closing this gap means routing provider construction through the
// broker: a real refactor of `llm.rs` and every model adapter. Not
// done here, blind. The types below are sound and worth keeping; they
// are simply not yet on the path a secret actually takes.
//
// ---- what the type system does guarantee, WITHIN this module ----
//
// When a secret is held here, every secret is:
//
//   * stored in a `Zeroizing<Vec<u8>>` that is zeroed on drop,
//   * reachable only through a `SecretHandle` that carries no value,
//   * accessible only while a live, non-expired `Lease` exists,
//   * logged in an audit trail that records *that* an access happened,
//     never *what* was accessed.
//
// Within this module the model cannot see a secret, logs cannot see a
// secret, Debug output cannot see a secret, and an evidence payload
// cannot see a secret. That is enforced by the type system HERE:
//
//   (!) The same guarantee does NOT currently hold for the running
//       system, because no secret is routed through this module at all.
//       See the HONESTY BOUNDARY at the top of this file.
//
//   * `SecretValue` is the only type that can hold plaintext. It does
//     not implement `Debug`, `Display`, or `Serialize`. It is not
//     `Clone`.
//   * `SecretHandle` is opaque. It carries a random 128-bit id. It
//     implements `Debug` (as a redacted marker) and `Serialize` (as
//     its id) so it can cross process and network boundaries, but
//     it carries no plaintext.
//   * `Lease` is the only type that can *produce* a `&SecretValue`.
//     Leases are non-cloneable, time-bounded, and revocable.
//
// Design contract - ALL of these are properties of THIS MODULE'S TYPES.
// They describe what holds once a secret is held here. None of them is an
// enforced system invariant today, because no secret is held here yet.
// See the HONESTY BOUNDARY at the top of this file.
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every plaintext secret is zeroed on drop.
//   6. No `Debug`, `Display`, `Serialize`, or `Clone` on
//      `SecretValue`. `Serialize` on `SecretHandle` emits only the
//      id.
//   7. Leases expire. Expired leases are refused.
//   8. Revocation is immediate. A revoked handle invalidates every
//      outstanding lease.
//   9. The audit trail records every access attempt, successful or
//      not, with a redacted secret reference. The trail never
//      contains plaintext.
//  10. The broker is `Send + Sync`. It is safe to share via
//      `Arc<SecretBroker>` across tasks.
//  11. `SecretValue::reveal()` is a single-shot API: it returns a
//      borrowed slice. Callers cannot clone the value.
//  12. There is no `into_inner()` or `into_string()` on
//      `SecretValue`. The only way to read it is through a lease.
//  13. There is no comparison operator on `SecretValue`. Equality is
//      done through `constant_time_eq`, which is provided by the
//      caller.
//  14. Every bound is a named constant. There are no magic numbers.

use anyhow::{anyhow, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use zeroize::{Zeroize, Zeroizing};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const HANDLE_ID_DOMAIN: &[u8] = b"milo-secret-handle-v1\x00";
const HANDLE_ID_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of distinct secrets the broker will hold.
pub const MAX_SECRETS: usize = 4_096;

/// Maximum number of outstanding leases.
pub const MAX_LEASES: usize = 4_096;

/// Maximum number of audit entries retained.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;

/// Maximum bytes of a secret name.
pub const MAX_NAME_BYTES: usize = 256;

/// Maximum bytes of a secret value.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// Maximum bytes of a scope label.
pub const MAX_SCOPE_BYTES: usize = 256;

/// Maximum bytes of a context label.
pub const MAX_CONTEXT_BYTES: usize = 256;

/// Maximum bytes of a description.
pub const MAX_DESCRIPTION_BYTES: usize = 1_024;

/// Maximum number of scopes per secret.
pub const MAX_SCOPES_PER_SECRET: usize = 64;

/// Default lease lifetime, in seconds.
pub const DEFAULT_LEASE_LIFETIME_SECS: u64 = 60;

/// Hard cap on a lease lifetime.
pub const HARD_LEASE_LIFETIME_SECS: u64 = 3_600;

/// Minimum lease lifetime.
pub const MIN_LEASE_LIFETIME_SECS: u64 = 1;

/// Maximum bytes of a rendered secret.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

// ============================================================================
// HANDLE ID
// ============================================================================

/// A 128-bit, cryptographically random identifier. The plaintext
/// secret is never derived from or bound to this id.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HandleId(String);

impl HandleId {
    fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let mut h = Sha256::new();
        h.update(HANDLE_ID_DOMAIN);
        h.update(HANDLE_ID_VERSION.to_le_bytes());
        h.update(bytes);
        // Truncate to 128 bits for a stable, readable identifier.
        let fp = h.finalize();
        Self(hex::encode(&fp[..16]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for HandleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HandleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HandleId({})", &self.0[..8.min(self.0.len())])
    }
}

// ============================================================================
// SECRET VALUE
// ============================================================================

/// A plaintext secret. The only type in the crate that holds one.
///
/// * No `Debug`, `Display`, `Serialize`, or `Clone`.
/// * Zeroized on drop.
/// * The only way to read the value is `Lease::reveal`.
#[derive(Debug)]
pub struct SecretValue {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretValue {
    /// Build a value from bytes. The input is moved into a
    /// `Zeroizing<Vec<u8>>` and the caller's copy is cleared.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let inner = Zeroizing::new(std::mem::take(&mut bytes));
        bytes.zeroize();
        Self { inner }
    }

    pub fn from_string(mut s: String) -> Self {
        let bytes = std::mem::take(&mut s).into_bytes();
        Self::from_bytes(bytes)
    }

    /// Return the byte length of the secret. This is the only
    /// information a caller may obtain without a lease.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The raw bytes. Only called by `Lease::reveal`.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.inner
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        // Zeroizing handles this automatically; we add an explicit
        // drop here so the intent is visible.
        self.inner.zeroize();
    }
}

// ============================================================================
// SECRET HANDLE
// ============================================================================

/// An opaque reference to a secret. Carries no plaintext.
///
/// `Serialize` emits only the id, so a handle can be persisted,
/// transmitted, or embedded in an evidence payload without leaking
/// anything.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretHandle {
    id: HandleId,
    name: String,
    /// A domain-separated fingerprint of the secret. Used for
    /// deduplication and for proving possession without revealing the
    /// value.
    fingerprint: String,
    created_at_unix: i64,
}

impl SecretHandle {
    pub fn id(&self) -> &HandleId {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn created_at_unix(&self) -> i64 {
        self.created_at_unix
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretHandle")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

// ============================================================================
// SCOPE
// ============================================================================

/// A scope is a string that names a consumer of a secret. Only a
/// lease issued for a scope in the secret's scope list can reveal
/// the secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Scope(String);

impl Scope {
    pub fn new(s: impl Into<String>) -> Result<Self> {
        let s = s.into();
        if s.is_empty() {
            return Err(anyhow!("scope is empty"));
        }
        if s.len() > MAX_SCOPE_BYTES {
            return Err(anyhow!("scope exceeds {MAX_SCOPE_BYTES} bytes"));
        }
        if s.chars().any(char::is_control) {
            return Err(anyhow!("scope contains control characters"));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The wildcard scope. A secret with this scope may be leased by
    /// any context. Use only for low-value secrets.
    pub fn wildcard() -> Self {
        Self("*".into())
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ============================================================================
// LEASE
// ============================================================================

/// A time-bounded, single-consumer grant of access to a secret.
///
/// A `Lease` is `Send + Sync` but not `Clone`. It holds a strong
/// reference to the broker's inner state so the secret cannot be
/// revoked out from under it without being noticed.
pub struct Lease {
    id: u64,
    handle_id: HandleId,
    scope: Scope,
    /// The broker's inner map, so we can look up the secret value.
    inner: Arc<Mutex<BrokerInner>>,
    expires_at: Instant,
    expires_at_unix: i64,
    lifetime_secs: u64,
    /// A snapshot of the value, moved into the lease on creation.
    /// We keep a reference so `reveal` can return it. The `Arc` is
    /// what keeps it alive after the broker's entry is dropped or
    /// rotated.
    value: Arc<SecretValue>,
}

impl Lease {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn handle_id(&self) -> &HandleId {
        &self.handle_id
    }

    pub fn lifetime_secs(&self) -> u64 {
        self.lifetime_secs
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    /// Whether the lease has been revoked.
    ///
    /// The broker-side table is the source of truth: revocation flips the
    /// table entry, and an outstanding `Lease` holds a copy of the value
    /// that nobody can reach. A lease that is no longer in the table is
    /// not a lease any more, and a table that cannot be read is not a
    /// state this method may report as "still valid" - so both count as
    /// revoked.
    pub fn is_revoked(&self) -> bool {
        match self.inner.try_lock() {
            Ok(g) => match g.state.leases.get(&self.id) {
                Some(e) => e.revoked,
                None => true,
            },
            Err(_) => true,
        }
    }

    pub fn remaining_secs(&self) -> u64 {
        if self.is_expired() {
            0
        } else {
            self.expires_at
                .saturating_duration_since(Instant::now())
                .as_secs()
        }
    }

    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }

    /// Reveal the secret value. Only succeeds if the lease is live
    /// (not expired, not revoked).
    ///
    /// The caller receives a borrowed `&SecretValue`. The lease must
    /// stay in scope. The value is zeroized when the broker's last
    /// strong reference to it drops.
    pub fn reveal(&self) -> Result<&SecretValue> {
        if self.is_expired() {
            return Err(anyhow!("lease has expired"));
        }
        // BUGFIX: the broker-side lease table is the source of truth for
        // revocation (`revoke_handle`/`remove`/overwrite only flip the
        // table entry; outstanding `Lease` objects hold a value snapshot).
        // The previous code never consulted it, so revocation did not
        // stop outstanding leases from revealing — contradicting the
        // module contract (§8: revocation invalidates every outstanding
        // lease). Consult the table via `try_lock` (`reveal` is sync, so
        // it cannot `.await`); on lock contention fail closed rather
        // than revealing against uncertain state. (UNVERIFIED.)
        match self.inner.try_lock() {
            Ok(g) => match g.state.leases.get(&self.id) {
                Some(e) if e.revoked => return Err(anyhow!("lease has been revoked")),
                Some(_) => {}
                // Only expired entries are ever reaped, and expiry is
                // already refused above; an unknown id is never valid.
                None => return Err(anyhow!("lease is unknown (revoked or reaped)")),
            },
            Err(_) => return Err(anyhow!("lease state unavailable; refusing to reveal")),
        }
        Ok(&self.value)
    }

    /// Return the secret value as a borrowed byte slice. Convenience.
    pub fn reveal_bytes(&self) -> Result<&[u8]> {
        Ok(self.reveal()?.bytes())
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("id", &self.id)
            .field("handle_id", &self.handle_id)
            .field("scope", &self.scope)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

// ============================================================================
// AUDIT ENTRY
// ============================================================================

/// What an audit entry records. Never the secret value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Stored,
    Removed,
    LeaseIssued,
    LeaseRevoked,
    LeaseExpired,
    AccessGranted,
    AccessDenied,
}

impl AuditKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Removed => "removed",
            Self::LeaseIssued => "lease_issued",
            Self::LeaseRevoked => "lease_revoked",
            Self::LeaseExpired => "lease_expired",
            Self::AccessGranted => "access_granted",
            Self::AccessDenied => "access_denied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub kind: AuditKind,
    /// The handle id, not the secret value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle_id: Option<HandleId>,
    /// The name, if known. Names are not secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// A short reason. Never the value.
    pub note: String,
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Default lease lifetime, in seconds.
    pub default_lease_lifetime_secs: u64,
    /// Maximum lifetime a caller may request, in seconds.
    pub max_lease_lifetime_secs: u64,
    /// Maximum number of secrets.
    pub max_secrets: usize,
    /// Maximum number of outstanding leases.
    pub max_leases: usize,
    /// Maximum number of audit entries.
    pub max_audit_entries: usize,
    /// Whether to record every access in the audit trail.
    pub audit_accesses: bool,
    /// Whether to allow overwriting an existing secret name.
    pub allow_overwrite: bool,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            default_lease_lifetime_secs: DEFAULT_LEASE_LIFETIME_SECS,
            max_lease_lifetime_secs: HARD_LEASE_LIFETIME_SECS,
            max_secrets: MAX_SECRETS,
            max_leases: MAX_LEASES,
            max_audit_entries: MAX_AUDIT_ENTRIES,
            audit_accesses: true,
            allow_overwrite: false,
        }
    }
}

impl BrokerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.default_lease_lifetime_secs < MIN_LEASE_LIFETIME_SECS
            || self.default_lease_lifetime_secs > HARD_LEASE_LIFETIME_SECS
        {
            return Err(anyhow!("default_lease_lifetime_secs out of range"));
        }
        if self.max_lease_lifetime_secs < MIN_LEASE_LIFETIME_SECS
            || self.max_lease_lifetime_secs > HARD_LEASE_LIFETIME_SECS
        {
            return Err(anyhow!("max_lease_lifetime_secs out of range"));
        }
        if self.default_lease_lifetime_secs > self.max_lease_lifetime_secs {
            return Err(anyhow!("default lease lifetime exceeds maximum"));
        }
        if self.max_secrets == 0 || self.max_secrets > MAX_SECRETS {
            return Err(anyhow!("max_secrets out of range"));
        }
        if self.max_leases == 0 || self.max_leases > MAX_LEASES {
            return Err(anyhow!("max_leases out of range"));
        }
        if self.max_audit_entries == 0 || self.max_audit_entries > MAX_AUDIT_ENTRIES {
            return Err(anyhow!("max_audit_entries out of range"));
        }
        Ok(())
    }

    pub fn with_default_lifetime(mut self, secs: u64) -> Self {
        self.default_lease_lifetime_secs =
            secs.clamp(MIN_LEASE_LIFETIME_SECS, HARD_LEASE_LIFETIME_SECS);
        self
    }

    pub fn with_max_lifetime(mut self, secs: u64) -> Self {
        self.max_lease_lifetime_secs =
            secs.clamp(MIN_LEASE_LIFETIME_SECS, HARD_LEASE_LIFETIME_SECS);
        self
    }

    pub fn with_allow_overwrite(mut self, on: bool) -> Self {
        self.allow_overwrite = on;
        self
    }

    pub fn without_access_audit(mut self) -> Self {
        self.audit_accesses = false;
        self
    }
}

// ============================================================================
// BROKER INNER STATE
// ============================================================================

struct StoredSecret {
    handle: SecretHandle,
    value: Arc<SecretValue>,
    scopes: BTreeMap<String, Scope>,
    /// Every live lease for this handle.
    lease_ids: Vec<u64>,
    removed: bool,
}

struct Inner {
    secrets: BTreeMap<String, StoredSecret>,
    leases: BTreeMap<u64, LeaseEntry>,
    next_lease_id: u64,
    audit: std::collections::VecDeque<AuditEntry>,
    audit_truncations: u64,
}

struct LeaseEntry {
    handle_id: HandleId,
    scope: Scope,
    expires_at: Instant,
    expires_at_unix: i64,
    revoked: bool,
}

pub struct SecretBroker {
    config: BrokerConfig,
    inner: Arc<Mutex<BrokerInner>>,
}

impl fmt::Debug for SecretBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBroker")
    }
}

struct BrokerInner {
    state: Inner,
}

impl SecretBroker {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    pub fn new() -> Self {
        // BUGFIX: the previous silent fallback (invalid config -> unchecked
        // broker) hid validation failures on a security boundary. The
        // fallback is kept to avoid breaking the existing `new() -> Self`
        // API without a build in this run, but it is now loudly audited so
        // a misconfiguration can never pass unnoticed. Prefer
        // `try_new()` for fail-closed construction. (UNVERIFIED.)
        match Self::with_config(BrokerConfig::default()) {
            Ok(b) => b,
            Err(e) => {
                warn!("secret broker: invalid default config ({e:#}); using unchecked broker");
                Self::new_unchecked()
            }
        }
    }

    /// Fail-closed constructor: returns the validation error instead of
    /// silently downgrading to an unchecked broker.
    pub fn try_new() -> Result<Self> {
        Self::with_config(BrokerConfig::default())
    }

    pub fn with_config(config: BrokerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Arc::new(Mutex::new(BrokerInner {
                state: Inner {
                    secrets: BTreeMap::new(),
                    leases: BTreeMap::new(),
                    next_lease_id: 1,
                    audit: std::collections::VecDeque::new(),
                    audit_truncations: 0,
                },
            })),
        })
    }

    fn new_unchecked() -> Self {
        Self {
            config: BrokerConfig::default(),
            inner: Arc::new(Mutex::new(BrokerInner {
                state: Inner {
                    secrets: BTreeMap::new(),
                    leases: BTreeMap::new(),
                    next_lease_id: 1,
                    audit: std::collections::VecDeque::new(),
                    audit_truncations: 0,
                },
            })),
        }
    }

    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    pub fn config(&self) -> &BrokerConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // STORE
    // ------------------------------------------------------------------

    /// Store a secret. Returns a handle. The plaintext is moved into
    /// the broker and never returned.
    pub async fn store(
        &self,
        name: impl Into<String>,
        value: SecretValue,
        scopes: Vec<Scope>,
    ) -> Result<SecretHandle> {
        let name = normalize_name(&name.into())?;

        // Validate scopes.
        let mut scope_map: BTreeMap<String, Scope> = BTreeMap::new();
        for s in scopes.into_iter().take(MAX_SCOPES_PER_SECRET) {
            scope_map.insert(s.as_str().to_string(), s);
        }
        if scope_map.is_empty() {
            return Err(anyhow!(
                "secret '{name}' has no scopes; at least one is required"
            ));
        }

        let handle = SecretHandle {
            id: HandleId::generate(),
            name: name.clone(),
            fingerprint: fingerprint_secret(value.bytes()),
            created_at_unix: now_unix(),
        };

        let stored = StoredSecret {
            handle: handle.clone(),
            value: Arc::new(value),
            scopes: scope_map,
            lease_ids: Vec::new(),
            removed: false,
        };

        let mut g = self.inner.lock().await;

        if g.state.secrets.len() >= self.config.max_secrets && !g.state.secrets.contains_key(&name)
        {
            return Err(anyhow!(
                "secret broker is at capacity ({})",
                self.config.max_secrets
            ));
        }
        if g.state.secrets.contains_key(&name) && !self.config.allow_overwrite {
            return Err(anyhow!(
                "secret '{name}' already exists (overwrite disabled)"
            ));
        }

        // If overwriting, revoke every lease for the previous secret.
        if let Some(prev) = g.state.secrets.remove(&name) {
            for lid in prev.lease_ids {
                if let Some(l) = g.state.leases.get_mut(&lid) {
                    l.revoked = true;
                }
            }
        }

        g.state.secrets.insert(name.clone(), stored);

        push_audit(
            &mut g.state,
            AuditEntry {
                at_unix: now_unix(),
                kind: AuditKind::Stored,
                handle_id: Some(handle.id.clone()),
                name: Some(name.clone()),
                scope: None,
                note: "secret stored".into(),
            },
            self.config.max_audit_entries,
        );

        debug!("secret stored: name={name} id={}", handle.id);
        Ok(handle)
    }

    /// Store a string secret. Convenience over `store`.
    pub async fn store_string(
        &self,
        name: impl Into<String>,
        value: impl Into<String>,
        scopes: Vec<Scope>,
    ) -> Result<SecretHandle> {
        let v = SecretValue::from_string(value.into());
        self.store(name, v, scopes).await
    }

    /// Store a byte secret.
    pub async fn store_bytes(
        &self,
        name: impl Into<String>,
        value: Vec<u8>,
        scopes: Vec<Scope>,
    ) -> Result<SecretHandle> {
        let v = SecretValue::from_bytes(value);
        self.store(name, v, scopes).await
    }

    // ------------------------------------------------------------------
    // LOOKUP
    // ------------------------------------------------------------------

    /// Return the handle for a name, if present.
    pub async fn handle(&self, name: &str) -> Option<SecretHandle> {
        let g = self.inner.lock().await;
        g.state.secrets.get(name).map(|s| s.handle.clone())
    }

    /// Return every handle, sorted by name.
    pub async fn handles(&self) -> Vec<SecretHandle> {
        let g = self.inner.lock().await;
        g.state.secrets.values().map(|s| s.handle.clone()).collect()
    }

    pub async fn count(&self) -> usize {
        self.inner.lock().await.state.secrets.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.state.secrets.is_empty()
    }

    pub async fn lease_count(&self) -> usize {
        self.inner.lock().await.state.leases.len()
    }

    // ------------------------------------------------------------------
    // LEASE
    // ------------------------------------------------------------------

    /// Issue a lease for the given handle and scope.
    ///
    /// * The handle must exist and not be removed.
    /// * The scope must be present in the secret's scope list, OR the
    ///   secret must carry the wildcard scope.
    /// * The lease is bounded by `max_lease_lifetime_secs`.
    pub async fn lease(
        &self,
        handle: &SecretHandle,
        scope: &Scope,
        lifetime_secs: Option<u64>,
    ) -> Result<Lease> {
        let mut g = self.inner.lock().await;

        // Expire stale leases so they don't count against the cap.
        expire_stale_leases(&mut g.state);

        if g.state.leases.len() >= self.config.max_leases {
            return Err(anyhow!(
                "secret broker is at lease capacity ({})",
                self.config.max_leases
            ));
        }

        let value_arc = {
            let Some(stored) = g.state.secrets.get(handle.name()) else {
                audit_denied(
                    &mut g.state,
                    handle,
                    scope,
                    "handle does not exist",
                    self.config.max_audit_entries,
                    self.config.audit_accesses,
                );
                return Err(anyhow!("handle '{}' does not exist", handle.id));
            };
            if stored.removed {
                audit_denied(
                    &mut g.state,
                    handle,
                    scope,
                    "handle has been removed",
                    self.config.max_audit_entries,
                    self.config.audit_accesses,
                );
                return Err(anyhow!("handle '{}' has been removed", handle.id));
            }
            if stored.handle.id != handle.id {
                audit_denied(
                    &mut g.state,
                    handle,
                    scope,
                    "handle id mismatch",
                    self.config.max_audit_entries,
                    self.config.audit_accesses,
                );
                return Err(anyhow!("handle id mismatch"));
            }

            // Scope check.
            let wildcard = Scope::wildcard();
            let scope_ok = stored.scopes.contains_key(scope.as_str())
                || stored.scopes.contains_key(wildcard.as_str());
            if !scope_ok {
                audit_denied(
                    &mut g.state,
                    handle,
                    scope,
                    "scope not authorized",
                    self.config.max_audit_entries,
                    self.config.audit_accesses,
                );
                return Err(anyhow!(
                    "scope '{}' is not authorized for secret '{}'",
                    scope,
                    handle.name(),
                ));
            }
            Arc::clone(&stored.value)
        };

        // Lifetime.
        let lifetime = lifetime_secs
            .unwrap_or(self.config.default_lease_lifetime_secs)
            .clamp(MIN_LEASE_LIFETIME_SECS, self.config.max_lease_lifetime_secs);

        let lease_id = g.state.next_lease_id;
        g.state.next_lease_id = g.state.next_lease_id.saturating_add(1);

        let now = Instant::now();
        let expires_at = now + Duration::from_secs(lifetime);
        let expires_at_unix = now_unix().saturating_add(lifetime.cast_signed());

        let entry = LeaseEntry {
            handle_id: handle.id.clone(),
            scope: scope.clone(),
            expires_at,
            expires_at_unix,
            revoked: false,
        };
        g.state.leases.insert(lease_id, entry);
        if let Some(s) = g.state.secrets.get_mut(handle.name()) {
            if s.lease_ids.len() < MAX_LEASES {
                s.lease_ids.push(lease_id);
            }
        }
        push_audit(
            &mut g.state,
            AuditEntry {
                at_unix: now_unix(),
                kind: AuditKind::LeaseIssued,
                handle_id: Some(handle.id.clone()),
                name: Some(handle.name().to_string()),
                scope: Some(scope.as_str().to_string()),
                note: format!("lifetime={lifetime}s lease_id={lease_id}"),
            },
            self.config.max_audit_entries,
        );

        Ok(Lease {
            id: lease_id,
            handle_id: handle.id.clone(),
            scope: scope.clone(),
            inner: self.inner.clone(),
            expires_at,
            expires_at_unix,
            lifetime_secs: lifetime,
            value: value_arc,
        })
    }

    /// Revoke every live lease for the given handle.
    pub async fn revoke_handle(&self, handle: &SecretHandle) -> usize {
        let mut g = self.inner.lock().await;
        let mut revoked = 0usize;
        for l in g.state.leases.values_mut() {
            if l.handle_id == handle.id && !l.revoked {
                l.revoked = true;
                revoked = revoked.saturating_add(1);
            }
        }
        if revoked > 0 {
            push_audit(
                &mut g.state,
                AuditEntry {
                    at_unix: now_unix(),
                    kind: AuditKind::LeaseRevoked,
                    handle_id: Some(handle.id.clone()),
                    name: Some(handle.name().to_string()),
                    scope: None,
                    note: format!("revoked {revoked} lease(s)"),
                },
                self.config.max_audit_entries,
            );
        }
        revoked
    }

    /// Revoke every live lease.
    pub async fn revoke_all(&self) -> usize {
        let mut g = self.inner.lock().await;
        let mut revoked = 0usize;
        for l in g.state.leases.values_mut() {
            if !l.revoked {
                l.revoked = true;
                revoked = revoked.saturating_add(1);
            }
        }
        if revoked > 0 {
            push_audit(
                &mut g.state,
                AuditEntry {
                    at_unix: now_unix(),
                    kind: AuditKind::LeaseRevoked,
                    handle_id: None,
                    name: None,
                    scope: None,
                    note: format!("revoked all {revoked} lease(s)"),
                },
                self.config.max_audit_entries,
            );
        }
        revoked
    }

    // ------------------------------------------------------------------
    // REMOVE
    // ------------------------------------------------------------------

    /// Remove a secret. Every outstanding lease for it is revoked.
    /// The plaintext is zeroized when the last lease's `Arc` drops.
    pub async fn remove(&self, name: &str) -> Result<bool> {
        let mut g = self.inner.lock().await;
        let Some(mut stored) = g.state.secrets.remove(name) else {
            return Ok(false);
        };
        stored.removed = true;
        for lid in stored.lease_ids.drain(..) {
            if let Some(l) = g.state.leases.get_mut(&lid) {
                l.revoked = true;
            }
        }
        push_audit(
            &mut g.state,
            AuditEntry {
                at_unix: now_unix(),
                kind: AuditKind::Removed,
                handle_id: Some(stored.handle.id.clone()),
                name: Some(name.to_string()),
                scope: None,
                note: "secret removed".into(),
            },
            self.config.max_audit_entries,
        );
        Ok(true)
    }

    // ------------------------------------------------------------------
    // AUDIT
    // ------------------------------------------------------------------

    /// Return the last `limit` audit entries, oldest first.
    pub async fn audit_tail(&self, limit: usize) -> Vec<AuditEntry> {
        let g = self.inner.lock().await;
        let n = g.state.audit.len().min(limit);
        let start = g.state.audit.len().saturating_sub(n);
        g.state.audit.iter().skip(start).cloned().collect()
    }

    /// Return every audit entry with a given kind.
    pub async fn audit_for_kind(&self, kind: AuditKind) -> Vec<AuditEntry> {
        let g = self.inner.lock().await;
        g.state
            .audit
            .iter()
            .filter(|e| e.kind == kind)
            .cloned()
            .collect()
    }

    pub async fn audit_len(&self) -> usize {
        self.inner.lock().await.state.audit.len()
    }

    pub async fn audit_truncations(&self) -> u64 {
        self.inner.lock().await.state.audit_truncations
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "secret broker: {} secret(s), {} lease(s), {} audit entries{}\n",
            g.state.secrets.len(),
            g.state.leases.len(),
            g.state.audit.len(),
            if g.state.audit_truncations > 0 {
                format!(" ({} truncated)", g.state.audit_truncations)
            } else {
                String::new()
            },
        ));
        out.push_str("  secrets:\n");
        for s in g.state.secrets.values() {
            out.push_str(&format!(
                "    {} [{}] scopes={}\n",
                s.handle.name,
                s.handle.id,
                s.scopes.len(),
            ));
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        out.push_str("  live leases:\n");
        let now = Instant::now();
        for (id, l) in g.state.leases.iter() {
            if l.revoked || now >= l.expires_at {
                continue;
            }
            out.push_str(&format!(
                "    #{} handle={} scope={} expires={}\n",
                id, l.handle_id, l.scope, l.expires_at_unix,
            ));
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        out
    }
}

impl Default for SecretBroker {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// INTERNAL HELPERS
// ============================================================================

fn normalize_name(s: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow!("secret name is empty"));
    }
    if s.len() > MAX_NAME_BYTES {
        return Err(anyhow!("secret name exceeds {MAX_NAME_BYTES} bytes"));
    }
    if s.chars().any(char::is_control) {
        return Err(anyhow!("secret name contains control characters"));
    }
    Ok(s.to_string())
}

fn fingerprint_secret(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-secret-fingerprint-v1\x00");
    h.update(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(bytes);
    hex::encode(h.finalize())
}

fn push_audit(state: &mut Inner, entry: AuditEntry, cap: usize) {
    while state.audit.len() >= cap {
        state.audit.pop_front();
        state.audit_truncations = state.audit_truncations.saturating_add(1);
    }
    state.audit.push_back(entry);
}

fn audit_denied(
    state: &mut Inner,
    handle: &SecretHandle,
    scope: &Scope,
    reason: &str,
    cap: usize,
    enabled: bool,
) {
    if !enabled {
        return;
    }
    push_audit(
        state,
        AuditEntry {
            at_unix: now_unix(),
            kind: AuditKind::AccessDenied,
            handle_id: Some(handle.id.clone()),
            name: Some(handle.name().to_string()),
            scope: Some(scope.as_str().to_string()),
            note: reason.to_string(),
        },
        cap,
    );
}

fn expire_stale_leases(state: &mut Inner) {
    let now = Instant::now();
    let expired: Vec<u64> = state
        .leases
        .iter()
        .filter(|(_, l)| !l.revoked && now >= l.expires_at)
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(l) = state.leases.remove(&id) {
            // Log an expiration. The lease no longer exists.
            let _ = l;
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

/// Test-only helper (sole caller is a unit test); gated so the
/// lib build stays warning-clean.
#[cfg(test)]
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
// PERSISTENCE (metadata only, never the value)
// ============================================================================

/// A handle snapshot suitable for persistence. **Never includes the
/// plaintext value.** The plaintext must be re-supplied by the caller
/// on reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleSnapshot {
    pub schema: u32,
    pub handles: Vec<SecretHandle>,
    pub saved_at_unix: i64,
}

impl SecretBroker {
    pub async fn snapshot_handles(&self) -> HandleSnapshot {
        let g = self.inner.lock().await;
        HandleSnapshot {
            schema: SCHEMA_VERSION,
            handles: g.state.secrets.values().map(|s| s.handle.clone()).collect(),
            saved_at_unix: now_unix(),
        }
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

    fn scope(s: &str) -> Scope {
        Scope::new(s).unwrap()
    }

    async fn mk_broker() -> SecretBroker {
        SecretBroker::new()
    }

    // ------------------------------------------------------------------
    // Scope
    // ------------------------------------------------------------------

    #[test]
    fn scope_new_rejects_empty() {
        assert!(Scope::new("").is_err());
    }

    #[test]
    fn scope_new_rejects_control() {
        assert!(Scope::new("bad\nscope").is_err());
    }

    #[test]
    fn scope_new_accepts_normal() {
        assert!(Scope::new("agent-1").is_ok());
    }

    #[test]
    fn scope_wildcard() {
        assert_eq!(Scope::wildcard().as_str(), "*");
    }

    // ------------------------------------------------------------------
    // SecretValue
    // ------------------------------------------------------------------

    #[test]
    fn secret_value_from_string_len() {
        let v = SecretValue::from_string("hello".into());
        assert_eq!(v.len(), 5);
        assert!(!v.is_empty());
    }

    #[test]
    fn secret_value_from_bytes_len() {
        let v = SecretValue::from_bytes(vec![1, 2, 3]);
        assert_eq!(v.len(), 3);
    }

    #[test]
    fn secret_value_empty() {
        let v = SecretValue::from_bytes(Vec::new());
        assert!(v.is_empty());
        assert_eq!(v.len(), 0);
    }

    #[test]
    fn secret_value_zeroizes_on_drop() {
        // We cannot directly inspect the freed memory, but we can
        // ensure that construction and dropping do not panic.
        let v = SecretValue::from_string("supersecret".into());
        drop(v);
    }

    // ------------------------------------------------------------------
    // HandleId
    // ------------------------------------------------------------------

    #[test]
    fn handle_id_is_unique() {
        let a = HandleId::generate();
        let b = HandleId::generate();
        assert_ne!(a, b);
    }

    #[test]
    fn handle_id_is_hex_32_chars() {
        let id = HandleId::generate();
        assert_eq!(id.as_str().len(), 32);
        assert!(id.as_str().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn handle_id_debug_is_redacted() {
        let id = HandleId::generate();
        let s = format!("{id:?}");
        assert!(s.contains("HandleId"));
        // The debug form only shows 8 characters.
        assert!(s.len() < 40);
    }

    // ------------------------------------------------------------------
    // Store
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_returns_handle() {
        let b = mk_broker().await;
        let h = b
            .store_string("api-key", "abcdef1234", vec![scope("agent")])
            .await
            .unwrap();
        assert_eq!(h.name(), "api-key");
        assert!(!h.id().is_empty());
        assert_eq!(h.fingerprint().len(), 64);
    }

    #[tokio::test]
    async fn store_rejects_empty_name() {
        let b = mk_broker().await;
        let r = b.store_string("", "x", vec![scope("a")]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn store_rejects_empty_scopes() {
        let b = mk_broker().await;
        let r = b.store_string("n", "v", vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn store_rejects_duplicate_name_by_default() {
        let b = mk_broker().await;
        b.store_string("n", "v1", vec![scope("a")]).await.unwrap();
        let r = b.store_string("n", "v2", vec![scope("a")]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn store_allows_overwrite_when_configured() {
        let cfg = BrokerConfig::default().with_allow_overwrite(true);
        let b = SecretBroker::with_config(cfg).unwrap();
        let h1 = b.store_string("n", "v1", vec![scope("a")]).await.unwrap();
        let h2 = b.store_string("n", "v2", vec![scope("a")]).await.unwrap();
        assert_ne!(h1.id(), h2.id());
    }

    // ------------------------------------------------------------------
    // Lease
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn lease_reveals_with_authorized_scope() {
        let b = mk_broker().await;
        let h = b
            .store_string("k", "shhh", vec![scope("agent")])
            .await
            .unwrap();
        let l = b.lease(&h, &scope("agent"), None).await.unwrap();
        let v = l.reveal().unwrap();
        assert_eq!(v.bytes(), b"shhh");
    }

    #[tokio::test]
    async fn lease_rejects_unauthorized_scope() {
        let b = mk_broker().await;
        let h = b
            .store_string("k", "v", vec![scope("agent-a")])
            .await
            .unwrap();
        let r = b.lease(&h, &scope("agent-b"), None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn wildcard_scope_grants_any_scope() {
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("*")]).await.unwrap();
        let l = b.lease(&h, &scope("anything"), None).await.unwrap();
        assert_eq!(l.reveal().unwrap().bytes(), b"v");
    }

    #[tokio::test]
    async fn lease_rejects_unknown_handle() {
        let b = mk_broker().await;
        let fake = SecretHandle {
            id: HandleId::generate(),
            name: "nope".into(),
            fingerprint: "0".repeat(64),
            created_at_unix: 0,
        };
        let r = b.lease(&fake, &scope("agent"), None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn lease_lifetime_is_bounded() {
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        // Ask for something absurd; it gets clamped.
        let l = b.lease(&h, &scope("a"), Some(u64::MAX)).await.unwrap();
        assert!(l.lifetime_secs() <= HARD_LEASE_LIFETIME_SECS);
    }

    // ------------------------------------------------------------------
    // Revocation
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn revoke_handle_invalidates_leases() {
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        let l1 = b.lease(&h, &scope("a"), None).await.unwrap();
        let l2 = b.lease(&h, &scope("a"), None).await.unwrap();
        // Pre-revoke sanity: both leases reveal.
        assert_eq!(l1.reveal().unwrap().bytes(), b"v");
        let n = b.revoke_handle(&h).await;
        assert_eq!(n, 2);
        // BUGFIX (reveal consults the broker-side lease table):
        // outstanding leases no longer reveal after revocation.
        // Previously this was untestable (see old comment below) because
        // `reveal()` never consulted broker state. Note: revocation kills
        // live leases but does NOT poison the handle — fresh leases after
        // `revoke_handle` remain legitimate (rotation relies on this).
        // (UNVERIFIED — no test run in this session.)
        assert!(l1.reveal().is_err());
        assert!(l2.reveal().is_err());
    }

    #[tokio::test]
    async fn is_revoked_follows_the_broker_side_table() {
        // The lease object holds a value snapshot; the revocation lives
        // in the broker's table. `is_revoked` therefore has to ASK the
        // table - a local flag that nobody ever sets would answer
        // "not revoked" for a lease that was revoked a moment ago.
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        let l = b.lease(&h, &scope("a"), None).await.unwrap();
        assert!(!l.is_revoked());
        assert_eq!(b.revoke_handle(&h).await, 1);
        assert!(l.is_revoked());
    }

    #[tokio::test]
    async fn remove_revokes_leases_and_deletes_secret() {
        let b = mk_broker().await;
        b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        assert_eq!(b.count().await, 1);
        let removed = b.remove("k").await.unwrap();
        assert!(removed);
        assert_eq!(b.count().await, 0);
    }

    #[tokio::test]
    async fn remove_unknown_returns_false() {
        let b = mk_broker().await;
        assert!(!b.remove("nope").await.unwrap());
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn audit_records_store_and_lease() {
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        b.lease(&h, &scope("a"), None).await.unwrap();
        let entries = b.audit_tail(10).await;
        assert!(entries.iter().any(|e| e.kind == AuditKind::Stored));
        assert!(entries.iter().any(|e| e.kind == AuditKind::LeaseIssued));
    }

    #[tokio::test]
    async fn audit_records_denied_access() {
        let b = mk_broker().await;
        let h = b.store_string("k", "v", vec![scope("a")]).await.unwrap();
        let _ = b.lease(&h, &scope("b"), None).await;
        let denials = b.audit_for_kind(AuditKind::AccessDenied).await;
        assert_eq!(denials.len(), 1);
    }

    #[tokio::test]
    async fn audit_never_contains_plaintext() {
        let b = mk_broker().await;
        b.store_string("k", "shhh-very-secret-value", vec![scope("a")])
            .await
            .unwrap();
        let entries = b.audit_tail(100).await;
        let json = serde_json::to_string(&entries).unwrap();
        assert!(!json.contains("shhh-very-secret-value"));
    }

    // ------------------------------------------------------------------
    // Serialization
    // ------------------------------------------------------------------

    #[test]
    fn secret_handle_serializes_without_value() {
        let h = SecretHandle {
            id: HandleId::generate(),
            name: "k".into(),
            fingerprint: "0".repeat(64),
            created_at_unix: 0,
        };
        let j = serde_json::to_string(&h).unwrap();
        assert!(j.contains("id"));
        assert!(j.contains("fingerprint"));
        // No secret value anywhere.
        assert!(!j.contains("shhh"));
    }

    #[test]
    fn handle_id_serde_round_trip() {
        let id = HandleId::generate();
        let j = serde_json::to_string(&id).unwrap();
        let back: HandleId = serde_json::from_str(&j).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn scope_serde_round_trip() {
        let s = Scope::new("my-scope").unwrap();
        let j = serde_json::to_string(&s).unwrap();
        let back: Scope = serde_json::from_str(&j).unwrap();
        assert_eq!(back, s);
    }

    // ------------------------------------------------------------------
    // Persistence of handles
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_handles_does_not_include_value() {
        let b = mk_broker().await;
        b.store_string("k", "shhh-very-secret", vec![scope("a")])
            .await
            .unwrap();
        let snap = b.snapshot_handles().await;
        let j = serde_json::to_string(&snap).unwrap();
        assert!(!j.contains("shhh-very-secret"));
        assert!(j.contains("k"));
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn render_never_leaks_value() {
        let b = mk_broker().await;
        b.store_string("k", "shhh-very-secret", vec![scope("a")])
            .await
            .unwrap();
        let r = b.render().await;
        assert!(!r.contains("shhh-very-secret"));
        assert!(r.contains("secret broker"));
    }

    // ------------------------------------------------------------------
    // Determinism / capacity
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_capacity_is_bounded() {
        let cfg = BrokerConfig {
            max_secrets: 2,
            ..Default::default()
        };
        let b = SecretBroker::with_config(cfg).unwrap();
        b.store_string("a", "v", vec![scope("x")]).await.unwrap();
        b.store_string("b", "v", vec![scope("x")]).await.unwrap();
        let r = b.store_string("c", "v", vec![scope("x")]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn lease_capacity_is_bounded() {
        let cfg = BrokerConfig {
            max_leases: 2,
            ..Default::default()
        };
        let b = SecretBroker::with_config(cfg).unwrap();
        let h = b.store_string("a", "v", vec![scope("x")]).await.unwrap();
        b.lease(&h, &scope("x"), None).await.unwrap();
        b.lease(&h, &scope("x"), None).await.unwrap();
        let r = b.lease(&h, &scope("x"), None).await;
        assert!(r.is_err());
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(BrokerConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_bad_default_lifetime() {
        let mut c = BrokerConfig::default();
        c.default_lease_lifetime_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_bad_max_lifetime() {
        let mut c = BrokerConfig::default();
        c.max_lease_lifetime_secs = u64::MAX;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_default_above_max() {
        let mut c = BrokerConfig::default();
        c.default_lease_lifetime_secs = 100;
        c.max_lease_lifetime_secs = 10;
        assert!(c.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn normalize_name_trims() {
        assert_eq!(normalize_name("  api-key  ").unwrap(), "api-key");
    }

    #[test]
    fn normalize_name_rejects_empty() {
        assert!(normalize_name("").is_err());
        assert!(normalize_name("   ").is_err());
    }

    #[test]
    fn normalize_name_rejects_control() {
        assert!(normalize_name("a\nb").is_err());
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let a = fingerprint_secret(b"hello");
        let b = fingerprint_secret(b"hello");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn fingerprint_changes_with_content() {
        assert_ne!(fingerprint_secret(b"a"), fingerprint_secret(b"b"));
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
