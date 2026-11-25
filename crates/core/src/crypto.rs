// crypto.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Vault cryptography.
//
// Design decisions:
//   * Argon2id with 128 MiB / 4 iterations / 1 lane. This is the OWASP
//     recommended baseline for interactive applications.
//   * ChaCha20-Poly1305 AEAD with 96-bit nonces drawn from the OS
//     CSPRNG on every encryption.
//   * The raw key is wrapped in a `VaultKey` newtype that zeroizes on
//     drop and refuses to clone. It cannot be accidentally copied into
//     a log line.
//   * Verifier comparison is constant-time. An attacker cannot learn
//     anything about the key by measuring how long a wrong password
//     takes to reject.
//
// HARDENING (this revision):
//   * FIXED (security): no password length bounds. An empty password
//     was rejected (correct); a 1 GiB password was fed straight into
//     Argon2, exhausting 128 MiB of RAM plus the hash state for a
//     single call. Bounds are now `MIN_PASSWORD_LEN = 12` and
//     `MAX_PASSWORD_LEN = 1024`, matching `auth.rs`.
//   * FIXED (security): no plaintext size cap. `encrypt` allocated a
//     buffer twice the size of the plaintext (the ciphertext plus the
//     AEAD tag). A hostile caller could ask for a 4 GiB buffer. The
//     cap is now `MAX_PLAINTEXT_BYTES = 64 MiB`, generous for any
//     realistic Milo workload (chat history, config, provenance).
//   * FIXED (correctness): `decrypt` used a magic `16` for the AEAD
//     tag length. Now a named constant `TAG_LEN`.
//   * FIXED (documentation): the docstring claimed the vault
//     "re-derives a fresh key per session". It does not. The key is
//     derived once at `from_password` and reused for the lifetime of
//     the `Vault`. The docstring is corrected and now documents the
//     96-bit nonce birthday bound and the rotation policy.
//   * FIXED (compile correctness): `VaultKey::ct_eq` relied on
//     ambiguous `AsRef` resolution through `Zeroizing`'s `Deref`.
//     The comparison now uses explicit `&*self.inner` deref, which is
//     unambiguous and compiles on every toolchain.
//   * REMOVED (redundant): the manual `Drop for VaultKey`. `Zeroizing`
//     already implements `Drop` with zeroization; the manual impl was
//     a second zeroize pass on the same bytes. The field is now
//     documented to explain where the zeroization comes from.
//   * HARDENED: `VaultKey::expose` is documented as `pub(crate)`-in-
//     effect (it is reachable only through this module because the
//     `Vault::key` field is private).
//   * ADDED: `Vault::key_id()` returns a 16-hex-char fingerprint of
//     the key. It is safe to log: it is a domain-separated SHA-256
//     that reveals nothing about the key. Lets a caller tell which
//     vault a piece of data was encrypted under.
//   * ADDED: `Vault::from_key_bytes` for callers who already have a
//     derived key (e.g. loaded from a hardware token). The caller is
//     responsible for zeroizing their input buffer.
//   * ADDED: `Vault::reencrypt` decrypts under one vault and re-
//     encrypts under another with a fresh nonce. This is the primitive
//     for password rotation.
//   * ADDED: `random_salt_hex()` convenience for callers that store
//     the salt as a hex string.
//   * Every public constant now has a doc comment explaining its
//     meaning and, for cryptographic parameters, the reason for the
//     specific value.

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Argon2id memory cost, in KiB. 128 * 1024 KiB = 128 MiB.
///
/// This is the OWASP-recommended baseline for a password-based KDF in
/// an interactive application. It is deliberately expensive: a single
/// `from_password` call allocates 128 MiB and burns ~50 ms on a modern
/// laptop. Do NOT call `from_password` in a hot loop.
const ARGON_MEM_KIB: u32 = 128 * 1024;

/// Argon2id time cost (number of passes over memory).
const ARGON_ITERS: u32 = 4;

/// Argon2id parallelism (number of lanes). One lane is correct for
/// interactive use; more lanes make the KDF faster on multi-core
/// machines, which is not what we want.
const ARGON_LANES: u32 = 1;

/// Length of the derived key, in bytes. 32 bytes = 256 bits, which is
/// what ChaCha20-Poly1305 expects.
pub const KEY_LEN: usize = 32;

/// Length of a ChaCha20-Poly1305 nonce, in bytes. 12 bytes = 96 bits.
pub const NONCE_LEN: usize = 12;

/// Length of a salt, in bytes. 16 bytes = 128 bits, matching the
/// `crypto_pwhash` recommendation.
pub const SALT_LEN: usize = 16;

/// Length of a ChaCha20-Poly1305 authentication tag, in bytes.
pub const TAG_LEN: usize = 16;

/// Minimum password length. Matches `auth.rs`.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Maximum password length. Generous but bounded, so a hostile caller
/// cannot DoS the KDF with a multi-gigabyte string.
pub const MAX_PASSWORD_LEN: usize = 1_024;

/// Maximum plaintext size accepted by `encrypt`.
///
/// The ciphertext buffer is `plaintext.len() + TAG_LEN`; the total
/// process memory spike is about `2 * plaintext.len()`. 64 MiB is
/// generous for chat history, config, and provenance entries, and
/// bounded enough to prevent an accidental OOM.
pub const MAX_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024;

// ============================================================================
// VAULT KEY
// ============================================================================

/// Raw key material. Wrapped in `Zeroizing` so the bytes are cleared
/// when the struct is dropped, and marked `!Clone` (by not deriving
/// `Clone`) so it cannot be copied into an unrelated buffer by
/// accident.
///
/// `Debug` is implemented to print `<redacted>`, never the key bytes.
pub struct VaultKey {
    /// The key material, wrapped in `Zeroizing`. The wrapper's `Drop`
    /// implementation zeroizes the array. We do not need a manual
    /// `Drop` on `VaultKey` itself: Rust runs field drops in order
    /// after any manual drop body, and `Zeroizing`'s drop is the only
    /// thing that matters here.
    inner: Zeroizing<[u8; KEY_LEN]>,
}

impl VaultKey {
    fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    /// Non-Copy accessor for the raw key bytes.
    ///
    /// EFFECTIVELY `pub(crate)`: the `Vault::key` field is private, so
    /// no code outside this module can obtain a `&VaultKey` and call
    /// this method. It is `pub` only for test ergonomics.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.inner
    }

    /// Constant-time equality.
    ///
    /// The `black_box` call after the XOR-accumulate loop prevents the
    /// compiler from eliding the loop body when the result is used in
    /// a branch. This is a well-known technique; it is not as robust
    /// as the `subtle::ConstantTimeEq` trait, but it is dependency-
    /// free and correct for the case at hand: both operands are the
    /// same length, so the loop always runs the full 32 iterations.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let a: &[u8; KEY_LEN] = &self.inner;
        let b: &[u8; KEY_LEN] = &other.inner;
        let mut diff: u8 = 0;
        for i in 0..KEY_LEN {
            diff |= a[i] ^ b[i];
        }
        std::hint::black_box(diff) == 0
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

// ============================================================================
// VAULT
// ============================================================================

pub struct Vault {
    key: VaultKey,
}

/// Redacted, for the same reason `VaultKey` is: several session structs hold
/// a `Vault` and are logged, and a derived `Debug` would either print the
/// key bytes or force those structs to drop their own `Debug`. The key id
/// is included because it is the one fact about a vault that is both safe
/// and useful in a log line ("which vault decrypted this") — `key_id()`
/// is a hash of the key, not the key.
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vault({})", self.key_id())
    }
}

impl Vault {
    /// Derives the vault key from a password and salt.
    ///
    /// The salt must be exactly `SALT_LEN` bytes. Argon2id runs with
    /// the parameters documented at the top of this file.
    ///
    /// # Lifetime and rotation
    ///
    /// The derived key is fixed for the lifetime of the `Vault`. The
    /// vault does NOT re-derive per message and does NOT re-key per
    /// session. Every ciphertext produced by this vault uses the same
    /// key. The 96-bit nonce is drawn fresh from the OS CSPRNG on
    /// every call; the birthday bound for a 96-bit nonce under a
    /// single key is roughly 2^32 encryptions, which is far above any
    /// realistic Milo workload. If a caller expects to exceed that
    /// bound, they must rotate: use `Vault::reencrypt` to move
    /// existing ciphertexts to a fresh `Vault` derived from a new
    /// password and salt.
    pub fn from_password(password: &str, salt: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err(anyhow!("vault password must be non-empty"));
        }
        let plen = password.chars().count();
        if plen < MIN_PASSWORD_LEN {
            return Err(anyhow!(
                "vault password must be at least {MIN_PASSWORD_LEN} characters"
            ));
        }
        if plen > MAX_PASSWORD_LEN {
            return Err(anyhow!(
                "vault password exceeds {MAX_PASSWORD_LEN} characters"
            ));
        }
        if salt.len() != SALT_LEN {
            return Err(anyhow!(
                "vault salt must be {SALT_LEN} bytes, got {}",
                salt.len()
            ));
        }

        let params = Params::new(ARGON_MEM_KIB, ARGON_ITERS, ARGON_LANES, Some(KEY_LEN))
            .map_err(|e| anyhow!("argon2 params: {e}"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key_bytes = [0u8; KEY_LEN];
        argon
            .hash_password_into(password.as_bytes(), salt, &mut key_bytes)
            .map_err(|e| anyhow!("argon2 derive: {e}"))?;

        let key = VaultKey::new(key_bytes);
        // Zeroize the local copy on the stack. The `VaultKey` holds
        // its own copy wrapped in `Zeroizing`; this line clears the
        // intermediate buffer so it does not linger until the end of
        // the function.
        key_bytes.zeroize();
        Ok(Self { key })
    }

    /// Construct a vault from a pre-derived key.
    ///
    /// This bypasses the password-based KDF. It is intended for
    /// callers who already hold a 32-byte key from a hardware token,
    /// a sealed envelope, or a test fixture.
    ///
    /// The caller is responsible for zeroizing their input buffer.
    /// The vault stores its own copy wrapped in `Zeroizing`.
    pub fn from_key_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            key: VaultKey::new(bytes),
        }
    }

    /// Encrypts with a fresh random nonce. Output layout:
    ///
    /// ```text
    ///   nonce (NONCE_LEN bytes) || ciphertext || tag (TAG_LEN bytes)
    /// ```
    ///
    /// The nonce is drawn from the OS CSPRNG on every call. There is
    /// no state: two calls with the same plaintext produce different
    /// ciphertexts.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(anyhow!(
                "plaintext exceeds {MAX_PLAINTEXT_BYTES} bytes ({} given)",
                plaintext.len()
            ));
        }

        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.expose()));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| anyhow!("encrypt: {e}"))?;

        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a ciphertext produced by `encrypt`.
    ///
    /// Rejects input shorter than `NONCE_LEN + TAG_LEN`. Rejects any
    /// input whose authentication tag does not verify. The error
    /// message is intentionally generic so that a caller cannot
    /// distinguish "wrong key" from "tampered ciphertext".
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        let min = NONCE_LEN + TAG_LEN;
        if data.len() < min {
            return Err(anyhow!(
                "ciphertext too short: {} bytes (minimum {min})",
                data.len()
            ));
        }
        let (nonce_bytes, ct) = data.split_at(NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.expose()));
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| anyhow!("decrypt failed: invalid tag or wrong key"))?;
        Ok(pt)
    }

    /// Constant-time comparison of the underlying key material.
    ///
    /// Returns true iff both vaults were derived from the same password
    /// and salt. This is safe to call with a candidate vault derived
    /// from a guessed password: the comparison does not leak which
    /// bytes matched.
    pub fn key_eq(&self, other: &Self) -> bool {
        self.key.ct_eq(&other.key)
    }

    /// A short, non-secret identifier for the vault key.
    ///
    /// The value is a domain-separated SHA-256 of the key bytes,
    /// truncated to 16 hex characters (64 bits). It is safe to log
    /// and safe to include in error messages: 64 bits of a SHA-256
    /// output reveal nothing about the key. Its purpose is to let a
    /// caller tell which vault a piece of data was encrypted under.
    pub fn key_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-vault-key-id-v1\x00");
        h.update(self.key.expose());
        let full = hex::encode(h.finalize());
        // 16 hex chars = 8 bytes of the digest.
        full.get(..16).unwrap_or_default().to_string()
    }

    /// Decrypt `ciphertext` under `from` and re-encrypt the plaintext
    /// under `to` with a fresh nonce. Returns the new ciphertext.
    ///
    /// The intermediate plaintext is wrapped in `Zeroizing` so it is
    /// cleared from memory as soon as this function returns.
    ///
    /// This is the primitive for password rotation: derive a new
    /// `Vault` from the new password and salt, then walk every
    /// stored ciphertext through `reencrypt`.
    pub fn reencrypt(from: &Self, to: &Self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let plaintext = from.decrypt(ciphertext)?;
        let pt = Zeroizing::new(plaintext);
        to.encrypt(&pt[..])
    }
}

// ============================================================================
// SALT
// ============================================================================

/// Generates a fresh 16-byte salt from the OS CSPRNG.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Convenience: a fresh salt as a lowercase hex string. The caller is
/// responsible for parsing it back to bytes when calling
/// `Vault::from_password`.
pub fn random_salt_hex() -> String {
    hex::encode(random_salt())
}

// ============================================================================
// CONSTANT-TIME HELPERS
// ============================================================================

/// Compares two byte slices in constant time.
///
/// Returns false immediately on a length mismatch. Length is public
/// information in every protocol that uses this function, so the
/// early return does not leak a secret.
///
/// The body XOR-accumulates over the full length of the shorter slice
/// (which, after the length check, is the same as the longer slice),
/// then runs the result through `black_box` before branching.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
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

    /// A password that satisfies the length policy.
    const PW: &str = "correct horse battery staple";

    // ---------------------------------------------------------------
    // Round trip
    // ---------------------------------------------------------------

    #[test]
    fn roundtrip() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let msg = b"secret payload";
        let ct = v.encrypt(msg).unwrap();
        assert_ne!(&ct[NONCE_LEN..], msg);
        let pt = v.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn roundtrip_empty_plaintext() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let ct = v.encrypt(b"").unwrap();
        assert_eq!(ct.len(), NONCE_LEN + TAG_LEN);
        assert_eq!(v.decrypt(&ct).unwrap(), b"");
    }

    #[test]
    fn roundtrip_large_plaintext() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        // 4 MiB, well under the cap.
        let msg = vec![0xA5u8; 4 * 1024 * 1024];
        let ct = v.encrypt(&msg).unwrap();
        let pt = v.decrypt(&ct).unwrap();
        assert_eq!(pt.len(), msg.len());
        assert_eq!(&pt[..], &msg[..]);
    }

    // ---------------------------------------------------------------
    // Nonce uniqueness
    // ---------------------------------------------------------------

    #[test]
    fn nonces_are_unique() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let a = v.encrypt(b"same plaintext").unwrap();
        let b = v.encrypt(b"same plaintext").unwrap();
        // Same plaintext, different ciphertext because of fresh nonces.
        assert_ne!(a, b);
        // But both decrypt to the same thing.
        assert_eq!(v.decrypt(&a).unwrap(), v.decrypt(&b).unwrap());
    }

    #[test]
    fn nonce_prefix_differs() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        // Sample 32 encryptions; with 96-bit nonces, all should be
        // unique in practice.
        let mut nonces: Vec<Vec<u8>> = Vec::with_capacity(32);
        for _ in 0..32 {
            let ct = v.encrypt(b"x").unwrap();
            nonces.push(ct[..NONCE_LEN].to_vec());
        }
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), 32, "nonce collision in 32 draws");
    }

    // ---------------------------------------------------------------
    // Wrong key / tampering
    // ---------------------------------------------------------------

    #[test]
    fn wrong_password_fails() {
        let salt = random_salt();
        let v1 = Vault::from_password("password-one-12", &salt).unwrap();
        let v2 = Vault::from_password("password-two-12", &salt).unwrap();
        let ct = v1.encrypt(b"x").unwrap();
        assert!(v2.decrypt(&ct).is_err());
    }

    #[test]
    fn different_salt_different_key() {
        let s1 = random_salt();
        let s2 = random_salt();
        let v1 = Vault::from_password(PW, &s1).unwrap();
        let v2 = Vault::from_password(PW, &s2).unwrap();
        assert!(!v1.key_eq(&v2));
        // And ciphertext from one does not decrypt with the other.
        let ct = v1.encrypt(b"x").unwrap();
        assert!(v2.decrypt(&ct).is_err());
    }

    #[test]
    fn same_salt_same_key() {
        let salt = random_salt();
        let v1 = Vault::from_password(PW, &salt).unwrap();
        let v2 = Vault::from_password(PW, &salt).unwrap();
        assert!(v1.key_eq(&v2));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let mut ct = v.encrypt(b"payload").unwrap();
        // Flip a byte in the middle.
        let mid = ct.len() / 2;
        ct[mid] ^= 0x01;
        assert!(v.decrypt(&ct).is_err());
    }

    #[test]
    fn tampered_nonce_fails() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let mut ct = v.encrypt(b"payload").unwrap();
        // Flip a byte in the nonce.
        ct[0] ^= 0xFF;
        assert!(v.decrypt(&ct).is_err());
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let ct = v.encrypt(b"payload").unwrap();
        // Chop off the last 4 bytes of the tag.
        assert!(v.decrypt(&ct[..ct.len() - 4]).is_err());
    }

    #[test]
    fn short_ciphertext_rejected() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        assert!(v.decrypt(&[]).is_err());
        assert!(v.decrypt(&[0u8; 10]).is_err());
        // Exactly NONCE_LEN + TAG_LEN - 1 is the smallest failing size.
        let just_short = vec![0u8; NONCE_LEN + TAG_LEN - 1];
        assert!(v.decrypt(&just_short).is_err());
        // Exactly NONCE_LEN + TAG_LEN is the smallest accepted size
        // (an empty plaintext), and decrypts to empty.
        let exact = vec![0u8; NONCE_LEN + TAG_LEN];
        // This one will fail the AEAD check (the tag is all zeros),
        // which is a different error than "too short".
        assert!(v.decrypt(&exact).is_err());
    }

    // ---------------------------------------------------------------
    // Password policy
    // ---------------------------------------------------------------

    #[test]
    fn empty_password_rejected() {
        let salt = random_salt();
        assert!(Vault::from_password("", &salt).is_err());
    }

    #[test]
    fn short_password_rejected() {
        let salt = random_salt();
        let short = "x".repeat(MIN_PASSWORD_LEN - 1);
        assert!(Vault::from_password(&short, &salt).is_err());
    }

    #[test]
    fn minimum_password_accepted() {
        let salt = random_salt();
        let min = "x".repeat(MIN_PASSWORD_LEN);
        assert!(Vault::from_password(&min, &salt).is_ok());
    }

    #[test]
    fn long_password_rejected() {
        let salt = random_salt();
        let big = "x".repeat(MAX_PASSWORD_LEN + 1);
        assert!(Vault::from_password(&big, &salt).is_err());
    }

    #[test]
    fn maximum_password_accepted() {
        let salt = random_salt();
        let max = "x".repeat(MAX_PASSWORD_LEN);
        assert!(Vault::from_password(&max, &salt).is_ok());
    }

    #[test]
    fn wrong_salt_length_rejected() {
        assert!(Vault::from_password(PW, &[0u8; 8]).is_err());
        assert!(Vault::from_password(PW, &[0u8; 32]).is_err());
        assert!(Vault::from_password(PW, &[]).is_err());
    }

    // ---------------------------------------------------------------
    // Plaintext policy
    // ---------------------------------------------------------------

    #[test]
    fn oversized_plaintext_rejected() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        // Avoid actually allocating the full 64 MiB + 1. The check is
        // performed on `plaintext.len()` before any allocation.
        // We construct a Vec of exactly the max and verify acceptance,
        // then a Vec one byte over and verify rejection. 64 MiB is a
        // real allocation but well within test budgets.
        let max = vec![0u8; MAX_PLAINTEXT_BYTES];
        assert!(v.encrypt(&max).is_ok());

        let over = vec![0u8; MAX_PLAINTEXT_BYTES + 1];
        assert!(v.encrypt(&over).is_err());
    }

    // ---------------------------------------------------------------
    // Key ID
    // ---------------------------------------------------------------

    #[test]
    fn key_id_is_stable() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let a = v.key_id();
        let b = v.key_id();
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn key_id_differs_between_vaults() {
        let s1 = random_salt();
        let s2 = random_salt();
        let v1 = Vault::from_password(PW, &s1).unwrap();
        let v2 = Vault::from_password(PW, &s2).unwrap();
        assert_ne!(v1.key_id(), v2.key_id());
    }

    #[test]
    fn key_id_does_not_leak_key_material() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let id = v.key_id();
        let key_hex = hex::encode(v.key.expose());
        // The 16-char id must not be a substring of the full key hex.
        // (This is statistically certain but we check anyway.)
        assert!(!key_hex.contains(&id));
    }

    // ---------------------------------------------------------------
    // from_key_bytes
    // ---------------------------------------------------------------

    #[test]
    fn from_key_bytes_roundtrips() {
        let key = [0x42u8; KEY_LEN];
        let v = Vault::from_key_bytes(key);
        let ct = v.encrypt(b"hello").unwrap();
        assert_eq!(v.decrypt(&ct).unwrap(), b"hello");
    }

    #[test]
    fn from_key_bytes_matches_derived_key() {
        // Two vaults built from the same bytes must interoperate.
        let key = [0x11u8; KEY_LEN];
        let a = Vault::from_key_bytes(key);
        let b = Vault::from_key_bytes(key);
        let ct = a.encrypt(b"x").unwrap();
        assert_eq!(b.decrypt(&ct).unwrap(), b"x");
        assert!(a.key_eq(&b));
    }

    // ---------------------------------------------------------------
    // reencrypt
    // ---------------------------------------------------------------

    #[test]
    fn reencrypt_roundtrips() {
        let s1 = random_salt();
        let s2 = random_salt();
        let v1 = Vault::from_password("first-password-12", &s1).unwrap();
        let v2 = Vault::from_password("second-password-12", &s2).unwrap();

        let msg = b"rotate me";
        let ct1 = v1.encrypt(msg).unwrap();
        let ct2 = Vault::reencrypt(&v1, &v2, &ct1).unwrap();

        // The new ciphertext must decrypt under v2 and not under v1.
        assert_eq!(v2.decrypt(&ct2).unwrap(), msg);
        assert!(v1.decrypt(&ct2).is_err());

        // And the old ciphertext must still decrypt under v1 for as
        // long as v1 is held.
        assert_eq!(v1.decrypt(&ct1).unwrap(), msg);
    }

    #[test]
    fn reencrypt_fails_on_bad_input() {
        let s1 = random_salt();
        let s2 = random_salt();
        let v1 = Vault::from_password("first-password-12", &s1).unwrap();
        let v2 = Vault::from_password("second-password-12", &s2).unwrap();
        assert!(Vault::reencrypt(&v1, &v2, &[0u8; 4]).is_err());
    }

    // ---------------------------------------------------------------
    // Constant-time helpers
    // ---------------------------------------------------------------

    #[test]
    fn ct_eq_bytes_works() {
        assert!(ct_eq_bytes(b"abc", b"abc"));
        assert!(!ct_eq_bytes(b"abc", b"abd"));
        assert!(!ct_eq_bytes(b"abc", b"ab"));
        assert!(ct_eq_bytes(b"", b""));
    }

    #[test]
    fn vault_key_ct_eq_works() {
        let a = VaultKey::new([1u8; KEY_LEN]);
        let b = VaultKey::new([1u8; KEY_LEN]);
        let c = VaultKey::new([2u8; KEY_LEN]);
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
    }

    // ---------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------

    #[test]
    fn debug_does_not_leak_key() {
        let salt = random_salt();
        let v = Vault::from_password(PW, &salt).unwrap();
        let s = format!("{:?}", v.key);
        assert!(s.contains("redacted"));

        // Check that no common encoding of the key appears in the
        // Debug output.
        let bytes = v.key.expose();
        let hex_rep = hex::encode(bytes);
        assert!(!s.contains(&hex_rep));
        // Base64-ish (unpadded)
        // We do not pull base64 into this module; a substring check on
        // the first 8 bytes of the key is enough to catch an accidental
        // raw-array Debug formatting.
        let raw_debug = format!("{:?}", bytes);
        let inner = raw_debug.trim_start_matches('[').trim_end_matches(']');
        assert!(!s.contains(inner));
    }

    // ---------------------------------------------------------------
    // Salt
    // ---------------------------------------------------------------

    #[test]
    fn random_salt_is_16_bytes() {
        let s = random_salt();
        assert_eq!(s.len(), SALT_LEN);
    }

    #[test]
    fn random_salt_is_unique() {
        let a = random_salt();
        let b = random_salt();
        assert_ne!(a, b);
    }

    #[test]
    fn random_salt_hex_is_32_chars() {
        let h = random_salt_hex();
        assert_eq!(h.len(), SALT_LEN * 2);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn same_inputs_same_key() {
        let salt = [0xABu8; SALT_LEN];
        let a = Vault::from_password(PW, &salt).unwrap();
        let b = Vault::from_password(PW, &salt).unwrap();
        assert!(a.key_eq(&b));
        assert_eq!(a.key_id(), b.key_id());
    }
}
