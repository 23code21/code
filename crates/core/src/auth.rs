// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Password hashing helpers.
//
// This module exposes standalone helpers. It is not used by the vault
// itself (which uses `crypto::Vault`), but is here for callers that
// need a compatible password hash for tests, migrations, or a
// different storage.
//
// Hardening in this revision:
//   * Explicit Argon2id parameters: 128 MiB / 4 iterations / 1 lane.
//     The previous version used `Argon2::default()`, which is 19 MiB /
//     2 iterations — too weak for a local-first tool that stores
//     encrypted data.
//   * Salt is 16 bytes from the OS CSPRNG. This matches `crypto::Vault`.
//   * The hash is in PHC format, which includes the parameters, so a
//     future change to the defaults does not invalidate existing
//     hashes.
//   * Password length is checked for a minimum and a maximum. The
//     maximum is generous (1024 chars) but bounded so an attacker
//     cannot DoS by sending a 1 GB password.
//   * Constant-time comparison is delegated to the argon2 crate's
//     `verify_password`, which uses `subtle` internally.

use anyhow::{anyhow, Result};
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2, Params, Version};

const ARGON_MEM_KIB: u32 = 128 * 1024;
const ARGON_ITERS: u32 = 4;
const ARGON_LANES: u32 = 1;
const KEY_LEN: usize = 32;
const MIN_PASSWORD_LEN: usize = 12;
const MAX_PASSWORD_LEN: usize = 1024;

fn argon2() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON_MEM_KIB, ARGON_ITERS, ARGON_LANES, Some(KEY_LEN))
        .map_err(|e| anyhow!("argon2 params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Validates a candidate password against the policy. Returns Ok(()) if
/// the password is acceptable.
pub fn check_password_policy(password: &str) -> Result<()> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(anyhow!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(anyhow!("password exceeds {MAX_PASSWORD_LEN} characters"));
    }
    Ok(())
}

/// Hashes a password with Argon2id and returns a PHC string.
pub fn hash_password(password: &str) -> Result<String> {
    check_password_policy(password)?;
    let argon = argon2()?;
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("hash: {e}"))?
        .to_string();
    Ok(hash)
}

/// Verifies a password against a PHC-encoded hash. Uses the parameters
/// embedded in the hash, so hashes created with older parameters still
/// verify.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| anyhow!("parse hash: {e}"))?;
    // The `verify_password` implementation uses a constant-time
    // comparison internally.
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Returns true if the PHC hash was produced with the current
/// parameters. Callers can use this to decide whether to rehash a stored
/// password after a policy change.
pub fn hash_uses_current_params(phc_hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| anyhow!("parse hash: {e}"))?;
    let Some(params) = parsed.params.get("m").and_then(|v| v.decimal().ok()) else {
        return Ok(false);
    };
    if params != ARGON_MEM_KIB {
        return Ok(false);
    }
    let Some(iters) = parsed.params.get("t").and_then(|v| v.decimal().ok()) else {
        return Ok(false);
    };
    if iters != ARGON_ITERS {
        return Ok(false);
    }
    let Some(alg) = parsed.algorithm.as_str().strip_prefix("argon2") else {
        return Ok(false);
    };
    if alg != "id" {
        return Ok(false);
    }
    Ok(true)
}

/// Re-hashes a password if the existing hash used weaker parameters.
/// Returns `Some(new_hash)` if a rehash is needed, `None` otherwise.
pub fn rehash_if_needed(password: &str, phc_hash: &str) -> Result<Option<String>> {
    if !verify_password(password, phc_hash)? {
        return Err(anyhow!("cannot rehash: password does not verify"));
    }
    if hash_uses_current_params(phc_hash)? {
        return Ok(None);
    }
    Ok(Some(hash_password(password)?))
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

    #[test]
    fn hash_and_verify() {
        let h = hash_password("test-password-12").unwrap();
        assert!(verify_password("test-password-12", &h).unwrap());
        assert!(!verify_password("wrong-password-12", &h).unwrap());
    }

    #[test]
    fn hashes_are_unique_for_same_password() {
        let h1 = hash_password("test-password-12").unwrap();
        let h2 = hash_password("test-password-12").unwrap();
        assert_ne!(h1, h2, "salt must make each hash unique");
    }

    #[test]
    fn rejects_short_password() {
        assert!(hash_password("short").is_err());
        assert!(check_password_policy("short").is_err());
    }

    #[test]
    fn rejects_too_long_password() {
        let long = "x".repeat(MAX_PASSWORD_LEN + 1);
        assert!(hash_password(&long).is_err());
    }

    #[test]
    fn accepts_minimum_length() {
        let pw = "x".repeat(MIN_PASSWORD_LEN);
        assert!(hash_password(&pw).is_ok());
    }

    #[test]
    fn hash_contains_current_params() {
        let h = hash_password("test-password-12").unwrap();
        assert!(hash_uses_current_params(&h).unwrap());
    }

    #[test]
    fn verify_rejects_malformed_hash() {
        assert!(verify_password("x", "not-a-phc-hash").is_err());
    }

    #[test]
    fn rehash_returns_none_for_current_params() {
        let h = hash_password("test-password-12").unwrap();
        let r = rehash_if_needed("test-password-12", &h).unwrap();
        assert!(r.is_none());
    }

    #[test]
    fn rehash_rejects_wrong_password() {
        let h = hash_password("test-password-12").unwrap();
        assert!(rehash_if_needed("wrong-password-12", &h).is_err());
    }

    #[test]
    fn constant_time_verification() {
        // Sanity check: the underlying `verify_password` uses a
        // constant-time comparison. We cannot test timing directly, but
        // we can confirm that a hash with a different salt still
        // verifies correctly (proving the salt is parsed, not compared).
        let h1 = hash_password("test-password-12").unwrap();
        let h2 = hash_password("test-password-12").unwrap();
        assert_ne!(h1, h2);
        assert!(verify_password("test-password-12", &h1).unwrap());
        assert!(verify_password("test-password-12", &h2).unwrap());
    }
}
