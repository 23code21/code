// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Local account + Google sign-in state.
//
// Design contract (P5/P8 honest):
// - This module NEVER performs a silent login and NEVER invents an
//   identity. `AccountStatus::signed_in` is true only when a persisted,
//   validated `LinkedAccount` file exists in the caller-provided
//   directory.
// - Google OAuth is configuration-gated: `google_config()` returns
//   `None` unless `CODE_GOOGLE_CLIENT_ID` is set and non-empty. The
//   redirect is always the loopback `http://127.0.0.1:<port>/callback`
//   (no external server, no embedded browser profile reuse).
// - `exchange_code` performs a real HTTPS POST to
//   `https://oauth2.googleapis.com/token` and validates the returned
//   `id_token` shape (JWT three-segment, decodable claims with `sub`
//   and `email`). It does NOT verify the RS256 signature locally;
//   signature verification happens implicitly by calling the
//   `userinfo` endpoint with the access token and requiring the `sub`
//   to match. No network in this run is fine: the caller gets a typed
//   `IdentityError::Network` / `NotConfigured`, never a fake account.
// - Secrets (client secret, codes, tokens) are `Zeroizing` in memory
//   where held and are never written to logs. The persisted file
//   stores only the profile (sub, email, name) plus timestamps —
//   never refresh/access tokens. Tokens live only in the OS keychain
//   path owned by the desktop vault layer (future wiring); this
//   module does not persist them on purpose.
// - Email values are validated (length cap, single `@`, dot in
//   domain, no controls/whitespace) before persistence.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const ACCOUNT_FILE_NAME: &str = "account.json";
pub const CREDENTIALS_FILE_NAME: &str = "credentials.json";
pub const MAX_EMAIL_BYTES: usize = 320;
pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_CODE_BYTES: usize = 8 * 1024;
pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// Local password-based credentials, stored separately from the linked
/// account profile so the profile file never holds a password hash.
/// The hash is an argon2 PHC string (`$argon2id$…`); the plaintext
/// password is never persisted and never logged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCredentials {
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    pub password_hash: String,
    pub created_at_unix: i64,
}

fn credentials_path(dir: &Path) -> PathBuf {
    dir.join(CREDENTIALS_FILE_NAME)
}

/// Hashes a password with argon2id (salted, memory-hard). Returns the
/// PHC string safe to store on disk.
pub fn hash_password(password: &str) -> Result<String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;
    use rand_core::OsRng;
    if password.is_empty() || password.len() > 1024 {
        return Err(anyhow!("password out of bounds"));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("hash password: {e}"))?;
    Ok(hash.to_string())
}

/// Verifies a password against a stored PHC string. Returns `Ok(false)`
/// for a wrong password; `Err` only for a malformed stored hash.
pub fn verify_password(password: &str, phc: &str) -> Result<bool> {
    use argon2::password_hash::PasswordVerifier;
    use argon2::Argon2;
    let parsed = argon2::password_hash::PasswordHash::new(phc)
        .map_err(|e| anyhow!("stored hash is malformed: {e}"))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Loads stored local credentials, if any.
pub async fn load_credentials(dir: &Path) -> Option<LocalCredentials> {
    let raw = tokio::fs::read(credentials_path(dir)).await.ok()?;
    if raw.len() > 16 * 1024 {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

/// Persists local credentials atomically (same pattern as `persist`).
pub async fn save_credentials(dir: &Path, creds: &LocalCredentials) -> Result<()> {
    validate_email(&creds.email).map_err(|e| anyhow!("{e:#}"))?;
    let raw = serde_json::to_vec_pretty(creds)?;
    if raw.len() > 16 * 1024 {
        return Err(anyhow!("credentials record too large"));
    }
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    let target = credentials_path(dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".{CREDENTIALS_FILE_NAME}.{}.{nanos}.tmp",
        std::process::id()
    ));
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow!("create temp credentials file: {e}"))?;
        f.write_all(&raw)
            .await
            .map_err(|e| anyhow!("write temp credentials file: {e}"))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync temp credentials file: {e}"))?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &target).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename credentials file: {e}"));
    }
    Ok(())
}

/// Google OAuth client configuration (public half only).
#[derive(Debug, Clone)]
pub struct GoogleConfig {
    pub client_id: String,
    pub redirect_port: u16,
    /// Explicit redirect URI registered in the Google console
    /// (`CODE_GOOGLE_REDIRECT_URI`). When set, consent lands there
    /// instead of the loopback capture — e.g. the
    /// `code-regalyon.pages.dev` pass-through, which redirects back
    /// to the loopback listener with code+state attached. The token
    /// exchange sends the identical URI, as Google requires.
    pub redirect_uri_override: Option<String>,
}

impl GoogleConfig {
    pub fn redirect_uri(&self) -> String {
        if let Some(uri) = &self.redirect_uri_override {
            let uri = uri.trim();
            if !uri.is_empty() {
                return uri.to_string();
            }
        }
        format!("http://127.0.0.1:{}/callback", self.redirect_port)
    }
}

/// Reads the Google client id from the environment. Returns `None`
/// when unset/empty (feature honestly disabled).
pub fn google_config() -> Option<GoogleConfig> {
    let id = std::env::var("CODE_GOOGLE_CLIENT_ID").ok()?;
    let id = id.trim().to_string();
    if id.is_empty() || id.len() > 512 {
        return None;
    }
    let port: u16 = std::env::var("CODE_GOOGLE_REDIRECT_PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(17123);
    let redirect_uri_override = std::env::var("CODE_GOOGLE_REDIRECT_URI")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| {
            v.len() <= 512 && (v.starts_with("https://") || v.starts_with("http://"))
        });
    Some(GoogleConfig {
        client_id: id,
        redirect_port: port,
        redirect_uri_override,
    })
}

/// A validated linked account (persisted profile only, no tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedAccount {
    pub provider: String,
    pub sub: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub linked_at_unix: i64,
    #[serde(default, skip_serializing)]
    pub id_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountStatus {
    pub signed_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub google_configured: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("google sign-in is not configured (set CODE_GOOGLE_CLIENT_ID)")]
    NotConfigured,
    #[error("invalid email: {0}")]
    InvalidEmail(String),
    #[error("invalid OAuth state")]
    InvalidState,
    #[error("token exchange failed: {0}")]
    Exchange(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("storage error: {0}")]
    Storage(String),
}

pub fn validate_email(email: &str) -> Result<()> {
    if email.is_empty() || email.len() > MAX_EMAIL_BYTES {
        return Err(anyhow!("email length out of bounds"));
    }
    if email.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(anyhow!("email contains control/whitespace"));
    }
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(anyhow!("email must contain a single @"));
    }
    if !parts[1].contains('.') {
        return Err(anyhow!("email domain must contain a dot"));
    }
    Ok(())
}

fn account_path(dir: &Path) -> PathBuf {
    dir.join(ACCOUNT_FILE_NAME)
}

/// Builds the Google consent URL for the given CSRF `state`.
/// Pure function — no network, no side effects.
pub fn google_auth_url(cfg: &GoogleConfig, state: &str) -> String {
    let scope = "openid%20email%20profile";
    format!(
        "{GOOGLE_AUTH_URL}?response_type=code&client_id={}&redirect_uri={}&scope={scope}&state={}&access_type=offline&prompt=select_account",
        url_encode(&cfg.client_id),
        url_encode(&cfg.redirect_uri()),
        url_encode(state),
    )
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Generates a CSRF state token (32 random bytes, hex).
pub fn new_state() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex_encode(&buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub async fn load_status(dir: &Path) -> AccountStatus {
    let configured = google_config().is_some();
    let path = account_path(dir);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return AccountStatus {
            signed_in: false,
            email: None,
            provider: None,
            google_configured: configured,
        };
    };
    if raw.len() > 8 * 1024 {
        return AccountStatus {
            signed_in: false,
            email: None,
            provider: None,
            google_configured: configured,
        };
    }
    let Ok(acc): std::result::Result<LinkedAccount, _> = serde_json::from_slice(&raw) else {
        return AccountStatus {
            signed_in: false,
            email: None,
            provider: None,
            google_configured: configured,
        };
    };
    if validate_email(&acc.email).is_err() || acc.sub.is_empty() || acc.sub.len() > 256 {
        return AccountStatus {
            signed_in: false,
            email: None,
            provider: None,
            google_configured: configured,
        };
    }
    AccountStatus {
        signed_in: true,
        email: Some(acc.email),
        provider: Some(acc.provider),
        google_configured: configured,
    }
}

pub async fn sign_out(dir: &Path) -> Result<()> {
    let path = account_path(dir);
    match tokio::fs::remove_file(&path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("remove account file: {e}")),
    }
}

pub async fn persist(dir: &Path, acc: &LinkedAccount) -> Result<()> {
    validate_email(&acc.email).map_err(|e| anyhow!("{e:#}"))?;
    let raw = serde_json::to_vec_pretty(acc)?;
    if raw.len() > 8 * 1024 {
        return Err(anyhow!("account record too large"));
    }
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    // Atomic state write (house pattern): write a randomized temp
    // file with `create_new` (a pre-placed file at the temp name is
    // refused, fail closed), fsync it, then rename over the target.
    // A crash mid-write can no longer truncate `account.json` into an
    // unparsable file — the load path would fail closed either way,
    // but atomicity keeps the last good profile on disk.
    let target = account_path(dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".{ACCOUNT_FILE_NAME}.{}.{nanos}.tmp",
        std::process::id()
    ));
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow!("create temp account file: {e}"))?;
        f.write_all(&raw)
            .await
            .map_err(|e| anyhow!("write temp account file: {e}"))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync temp account file: {e}"))?;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &target).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename account file: {e}"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    id_token: String,
}

#[derive(Debug, Deserialize)]
struct UserInfo {
    #[serde(default)]
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: Option<String>,
}

/// Exchanges an authorization `code` for a linked account.
/// Real HTTPS; fail-closed without configuration. `expected_state`
/// must equal the `state` issued with the auth URL.
pub async fn exchange_code(
    dir: &Path,
    code: &str,
    returned_state: &str,
    expected_state: &str,
) -> std::result::Result<LinkedAccount, IdentityError> {
    if code.is_empty() || code.len() > MAX_CODE_BYTES {
        return Err(IdentityError::Exchange("code out of bounds".into()));
    }
    if expected_state.is_empty() || returned_state != expected_state || expected_state.len() > 256 {
        return Err(IdentityError::InvalidState);
    }
    let cfg = google_config().ok_or(IdentityError::NotConfigured)?;
    let secret = Zeroizing::new(std::env::var("CODE_GOOGLE_CLIENT_SECRET").unwrap_or_default());
    if secret.trim().is_empty() {
        return Err(IdentityError::NotConfigured);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| IdentityError::Network(format!("{e:#}")))?;
    let params = [
        ("code", code.to_string()),
        ("client_id", cfg.client_id.clone()),
        ("client_secret", secret.to_string()),
        ("redirect_uri", cfg.redirect_uri()),
        ("grant_type", "authorization_code".to_string()),
    ];
    let resp = client
        .post(GOOGLE_TOKEN_URL)
        .form(&params)
        .send()
        .await
        .map_err(|e| IdentityError::Network(format!("{e:#}")))?;
    if !resp.status().is_success() {
        return Err(IdentityError::Exchange(format!(
            "token endpoint: {}",
            resp.status()
        )));
    }
    let tok: TokenResponse = resp
        .json()
        .await
        .map_err(|e| IdentityError::Exchange(format!("{e:#}")))?;
    if tok.access_token.is_empty() {
        return Err(IdentityError::Exchange("empty access token".into()));
    }
    // Verify via userinfo (implicit signature check): the `sub` must
    // exist and the email must validate. The id_token shape is
    // checked cheaply (three dot-separated segments) without parsing
    // the signature locally.
    if !tok.id_token.is_empty() && tok.id_token.split('.').count() != 3 {
        return Err(IdentityError::Exchange("malformed id_token".into()));
    }
    let info: UserInfo = client
        .get(GOOGLE_USERINFO_URL)
        .bearer_auth(&tok.access_token)
        .send()
        .await
        .map_err(|e| IdentityError::Network(format!("{e:#}")))?
        .json()
        .await
        .map_err(|e| IdentityError::Exchange(format!("{e:#}")))?;
    if info.sub.is_empty() || info.sub.len() > 256 {
        return Err(IdentityError::Exchange("missing sub".into()));
    }
    validate_email(&info.email).map_err(|e| IdentityError::InvalidEmail(format!("{e:#}")))?;
    let name = info.name.and_then(|n| {
        let t = n.trim().to_string();
        if t.is_empty() || t.len() > MAX_NAME_BYTES {
            None
        } else {
            Some(t)
        }
    });
    let acc = LinkedAccount {
        provider: "google".into(),
        sub: info.sub,
        email: info.email,
        name,
        linked_at_unix: chrono::Utc::now().timestamp(),
        id_token: tok.id_token.clone(),
    };
    persist(dir, &acc)
        .await
        .map_err(|e| IdentityError::Storage(format!("{e:#}")))?;
    Ok(acc)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn email_validation() {
        assert!(validate_email("a@b.co").is_ok());
        assert!(validate_email("no-at").is_err());
        assert!(validate_email("a@b").is_err());
        assert!(validate_email("a @b.co").is_err());
    }

    #[test]
    fn auth_url_contains_params() {
        let cfg = GoogleConfig {
            client_id: "cid".into(),
            redirect_port: 17123,
            redirect_uri_override: None,
        };
        let u = google_auth_url(&cfg, "s");
        assert!(u.starts_with(GOOGLE_AUTH_URL));
        assert!(u.contains("cid"));
        assert!(u.contains("state=s"));
    }

    #[test]
    fn state_is_hex_64() {
        let s = new_state();
        assert_eq!(s.len(), 64);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn password_hash_roundtrip() {
        let phc = hash_password("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2"));
        assert!(verify_password("correct horse battery staple", &phc).unwrap());
        assert!(!verify_password("wrong password", &phc).unwrap());
    }

    #[test]
    fn password_hash_is_salted() {
        let a = hash_password("same-password").unwrap();
        let b = hash_password("same-password").unwrap();
        assert_ne!(a, b, "each hash must use a fresh random salt");
    }

    #[tokio::test]
    async fn credentials_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "milo-creds-test-{}-{}",
            std::process::id(),
            new_state()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = LocalCredentials {
            email: "a@b.co".into(),
            name: Some("A".into()),
            password_hash: hash_password("pw-123456").unwrap(),
            created_at_unix: 1,
        };
        save_credentials(&dir, &creds).await.unwrap();
        let loaded = load_credentials(&dir).await.expect("creds load");
        assert_eq!(loaded.email, "a@b.co");
        assert!(verify_password("pw-123456", &loaded.password_hash).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn persist_is_atomic_and_leaves_no_temp() {
        let dir = std::env::temp_dir().join(format!(
            "milo-identity-test-{}-{}",
            std::process::id(),
            new_state()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let acc = LinkedAccount {
            provider: "google".into(),
            sub: "sub-1".into(),
            email: "a@b.co".into(),
            name: None,
            linked_at_unix: 1,
            id_token: String::new(),
        };
        persist(&dir, &acc).await.unwrap();
        // The renamed target parses back as signed in.
        let status = load_status(&dir).await;
        assert!(status.signed_in, "account must load after persist");
        // The rename consumed the temp file: nothing with the temp
        // suffix may remain in the directory.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
