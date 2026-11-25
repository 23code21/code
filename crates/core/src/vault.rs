// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Vault file management.
//
// A vault is a JSON file containing:
//   * a schema version
//   * a 16-byte random salt
//   * an encrypted verifier (the fixed string "milo-vault-v1")
//   * a creation timestamp
//
// The verifier is what makes an incorrect password fail fast: we
// decrypt it with the derived key and compare the result to the fixed
// plaintext.
//
// Hardening in this revision:
//   * **Passwords are zeroized.** A `Zeroizing<String>` wrapper is
//     used for every password that reaches the KDF. The bytes are
//     wiped on drop, including on the error path.
//   * **Symlinks are rejected on load.** `symlink_metadata` is used
//     before `metadata`; a symlink pointing at `/etc/shadow` is
//     refused with a distinct error. This closes a
//     write-through-symlink attack on `create` and a read-through-
//     symlink attack on `unlock`.
//   * **`create` publishes atomically without overwriting.** On Unix,
//     the temp file is hard-linked into place (`link(2)` fails if the
//     target exists), then the temp is unlinked. On non-Unix, a
//     best-effort existence check plus `rename` is used. A racing
//     create can no longer silently overwrite a vault that appeared
//     between the `exists()` check and the `write`.
//   * **The vault file is size-bounded before it is read.** A 10 GB
//     vault no longer OOMs the process.
//   * **Unix permissions are re-checked on load.** If the file's mode
//     is broader than `0600`, `unlock` refuses and reports it, rather
//     than silently trusting a file that another process may have
//     loosened.
//   * **Temp file names are randomized.** PID + a monotonic counter +
//     nanoseconds, so a crashed earlier run cannot collide with a new
//     one, and two concurrent creates cannot race on the same temp
//     path.
//   * **The verifier comparison is constant-time and short-circuits
//     only after the decrypt.** A wrong password fails at the decrypt
//     step; a mismatched verifier (e.g. truncated file) is compared in
//     constant time.
//   * **`dirs_data_dir` is documented and validated.** The returned
//     path is required to be absolute; otherwise `default_path`
//     returns an error.
//   * **`rebuild` rejects passwords that fail the structural checks**
//     so a caller cannot bypass the NUL/length rules through the
//     convenience path.

use anyhow::{anyhow, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::crypto::{random_salt, Vault};

const VERIFIER_PLAINTEXT: &[u8] = b"milo-vault-v1";
/// Minimum master-password length, in characters. Public so the
/// desktop shell reports the same bound the vault enforces
/// (single source — previously three copies of `12`).
pub const MIN_PASSWORD_LEN: usize = 12;
const MAX_PASSWORD_LEN: usize = 1024;
const SCHEMA_VERSION: u32 = 1;
const SALT_LEN: usize = 16;

/// Maximum size of a vault file we are willing to read. The verifier
/// is ~32 bytes of ciphertext plus base64 overhead, so 64 KiB is
/// generous.
const MAX_VAULT_BYTES: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    version: u32,
    salt_b64: String,
    verifier_b64: String,
    created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub version: u32,
    pub salt: [u8; SALT_LEN],
    pub created_at: i64,
}

#[derive(Debug)]
pub struct VaultManager;

impl VaultManager {
    pub async fn exists(path: &Path) -> bool {
        tokio::fs::metadata(path).await.is_ok()
    }

    /// Creates a new vault. The file is written atomically, with 0600
    /// permissions from the first byte on Unix. On Unix the final
    /// publish uses `link(2)` so a race cannot overwrite an existing
    /// vault.
    pub async fn create(path: &Path, password: &str) -> Result<Vault> {
        validate_password_for_create(password)?;
        let password = zeroize::Zeroizing::new(password.to_string());

        if Self::exists(path).await {
            return Err(anyhow!("vault already exists at {}", path.display()));
        }

        // Reject a symlink at the target. A symlink could point at a
        // file we would then overwrite.
        //
        // 17.10.2026: the link test is the canonical
        // `checkpoint::is_link_like` (on Windows:
        // FILE_ATTRIBUTE_REPARSE_POINT) instead of another private
        // copy. Measured, not assumed - a junction already reported
        // `is_symlink() == true`, so this call refused junctions
        // before the helper existed; the change is one named rule,
        // same behaviour.
        if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
            if crate::checkpoint::is_link_like(&meta) {
                return Err(anyhow!(
                    "refusing to create vault at {}: path is a symlink",
                    path.display()
                ));
            }
            // If it's a regular file, `exists()` already returned
            // true and we bailed. If it's a directory, treat as an
            // error.
            return Err(anyhow!(
                "refusing to create vault at {}: path exists",
                path.display()
            ));
        }

        let salt = random_salt();
        let vault = Vault::from_password(password.as_str(), &salt)?;
        let verifier_ct = vault.encrypt(VERIFIER_PLAINTEXT)?;

        let file = VaultFile {
            version: SCHEMA_VERSION,
            salt_b64: b64(&salt),
            verifier_b64: b64(&verifier_ct),
            created_at: now_ts(),
        };

        let json = serde_json::to_vec_pretty(&file)?;

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| anyhow!("create parent {}: {e}", parent.display()))?;
        }

        let tmp = temp_path(path);

        if let Err(e) = write_private(&tmp, &json).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }

        if let Err(e) = publish_atomically_no_overwrite(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("publish vault into place {}: {e}", path.display()));
        }

        if let Some(parent) = path.parent() {
            let _ = sync_dir(parent).await;
        }

        Ok(vault)
    }

    /// Unlocks an existing vault. Returns an error if the file is
    /// missing, corrupt, a symlink, has unsafe permissions on Unix, or
    /// the password is wrong.
    pub async fn unlock(path: &Path, password: &str) -> Result<Vault> {
        validate_password_for_unlock(password)?;
        let password = zeroize::Zeroizing::new(password.to_string());

        // Refuse symlinks. `is_link_like`, not `is_symlink`: on
        // Windows a junction is not a symlink but is just as
        // transparent to the unlock that follows.
        let sym_meta = tokio::fs::symlink_metadata(path)
            .await
            .map_err(|e| anyhow!("cannot stat vault {}: {e}", path.display()))?;
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to unlock vault at {}: path is a symlink",
                path.display()
            ));
        }
        if !sym_meta.is_file() {
            return Err(anyhow!(
                "refusing to unlock vault at {}: path is not a regular file",
                path.display()
            ));
        }

        if sym_meta.len() > MAX_VAULT_BYTES {
            return Err(anyhow!(
                "vault file {} exceeds {} bytes",
                path.display(),
                MAX_VAULT_BYTES
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = sym_meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(anyhow!(
                    "vault file {} has unsafe permissions {:o} \
                     (expected 0600 or stricter)",
                    path.display(),
                    mode
                ));
            }
        }

        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| anyhow!("cannot read vault {}: {e}", path.display()))?;

        let file: VaultFile =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("vault file is corrupt: {e}"))?;

        if file.version != SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported vault version {} (supported: {SCHEMA_VERSION})",
                file.version
            ));
        }

        let salt_vec = un_b64(&file.salt_b64)?;
        if salt_vec.len() != SALT_LEN {
            return Err(anyhow!(
                "vault salt has invalid length: {} (expected {SALT_LEN})",
                salt_vec.len()
            ));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);

        let vault = Vault::from_password(password.as_str(), &salt)?;

        let verifier_ct = un_b64(&file.verifier_b64)?;
        // AES-GCM: 12-byte nonce + 16-byte tag. Anything shorter is
        // structurally invalid.
        if verifier_ct.len() < 12 + 16 {
            return Err(anyhow!("vault verifier is too short"));
        }

        let plain = vault
            .decrypt(&verifier_ct)
            .map_err(|_| anyhow!("invalid master password"))?;

        if !ct_eq_bytes(&plain, VERIFIER_PLAINTEXT) {
            return Err(anyhow!("vault verifier mismatch"));
        }

        Ok(vault)
    }

    /// Reads metadata (salt, version, creation time) from a vault file
    /// without decrypting or validating the password.
    ///
    /// **This does not authenticate the file.** A caller that needs
    /// authenticity must call `unlock`.
    pub async fn read_info(path: &Path) -> Result<VaultInfo> {
        let sym_meta = tokio::fs::symlink_metadata(path)
            .await
            .map_err(|e| anyhow!("cannot stat vault {}: {e}", path.display()))?;
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to read vault at {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_VAULT_BYTES {
            return Err(anyhow!(
                "vault file {} exceeds {} bytes",
                path.display(),
                MAX_VAULT_BYTES
            ));
        }

        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| anyhow!("cannot read vault {}: {e}", path.display()))?;
        let file: VaultFile =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("vault file is corrupt: {e}"))?;

        if file.version != SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported vault version {} (supported: {SCHEMA_VERSION})",
                file.version
            ));
        }

        let salt_vec = un_b64(&file.salt_b64)?;
        if salt_vec.len() != SALT_LEN {
            return Err(anyhow!("vault salt has invalid length"));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);

        Ok(VaultInfo {
            version: file.version,
            salt,
            created_at: file.created_at,
        })
    }

    /// Build a `Vault` from the stored salt and a password, without a
    /// full verifier check.
    ///
    /// **This does NOT validate the password.** Callers that need
    /// validation must call `unlock` first. Structural password checks
    /// (NUL bytes, byte length) are still enforced.
    pub async fn rebuild(path: &Path, password: &str) -> Result<Vault> {
        validate_password_for_unlock(password)?;
        let password = zeroize::Zeroizing::new(password.to_string());
        let info = Self::read_info(path).await?;
        Vault::from_password(password.as_str(), &info.salt)
    }

    pub fn default_path() -> Result<PathBuf> {
        let base = dirs_data_dir()?.join("Milo");
        if !base.is_absolute() {
            return Err(anyhow!(
                "resolved data dir is not absolute: {}",
                base.display()
            ));
        }
        Ok(base.join("vault.json"))
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Structural checks for a password that will be used to create a
/// vault. Enforces the minimum length in characters and the maximum
/// length in bytes.
fn validate_password_for_create(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(anyhow!("password must be non-empty"));
    }
    if password.contains('\0') {
        return Err(anyhow!("password contains a NUL byte"));
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(anyhow!(
            "master password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(anyhow!("master password exceeds {MAX_PASSWORD_LEN} bytes"));
    }
    Ok(())
}

/// Structural checks for a password that will be used to unlock or
/// rebuild a vault. Does not enforce the minimum length because an
/// existing vault may have been created with a shorter password.
fn validate_password_for_unlock(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(anyhow!("password must be non-empty"));
    }
    if password.contains('\0') {
        return Err(anyhow!("password contains a NUL byte"));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(anyhow!("password exceeds {MAX_PASSWORD_LEN} bytes"));
    }
    Ok(())
}

/// Build a per-process, per-call temp path next to the target file.
fn temp_path(target: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());
    name.push_str(&format!(".tmp.{}.{}.{}", std::process::id(), nanos, n));
    match target.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Writes bytes to a path with restrictive permissions on Unix.
///
/// On Unix we create the file with mode 0600 at open time so there is
/// no window where another process can read it. We then `sync_all` so
/// the bytes hit the platter before the caller renames.
async fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use tokio::io::AsyncWriteExt;

        let mut opts = tokio::fs::OpenOptions::new();
        opts.mode(0o600).create_new(true).write(true);
        let mut f = opts
            .open(path)
            .await
            .map_err(|e| anyhow!("create {}: {e}", path.display()))?;
        f.write_all(bytes)
            .await
            .map_err(|e| anyhow!("write {}: {e}", path.display()))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync {}: {e}", path.display()))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        use tokio::io::AsyncWriteExt;
        // On Windows we rely on the parent directory's ACLs. We still
        // open with `create_new` so a racing create cannot silently
        // overwrite a temp file.
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(path)
            .await
            .map_err(|e| anyhow!("create {}: {e}", path.display()))?;
        f.write_all(bytes)
            .await
            .map_err(|e| anyhow!("write {}: {e}", path.display()))?;
        f.sync_all()
            .await
            .map_err(|e| anyhow!("fsync {}: {e}", path.display()))?;
        Ok(())
    }
}

/// Publish `tmp` at `target` without overwriting an existing file.
///
/// On Unix, `link(2)` fails if `target` already exists, which gives us
/// an atomic no-overwrite publish. On non-Unix, we fall back to an
/// existence check plus rename, with a documented TOCTOU window.
async fn publish_atomically_no_overwrite(tmp: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        // hard_link fails if the target exists.
        std::fs::hard_link(tmp, target)?;
        // Remove the temp file. If this fails, the target is already
        // published; log and continue.
        let _ = std::fs::remove_file(tmp);
        Ok(())
    }

    #[cfg(not(unix))]
    {
        if target.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "target already exists",
            ));
        }
        tokio::fs::rename(tmp, target).await
    }
}

/// Best-effort fsync of a directory. Fails silently on platforms where
/// directory fsync is unsupported.
async fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let f = std::fs::File::open(&dir)?;
            f.sync_all()
        })
        .await
        .map_err(|e| anyhow!("join: {e}"))?
        .map_err(|e| anyhow!("fsync dir: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn un_b64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| anyhow!("base64: {e}"))
}

/// Constant-time byte comparison. Returns `true` if `a == b`.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

fn dirs_data_dir() -> Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.is_empty() {
                return Ok(PathBuf::from(appdata));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return Ok(PathBuf::from(home).join("Library/Application Support"));
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return Ok(PathBuf::from(home).join(".local/share"));
            }
        }
    }
    Err(anyhow!("cannot resolve data dir"))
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
    async fn create_and_unlock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        let v = VaultManager::unlock(&path, "twelve-chars-long")
            .await
            .unwrap();
        let ct = v.encrypt(b"hello").unwrap();
        assert_eq!(v.decrypt(&ct).unwrap(), b"hello");
    }

    #[tokio::test]
    async fn unlock_rejects_wrong_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        assert!(VaultManager::unlock(&path, "wrong-password-xx")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn create_rejects_short_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        assert!(VaultManager::create(&path, "short").await.is_err());
    }

    #[tokio::test]
    async fn create_rejects_nul_in_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        assert!(VaultManager::create(&path, "twelve\0chars-long")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn create_refuses_to_overwrite() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        assert!(VaultManager::create(&path, "twelve-chars-long")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn read_info_matches_unlock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        let info = VaultManager::read_info(&path).await.unwrap();
        assert_eq!(info.version, SCHEMA_VERSION);
        assert_eq!(info.salt.len(), SALT_LEN);
        assert!(info.created_at > 0);
    }

    #[tokio::test]
    async fn rebuild_matches_unlock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();

        let v1 = VaultManager::unlock(&path, "twelve-chars-long")
            .await
            .unwrap();
        let v2 = VaultManager::rebuild(&path, "twelve-chars-long")
            .await
            .unwrap();

        let ct = v1.encrypt(b"payload").unwrap();
        assert_eq!(v2.decrypt(&ct).unwrap(), b"payload");
    }

    #[tokio::test]
    async fn unlock_rejects_corrupt_json() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        tokio::fs::write(&path, b"not json").await.unwrap();
        assert!(VaultManager::unlock(&path, "twelve-chars-long")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn unlock_rejects_wrong_schema_version() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();

        let mut bytes: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        bytes["version"] = serde_json::json!(99);
        tokio::fs::write(&path, serde_json::to_vec(&bytes).unwrap())
            .await
            .unwrap();

        assert!(VaultManager::unlock(&path, "twelve-chars-long")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn unlock_rejects_short_salt() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();

        let mut bytes: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        bytes["salt_b64"] = serde_json::json!(b64(&[0u8; 4]));
        tokio::fs::write(&path, serde_json::to_vec(&bytes).unwrap())
            .await
            .unwrap();

        assert!(VaultManager::unlock(&path, "twelve-chars-long")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn exists_reflects_file_presence() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        assert!(!VaultManager::exists(&path).await);
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        assert!(VaultManager::exists(&path).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vault_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault file must be 0600, got {mode:o}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlock_rejects_broad_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();

        // Loosen the mode.
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&path, perms).unwrap();

        let r = VaultManager::unlock(&path, "twelve-chars-long").await;
        assert!(r.is_err(), "unlock must reject a 0644 vault");
        let msg = r.err().expect("expected unlock to fail").to_string();
        assert!(msg.contains("permissions"), "got: {msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_rejects_symlink_target() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("target.json");
        tokio::fs::write(&real, b"existing").await.unwrap();

        let link = dir.path().join("vault.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let r = VaultManager::create(&link, "twelve-chars-long").await;
        assert!(r.is_err(), "create must reject a symlink target");
        // The real target must be untouched.
        let bytes = tokio::fs::read(&real).await.unwrap();
        assert_eq!(bytes, b"existing");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlock_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        VaultManager::create(&real, "twelve-chars-long")
            .await
            .unwrap();

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let r = VaultManager::unlock(&link, "twelve-chars-long").await;
        assert!(r.is_err());
        let msg = r.err().expect("expected unlock to fail").to_string();
        assert!(msg.contains("symlink"), "got: {msg}");
    }

    #[tokio::test]
    async fn unlock_rejects_oversized_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let big = vec![0u8; (MAX_VAULT_BYTES + 1) as usize];
        tokio::fs::write(&path, &big).await.unwrap();
        let r = VaultManager::unlock(&path, "twelve-chars-long").await;
        assert!(r.is_err());
        let msg = r.err().expect("expected unlock to fail").to_string();
        assert!(msg.contains("exceeds"), "got: {msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_leaves_no_temp_files_behind() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_e)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1, "only the vault file should remain");
    }

    #[test]
    fn ct_eq_bytes_basic() {
        assert!(ct_eq_bytes(b"abc", b"abc"));
        assert!(!ct_eq_bytes(b"abc", b"abd"));
        assert!(!ct_eq_bytes(b"abc", b"ab"));
    }

    #[tokio::test]
    async fn unlock_rejects_oversized_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        let big = "x".repeat(MAX_PASSWORD_LEN + 100);
        assert!(VaultManager::unlock(&path, &big).await.is_err());
    }

    #[tokio::test]
    async fn rebuild_rejects_nul_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.json");
        VaultManager::create(&path, "twelve-chars-long")
            .await
            .unwrap();
        assert!(VaultManager::rebuild(&path, "twelve\0chars").await.is_err());
    }

    #[test]
    fn validate_create_password_rules() {
        assert!(validate_password_for_create("").is_err());
        assert!(validate_password_for_create("short").is_err());
        assert!(validate_password_for_create("twelve-chars").is_ok());
        assert!(validate_password_for_create("with\0nul-xx").is_err());
    }

    #[test]
    fn validate_unlock_password_rules() {
        assert!(validate_password_for_unlock("").is_err());
        assert!(validate_password_for_unlock("short").is_ok());
        assert!(validate_password_for_unlock("with\0nul-xx").is_err());
    }
}
