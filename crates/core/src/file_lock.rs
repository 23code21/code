// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// FILE LOCK — a cross-process lock for read-modify-write cycles
// ============================================================================
//
// WHY THIS EXISTS
//
// The ledger and the evidence bundle are read, changed and written back:
// load the file, change it, save it. Inside one process, a mutex makes
// that atomic. Across processes it does not: two `milo` runs - or a
// `milo` run and the desktop app, which share one ledger - can both
// load the same state, both change it, and the second save erases the
// first one's change.
//
// That is not a theoretical race. It was MEASURED, with two metered
// runs started at the same time against one ledger:
//
//   run1: credits: settlement failed: credit ledger: invalid amount:
//         run 'cli-16680-...' holds no reservation
//
// Run one's hold was gone: run two's save had overwritten the ledger
// state that held it. Run one had consumed tokens and produced NO
// charge record at all. A money record lost to a race is exactly what
// this subsystem exists to prevent, so the race is fixed here rather
// than documented away.
//
// THE MECHANISM
//
// A lock FILE, created exclusively (`create_new`), held for the length
// of the critical section and removed on drop. It is portable, it needs
// no dependency, and it works at this crate's MSRV - `File::lock()`
// arrived in Rust 1.89, and this crate supports 1.75.
//
// A crashed holder leaves the file behind, so a lock older than
// `stale_after` is treated as abandoned and broken. The critical
// sections here are milliseconds, and the timeout is generous, so a
// live holder is never mistaken for an abandoned one.
//
// This is a lock, not a lease manager: it does not do fairness, it does
// not do priority, and it does not survive a machine that loses power
// mid-write (the atomic write does that part).

use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How long a lock file may sit before it is considered abandoned.
///
/// Far longer than any critical section here (milliseconds), so a live
/// holder is never mistaken for a dead one.
pub const DEFAULT_STALE_AFTER: Duration = Duration::from_secs(120);

/// How long to wait for the lock before giving up.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// How often to look again while waiting.
const POLL: Duration = Duration::from_millis(40);

/// An exclusive lock on a shared file, held until it is dropped.
#[derive(Debug)]
pub struct FileLock {
    path: PathBuf,
    /// Whether this instance created the lock file. Only the creator
    /// removes it: a process that BROKE an abandoned lock must not then
    /// remove the new holder's file.
    owner: bool,
}

impl FileLock {
    /// Take the lock at `path`, waiting for it if necessary.
    pub async fn acquire(path: &Path) -> Result<Self> {
        Self::acquire_with(path, DEFAULT_STALE_AFTER, DEFAULT_TIMEOUT).await
    }

    /// Take the lock at `path`, with the stale and timeout bounds given.
    pub async fn acquire_with(
        path: &Path,
        stale_after: Duration,
        timeout: Duration,
    ) -> Result<Self> {
        if let Some(parent) = path.parent() {
            // The directory may not exist yet: the lock is taken before
            // the first file in it is written.
            tokio::fs::create_dir_all(parent).await.ok();
        }

        let deadline = Instant::now() + timeout;
        loop {
            match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .await
            {
                Ok(mut file) => {
                    use tokio::io::AsyncWriteExt;
                    // Say who holds it, for a human reading the folder.
                    let note = format!("pid {} at {}\n", std::process::id(), now_unix());
                    let _ = file.write_all(note.as_bytes()).await;
                    let _ = file.sync_all().await;
                    return Ok(Self {
                        path: path.to_path_buf(),
                        owner: true,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Abandoned? A holder that died leaves the file
                    // behind, and without this the ledger would be
                    // locked forever by a crash.
                    if is_abandoned(path, stale_after).await {
                        let _ = tokio::fs::remove_file(path).await;
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(anyhow!(
                            "timed out after {timeout:?} waiting for the lock at {}",
                            path.display()
                        ));
                    }
                    tokio::time::sleep(POLL).await;
                }
                Err(e) => {
                    return Err(anyhow!(
                        "cannot create the lock file {}: {e}",
                        path.display()
                    ))
                }
            }
        }
    }

    /// The lock file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if self.owner {
            // Best effort: if this fails, the lock is broken as
            // abandoned after `stale_after`, which is the same outcome
            // a crash would produce.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Whether the lock file has been sitting there long enough to be
/// considered abandoned.
async fn is_abandoned(path: &Path, stale_after: Duration) -> bool {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        // It vanished between the open attempt and now: the holder
        // released it. Try again immediately.
        return true;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age > stale_after)
        .unwrap_or(false)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// The lock file that guards the shared state in `dir`.
///
/// The name starts with a dot so it does not look like data, and it
/// lives NEXT TO the data it guards - a lock in one directory cannot
/// guard a file in another.
pub fn lock_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!(".{name}.lock"))
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[tokio::test]
    async fn a_lock_is_exclusive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = lock_path(dir.path(), "thing");

        let first = FileLock::acquire(&path).await.expect("first lock");
        assert!(path.exists(), "the lock file must exist while it is held");

        // A second attempt must WAIT, not succeed. With a short
        // timeout it gives up rather than hanging the test.
        let err = FileLock::acquire_with(&path, DEFAULT_STALE_AFTER, Duration::from_millis(300))
            .await
            .expect_err("the lock is held");
        assert!(err.to_string().contains("timed out"), "{err}");

        drop(first);
        assert!(!path.exists(), "the lock file must be gone after the drop");

        // And now it can be taken again.
        let again = FileLock::acquire(&path).await.expect("second lock");
        drop(again);
    }

    #[tokio::test]
    async fn an_abandoned_lock_is_broken_not_waited_on_forever() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = lock_path(dir.path(), "thing");
        // A lock file left behind by a process that died.
        std::fs::write(&path, b"pid 12345 at 0\n").expect("write");

        // Fresh: not yet abandoned, so this must time out rather than
        // steal it.
        let err = FileLock::acquire_with(&path, DEFAULT_STALE_AFTER, Duration::from_millis(300))
            .await
            .expect_err("a fresh lock must not be stolen");
        assert!(err.to_string().contains("timed out"), "{err}");

        // Abandoned: now it is broken, and the lock is taken.
        let taken = FileLock::acquire_with(&path, Duration::from_millis(0), Duration::from_secs(5))
            .await
            .expect("an abandoned lock is broken");
        drop(taken);
    }

    #[tokio::test]
    async fn the_lock_directory_is_created_if_it_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("not").join("there").join("yet");
        let path = lock_path(&sub, "thing");
        let lock = FileLock::acquire(&path).await.expect("the lock");
        assert!(path.exists());
        drop(lock);
    }
}
