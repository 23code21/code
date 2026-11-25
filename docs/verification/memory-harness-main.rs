// Standalone execution harness for the CORE memory store.
//
// `/memory` is the desktop's view over `milo_core::memory`. That module
// is the only place a note is written, persisted and read back, so this
// harness runs THAT module: it writes a note into a temp directory,
// reloads the store from that directory, and compares what comes back.
//
// The cargo build lock belongs to another session, so the core sources
// are compiled directly with `rustc` against the rlibs that already
// exist in `target-verify\debug\deps`. No function of the store is
// retyped here.
//
// WHAT IS REAL IN THIS HARNESS
//   * `crates/core/src/memory.rs`     — verbatim. The store, the
//     persistence, the atomic write, the content hash.
//   * `crates/core/src/checkpoint.rs` — verbatim. The store refuses to
//     load from, or to write through, a link-like path, and that refusal
//     is the real `is_link_like` and not a copy of it.
//
// WHAT IS STUBBED, AND WHY IT IS NEVER REACHED
//   * `execution_ticket::TicketConsumer` — the store's authorize hook.
//     No consumer is attached in this harness, so `authorize` is never
//     called; only the SHAPE is needed for the module to compile.
//   * `tools::safe_join` — one call, in a private helper of
//     `checkpoint.rs` that the memory path never reaches. The real
//     implementation is a sixty-line boundary check; copying it here
//     would be a second truth that can drift, so this stub REFUSES
//     everything (the fail-closed direction) and the memory path never
//     notices.
//
// WHAT IS NOT PROVEN HERE
//   * The desktop's `/memory` arm and the browser surface. This harness
//     proves the storage half: what the core writes, what it reloads,
//     and what it refuses.
//
// COMPILE
//   rustc --edition 2021 docs/verification/memory-harness-main.rs \
//     --extern anyhow=target-verify/debug/deps/libanyhow-<hash>.rlib \
//     --extern serde=target-verify/debug/deps/libserde-<hash>.rlib \
//     --extern serde_json=target-verify/debug/deps/libserde_json-<hash>.rlib \
//     --extern sha2=target-verify/debug/deps/libsha2-<hash>.rlib \
//     --extern tokio=target-verify/debug/deps/libtokio-<hash>.rlib \
//     --extern tracing=target-verify/debug/deps/libtracing-<hash>.rlib \
//     --extern hex=target-verify/debug/deps/libhex-<hash>.rlib \
//     --extern tempfile=target-verify/debug/deps/libtempfile-<hash>.rlib \
//     -L dependency=target-verify/debug/deps \
//     -o %TEMP%\opencode\memory_harness.exe
//
// RUN
//   %TEMP%\opencode\memory_harness.exe
//
// `docs/verification/build-memory-harness.js` runs exactly that, so the
// commands above never have to be typed by hand.

#![allow(dead_code)]

mod execution_ticket {
    use anyhow::Result;

    /// The shape of the action the store asks the ticket consumer to
    /// authorize. The harness attaches no consumer, so this enum is only
    /// ever constructed, never matched.
    #[derive(Debug, Clone)]
    pub enum RequestedAction {
        RunCommand { cmd: String, args: Vec<String> },
        SymbolQuery { query: String },
    }

    /// In the real crate this is a struct with a ledger behind it. The
    /// harness never attaches a consumer, so the shape of `authorize` is
    /// all the compiler needs; the method is never reached.
    ///
    /// `Debug` is derived because the store derives it, and a store that
    /// cannot be printed cannot be reported on.
    #[derive(Debug)]
    pub struct TicketConsumer;

    impl TicketConsumer {
        pub async fn authorize(&self, _action: &RequestedAction) -> Result<()> {
            Ok(())
        }
    }
}

mod tools {
    use anyhow::{anyhow, Result};
    use std::path::{Path, PathBuf};

    /// `checkpoint.rs` calls `tools::safe_join` in exactly one place, a
    /// private helper the memory path never reaches. The real
    /// implementation is the workspace boundary check; it is NOT copied
    /// here, because a copy is a second truth that can drift from the
    /// original without anybody noticing. This stub refuses everything,
    /// which is the fail-closed direction: a caller that reached it
    /// would get an error instead of a path.
    pub fn safe_join(_root: &Path, _rel: &str) -> Result<PathBuf> {
        Err(anyhow!("tools::safe_join is not available in this harness"))
    }
}

#[path = "../../crates/core/src/checkpoint.rs"]
mod checkpoint;

#[path = "../../crates/core/src/memory.rs"]
mod memory;

use memory::{Memory, MemoryConfig, MemoryScope, MissionGuard};

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run())
}

async fn run() -> anyhow::Result<()> {
    // ------------------------------------------------------------------
    // 1. The round trip: write a note, persist it into a temp directory,
    //    reload the store from that directory, and compare.
    //
    //    The counts come from the store itself, never from a number typed
    //    here: the number of entries that went in is compared with the
    //    number that came back, and the content hash of the live store is
    //    compared with the content hash of the reloaded one.
    // ------------------------------------------------------------------
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let config = MemoryConfig::default().with_persistence(&root);
    let store = Memory::new(config.clone())?;
    let guard = MissionGuard::new("harness-mission")?;

    let scope = MemoryScope::Project {
        id: "harness-workspace".into(),
    };
    let key = "note-key";
    let value = "note-value";

    store
        .put(Some(&guard), scope.clone(), key, value, vec!["harness".to_string()])
        .await?;

    // The store's own file, at the store's own root.
    let file = root.join("memory.json");
    assert!(
        file.is_file(),
        "the store must have written its file: {}",
        file.display()
    );

    let written = store.all_entries().await;
    let original = written
        .iter()
        .find(|e| e.key == key)
        .expect("the store holds the note it was given")
        .clone();
    let written_hash = store.content_hash().await;

    let reloaded = Memory::load(config.clone())
        .await?
        .expect("the store reloads from its own directory");
    let read_back = reloaded.all_entries().await;

    assert_eq!(
        written.len(),
        read_back.len(),
        "the reload must hold the same number of entries"
    );
    assert_eq!(
        written_hash,
        reloaded.content_hash().await,
        "the content hash must survive the round trip"
    );

    let entry = reloaded
        .get(Some(&guard), &scope, key)
        .await?
        .expect("the note is there after the reload");
    assert_eq!(entry.key, key, "the key must survive the round trip");
    assert_eq!(entry.value, value, "the value must survive the round trip");
    assert_eq!(
        entry.scope.label(),
        scope.label(),
        "the scope must survive the round trip"
    );
    assert_eq!(
        entry.tags,
        vec!["harness".to_string()],
        "the tags must survive the round trip"
    );
    assert_eq!(
        entry.mission_hash,
        guard.hash(),
        "the mission binding must survive the round trip"
    );
    // The write time and the expiry are part of the note: the store
    // computes a session note's lifetime from the moment it was written,
    // so a note that comes back with another timestamp is a note whose
    // expiry the store would compute differently.
    assert_eq!(
        entry.written_at_unix, original.written_at_unix,
        "the write time must survive the round trip"
    );
    assert_eq!(
        entry.ttl_secs, original.ttl_secs,
        "the expiry must survive the round trip"
    );

    // ------------------------------------------------------------------
    // 2. The scopes survive the reload.
    //
    //    The desktop opens the store fresh for every command and derives
    //    the project scope from the workspace it was called for. A reload
    //    that merged the scopes would hand one workspace the notes of
    //    every other workspace, so each scope must come back holding
    //    exactly the keys that were written into it — and the expectation
    //    is the list the test wrote, not a number.
    // ------------------------------------------------------------------
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let config = MemoryConfig::default().with_persistence(&root);
    let store = Memory::new(config.clone())?;

    let mine = MemoryScope::Project {
        id: "workspace-one".into(),
    };
    let theirs = MemoryScope::Project {
        id: "workspace-two".into(),
    };
    let written_keys: Vec<(MemoryScope, &str)> = vec![
        (mine.clone(), "mine"),
        (theirs.clone(), "theirs"),
        (MemoryScope::User, "global"),
    ];
    for (scope, key) in &written_keys {
        store
            .put(Some(&guard), scope.clone(), *key, "a value", vec![])
            .await?;
    }

    let reloaded = Memory::load(config)
        .await?
        .expect("the store reloads from its own directory");
    for (scope, key) in &written_keys {
        let got = reloaded.entries_in_scope(scope).await;
        let got_keys: Vec<&str> = got.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(
            got_keys,
            vec![*key],
            "the scope {} must hold exactly its own note",
            scope.label()
        );
    }

    // ------------------------------------------------------------------
    // 3. The refusal: the storage is not reachable.
    //
    //    A FILE where the store's directory should be: the root cannot
    //    be created, so the write cannot land. The store must say so
    //    instead of pretending the note was saved — a memory that
    //    reports a write it could not perform is worse than no memory,
    //    because the user believes the note is there.
    // ------------------------------------------------------------------
    let dir = tempfile::tempdir()?;
    let blocker = dir.path().join("not-a-directory");
    std::fs::write(&blocker, b"this is a file, not a directory")?;
    let unreachable = MemoryConfig::default().with_persistence(blocker.join("store"));
    let store = Memory::new(unreachable)?;
    let refused = store
        .put(Some(&guard), MemoryScope::User, "k", "v", vec![])
        .await
        .expect_err("the store must refuse to write into an unreachable root");
    let text = format!("{refused:#}");
    assert!(
        text.contains("not-a-directory"),
        "the refusal must name the path it could not use: {text}"
    );

    // ------------------------------------------------------------------
    // 4. The refusal: the store is not available for this mission.
    //
    //    A store bound to one mission answers for that mission only.
    //    Another mission's guard is not a near miss, it is a different
    //    caller, and the store must refuse it rather than serve it.
    // ------------------------------------------------------------------
    let bound = Memory::new(MemoryConfig::default())?
        .with_bound_mission("mission-one")?;
    let other = MissionGuard::new("mission-two")?;
    let refused = bound
        .put(Some(&other), MemoryScope::User, "k", "v", vec![])
        .await
        .expect_err("a store bound to another mission must refuse the write");
    let text = format!("{refused:#}");
    assert!(
        text.contains("mission"),
        "the refusal must say which mission the store belongs to: {text}"
    );

    // ------------------------------------------------------------------
    // 5. The refusal: a store that cannot be verified is not loaded.
    //
    //    The persisted file carries a content hash over its entries. A
    //    file whose bytes were changed under it — by a partial write, by
    //    another process, by a disk that lied — must be refused, not
    //    loaded. The tamper below keeps the JSON valid and keeps the
    //    length the same, so only the HASH can catch it.
    // ------------------------------------------------------------------
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let config = MemoryConfig::default().with_persistence(&root);
    let store = Memory::new(config.clone())?;
    store
        .put(
            Some(&guard),
            MemoryScope::User,
            "k",
            "the-original-value",
            vec![],
        )
        .await?;
    let file = root.join("memory.json");
    let original = std::fs::read_to_string(&file)?;
    let tampered = original.replace("the-original-value", "the-tampered-value");
    assert_ne!(
        original, tampered,
        "the tamper must change the file, otherwise the check proves nothing"
    );
    std::fs::write(&file, &tampered)?;
    let refused = Memory::load(config)
        .await
        .expect_err("the store must refuse a file it cannot verify");
    let text = format!("{refused:#}");
    assert!(
        text.contains("content hash"),
        "the refusal must say what did not match: {text}"
    );

    println!("memory-harness: all assertions passed");
    Ok(())
}
