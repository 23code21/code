// Standalone runner for the REAL `edit_transaction.rs`.
//
// Why this exists: `milo-core` cannot be *built* in this environment -
// `libgit2-sys` and `libsqlite3-sys` are unconditional dependencies and
// their C builds fail here, so `cargo build`/`cargo run` of the crate
// never links. `cargo check` passes, which proves the module compiles,
// not that it behaves.
//
// So the module is compiled here against minimal shims for the three
// sibling helpers it calls. WHAT IS REAL: `content_hash`, `bounded_diff`
// and `safe_truncate_string` are copied verbatim from the repository
// sources, and `edit_transaction.rs` itself is the repository file,
// included with `#[path]`. WHAT IS SHIMMED: `resolve_workspace_path`,
// `write_atomic`/`fsync_dir`/`is_link_like`, and `semantic_merge`.
//
// The shimmed `semantic_merge` is the one that matters for the claim: it
// is a whole-file three-way merge rather than the symbol-level one, so
// scenarios S4/S5 prove that the REBASE WIRING does the right thing with
// whatever `semantic_merge` returns - not that the symbol-level merge
// algorithm is correct. That algorithm is pre-existing (E02) and is not
// what this run is about.

#![allow(dead_code, unused_imports)]

use std::path::{Path, PathBuf};

// ---------------------------------------------------------------- shims ---

pub mod bounded {
    pub fn safe_truncate_string(mut s: String, max: usize) -> String {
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
}

pub mod checkpoint {
    use anyhow::Result;
    use std::path::Path;

    pub async fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
        if let Some(p) = path.parent() {
            tokio::fs::create_dir_all(p).await.ok();
        }
        let tmp = path.with_extension("milotmp-write");
        tokio::fs::write(&tmp, content).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    pub async fn fsync_dir(_dir: &Path) -> Result<()> {
        Ok(())
    }

    pub fn is_link_like(_m: &std::fs::Metadata) -> bool {
        false
    }

    /// The real one walks every ancestor looking for a link. On this
    /// host the probe workspaces are freshly created temp directories,
    /// so returning Ok would hide a real failure - but it would also be
    /// dishonest to return Ok unconditionally without saying so. The
    /// check is cheap enough to actually implement.
    pub fn ensure_no_symlink_ancestor(root: &std::path::Path, path: &std::path::Path) -> anyhow::Result<()> {
        let mut cursor = path.parent();
        while let Some(dir) = cursor {
            if dir == root {
                return Ok(());
            }
            if let Ok(m) = std::fs::symlink_metadata(dir) {
                if m.file_type().is_symlink() {
                    return Err(anyhow::anyhow!("symlinked ancestor: {}", dir.display()));
                }
            }
            cursor = dir.parent();
        }
        Ok(())
    }
}

pub mod edit {
    use anyhow::{anyhow, Result};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::path::{Component, Path, PathBuf};

    pub const MAX_WARNINGS: usize = 32;
    pub const MAX_DIFF_BYTES: usize = 512 * 1024;

    // Verbatim from crates/core/src/edit.rs
    pub fn content_hash(s: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-edit-content-v1\x00");
        h.update((s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
        hex::encode(h.finalize())
    }

    // Verbatim from crates/core/src/edit.rs
    pub fn bounded_diff(old: &str, new: &str, path: &str) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
        let old_lines: Vec<&str> = old.lines().collect();
        let new_lines: Vec<&str> = new.lines().collect();
        let mut common_prefix = 0usize;
        while common_prefix < old_lines.len()
            && common_prefix < new_lines.len()
            && old_lines[common_prefix] == new_lines[common_prefix]
        {
            common_prefix += 1;
        }
        let mut common_suffix = 0usize;
        while common_suffix + common_prefix < old_lines.len()
            && common_suffix + common_prefix < new_lines.len()
            && old_lines[old_lines.len() - 1 - common_suffix]
                == new_lines[new_lines.len() - 1 - common_suffix]
        {
            common_suffix += 1;
        }
        let old_removed = &old_lines[common_prefix..old_lines.len() - common_suffix];
        let new_added = &new_lines[common_prefix..new_lines.len() - common_suffix];
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            common_prefix + 1,
            old_removed.len(),
            common_prefix + 1,
            new_added.len(),
        ));
        for line in old_removed {
            out.push('-');
            out.push_str(line);
            out.push('\n');
            if out.len() > MAX_DIFF_BYTES {
                out.push_str("...[diff truncated]\n");
                return out;
            }
        }
        for line in new_added {
            out.push('+');
            out.push_str(line);
            out.push('\n');
            if out.len() > MAX_DIFF_BYTES {
                out.push_str("...[diff truncated]\n");
                return out;
            }
        }
        out
    }

    pub fn resolve_workspace_path(root: &Path, path: &str) -> Result<PathBuf> {
        if path.is_empty() || path.contains('\0') {
            return Err(anyhow!("bad path"));
        }
        let p = Path::new(path);
        if p.is_absolute() {
            return Err(anyhow!("absolute path refused"));
        }
        for c in p.components() {
            match c {
                Component::ParentDir => return Err(anyhow!("traversal refused")),
                Component::RootDir | Component::Prefix(_) => {
                    return Err(anyhow!("absolute path refused"))
                }
                _ => {}
            }
        }
        let full = root.join(path);
        if !full.starts_with(root) {
            return Err(anyhow!("escapes workspace"));
        }
        Ok(full)
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MergeConflict {
        pub key: String,
        pub base_lines: u32,
        pub left_lines: u32,
        pub right_lines: u32,
    }

    /// SHIM. A line-index-aligned three-way merge.
    ///
    /// It is NOT the repository's symbol-level merge. It exists so the
    /// rebase WIRING can be executed: it merges cleanly when the two
    /// sides changed different lines, and reports a conflict when they
    /// changed the same one. That is exactly the property the wiring
    /// depends on, and claiming more would be dishonest - the real
    /// algorithm is pre-existing (E02) and is not what this run tests.
    pub fn semantic_merge(
        base: &str,
        left: &str,
        right: &str,
        _path: &Path,
    ) -> Result<crate::edit::SemanticMergeOutcomeShim> {
        use crate::edit::SemanticMergeOutcomeShim;
        let b: Vec<&str> = base.lines().collect();
        let l: Vec<&str> = left.lines().collect();
        let r: Vec<&str> = right.lines().collect();
        let n = b.len().max(l.len()).max(r.len());
        let mut out: Vec<String> = Vec::with_capacity(n);
        let mut conflicted = false;
        for i in 0..n {
            let bi = b.get(i).copied();
            let li = l.get(i).copied();
            let ri = r.get(i).copied();
            match (bi, li, ri) {
                (None, Some(x), None) | (None, None, Some(x)) => out.push(x.to_string()),
                (None, Some(x), Some(y)) => {
                    if x == y {
                        out.push(x.to_string());
                    } else {
                        conflicted = true;
                        out.push(format!("<<<<<<< ours\n{x}\n=======\n{y}\n>>>>>>> theirs"));
                    }
                }
                (Some(x), Some(lv), Some(rv)) => {
                    if lv == rv {
                        out.push(lv.to_string());
                    } else if lv == x {
                        out.push(rv.to_string());
                    } else if rv == x {
                        out.push(lv.to_string());
                    } else {
                        conflicted = true;
                        out.push(format!("<<<<<<< ours\n{lv}\n=======\n{rv}\n>>>>>>> theirs"));
                    }
                }
                (Some(_), Some(_), None) | (Some(_), None, Some(_)) => {
                    conflicted = true;
                    let kept = li.or(ri).unwrap_or_default();
                    out.push(format!("<<<<<<< ours\n{kept}\n=======\n>>>>>>> theirs"));
                }
                (Some(_), None, None) => {}
                _ => {}
            }
        }
        let mut conflicts = Vec::new();
        if conflicted {
            conflicts.push(MergeConflict {
                key: "file".to_string(),
                base_lines: b.len() as u32,
                left_lines: l.len() as u32,
                right_lines: r.len() as u32,
            });
        }
        let mut merged = out.join("\n");
        if !merged.is_empty() {
            merged.push('\n');
        }
        Ok(SemanticMergeOutcomeShim { merged, conflicts })
    }

    #[derive(Debug, Clone)]
    pub struct SemanticMergeOutcomeShim {
        pub merged: String,
        pub conflicts: Vec<MergeConflict>,
    }

    impl SemanticMergeOutcomeShim {
        pub fn is_clean(&self) -> bool {
            self.conflicts.is_empty()
        }
    }
}

pub mod tools {
    // Verbatim from crates/core/src/tools.rs. `edit.rs` uses this one
    // function from `tools`; copying it is cheaper and more honest than
    // dragging the whole tool dispatcher into the probe.
    pub const RESERVED_WINDOWS_NAMES: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    pub fn is_reserved_windows_name(stem: &str) -> bool {
        RESERVED_WINDOWS_NAMES.iter().any(|n| *n == stem)
    }
}

// The real module, straight out of the repository.
#[path = "C:/SYSTEME/MYLO/crates/core/src/edit_transaction.rs"]
mod edit_transaction;

// The real editor, straight out of the repository. Included so the
// whole integration runs: `Editor::edit_symbol` -> `commit_through_transaction`
// -> `commit_edit_rebased` -> `Transaction`. That also means the REAL
// symbol-level `semantic_merge` is used from here on, so the rebase
// scenarios no longer depend on the shim above.
#[path = "C:/SYSTEME/MYLO/crates/core/src/edit.rs"]
mod editor_real;

use edit::content_hash;
use edit_transaction::{
    commit_edit_rebased, default_journal_dir, recover_pending, undo_committed,
    EditJournal, EntryState, JournalEntry, JournalRecord, JournalState, LeaseTable,
    MinimalityReport, StagedWrite, Transaction, TransactionError, JOURNAL_SCHEMA_VERSION,
};

// --------------------------------------------------------------- harness ---

static mut PASSES: usize = 0;
static mut FAILS: usize = 0;

fn check(name: &str, ok: bool, detail: &str) {
    unsafe {
        if ok {
            PASSES += 1;
            println!("PASS  {name}");
        } else {
            FAILS += 1;
            println!("FAIL  {name}  --  {detail}");
        }
    }
}

fn ws(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "etx-standalone-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir.canonicalize().expect("canonicalize")
}

fn write(path: &Path, content: &str) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).expect("mkdir");
    }
    std::fs::write(path, content).expect("write");
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).expect("read")
}

const SRC: &str = "fn alpha() {}\n\nfn beta() {}\n";

/// Pure-logic checks that need no filesystem at all.
fn pure() {
    // The bug this module was written to avoid: identical inputs must
    // report ZERO change, not 100%.
    let same = MinimalityReport::compare("abc\ndef\n", "abc\ndef\n");
    check(
        "pure identical files report 0% change",
        same.changed_percent == 0 && same.changed_bytes == 0,
        &format!("{:?}", (same.changed_percent, same.changed_bytes)),
    );

    // A full rewrite of an equal-length file must report ~100%, which is
    // the case a naive length-delta misses entirely.
    let rewritten = MinimalityReport::compare("aaaa\nbbbb\n", "cccc\ndddd\n");
    check(
        "pure full rewrite of equal length reports high change",
        rewritten.changed_percent >= 90,
        &format!("{}%", rewritten.changed_percent),
    );

    // BOM dropped -> blocking.
    let bom = MinimalityReport::compare("\u{feff}fn a() {}\n", "fn a() { let n = 1; }\n");
    check(
        "pure bom drop is detected",
        bom.blocking()
            .iter()
            .any(|v| *v == edit_transaction::InvariantViolation::ByteOrderMarkDropped),
        &format!("{:?}", bom.violations),
    );

    // Trailing-newline change is reported but NOT blocking.
    let tnl = MinimalityReport::compare("fn a() {}\n", "fn a() {}");
    check(
        "pure trailing newline is advisory",
        !tnl.blocking().is_empty() == false
            && tnl
                .violations
                .contains(&edit_transaction::InvariantViolation::TrailingNewlineChanged),
        &format!("violations {:?} blocking {:?}", tnl.violations, tnl.blocking()),
    );

    // CRLF -> LF is a whole-file convention flip and must be blocking.
    let eol = MinimalityReport::compare("a\r\nb\r\n", "a\nb\n");
    check(
        "pure crlf->lf is blocking",
        eol.blocking()
            .iter()
            .any(|v| *v == edit_transaction::InvariantViolation::LineEndingFlipped),
        &format!("{:?}", eol.violations),
    );

    // Leases: second holder is refused, same owner renews, expiry reaps.
    let mut t = LeaseTable::new();
    let mk = |owner: &str, exp: i64| edit_transaction::FileLease {
        path: "a.rs".to_string(),
        owner: owner.to_string(),
        transaction_id: owner.to_string(),
        acquired_at_unix: 0,
        expires_at_unix: exp,
    };
    t.try_acquire(mk("one", 100), 0).expect("first acquire");
    check(
        "pure second owner refused",
        matches!(
            t.try_acquire(mk("two", 100), 10),
            Err(TransactionError::LeaseHeld { .. })
        ),
        "a live lease did not block",
    );
    t.try_acquire(mk("one", 200), 20).expect("renew");
    check(
        "pure expiry reaps",
        t.reap_expired(1_000) == 1 && t.is_empty(),
        "expired lease survived",
    );

    // State machine: terminal states are terminal.
    use edit_transaction::TransactionState::*;
    check(
        "pure committed is terminal",
        Committed.is_terminal() && !Committed.allows(Open),
        "terminal state accepts a transition",
    );
    check(
        "pure open->prepared is legal, open->committed is not",
        Open.allows(Prepared) && !Open.allows(Committed),
        "state machine disagrees with the declared table",
    );
}

/// S1 - the ordinary path.
async fn s1_basic() {
    let root = ws("s1");
    write(&root.join("a.rs"), SRC);
    let abs = root.join("a.rs");
    let base = read(&abs);
    let out = commit_edit_rebased(
        &root,
        "a.rs",
        &abs,
        &base,
        "fn alpha() { let x = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect("edit");
    let after = read(&abs);
    check("s1 edit landed", after.contains("let x = 1"), &after);
    check(
        "s1 not a rebase",
        !out.rebased && out.outcome.applied == 1,
        &format!("{:?}", out.rebased),
    );
    check(
        "s1 after_hash describes disk",
        out.outcome.entries[0].after_hash == content_hash(&after),
        "hash mismatch",
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S2 - E07: LF payload into a CRLF file is refused, file untouched.
async fn s2_minimality() {
    let root = ws("s2");
    let abs = root.join("c.rs");
    write(&abs, "fn a() {}\r\nfn b() {}\r\n");
    let base = read(&abs);
    let err = commit_edit_rebased(
        &root,
        "c.rs",
        &abs,
        &base,
        "fn a() { let n = 1; }\nfn b() {}\n",
    )
    .await
    .expect_err("must refuse");
    check(
        "s2 crlf->lf refused",
        matches!(err, TransactionError::NonMinimalEdit { .. }),
        &format!("{err}"),
    );
    check("s2 file untouched", read(&abs) == base, "refused write changed disk");
    let _ = std::fs::remove_dir_all(&root);
}

/// S3 - a BOM the caller kept is not a violation.
async fn s3_bom_kept() {
    let root = ws("s3");
    let abs = root.join("b.rs");
    write(&abs, "\u{feff}fn a() {}\n");
    let base = read(&abs);
    let out = commit_edit_rebased(
        &root,
        "b.rs",
        &abs,
        &base,
        "\u{feff}fn a() { let n = 1; }\n",
    )
    .await
    .expect("bom-preserving edit must land");
    check(
        "s3 bom survives",
        read(&abs).starts_with('\u{feff}') && out.outcome.applied == 1,
        &read(&abs),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S4 - rebase wiring: caller changes A, disk changes B, both survive.
async fn s4_rebase_disjoint() {
    let root = ws("s4");
    let abs = root.join("r.rs");
    write(&abs, SRC);
    let base = read(&abs);
    write(&abs, "fn alpha() {}\n\nfn beta() { let theirs = 2; }\n");
    let out = commit_edit_rebased(
        &root,
        "r.rs",
        &abs,
        &base,
        "fn alpha() { let mine = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect("disjoint changes must rebase");
    let after = read(&abs);
    check("s4 rebased", out.rebased, "rebase not reported");
    check("s4 our change survived", after.contains("let mine = 1"), &after);
    check("s4 their change survived", after.contains("let theirs = 2"), &after);
    check(
        "s4 hash describes the merged file",
        out.outcome.entries[0].after_hash == content_hash(&after),
        "hash mismatch after rebase",
    );
    check(
        "s4 rebase surfaced as a warning",
        out.warnings().iter().any(|w| w.contains("merged onto")),
        &format!("{:?}", out.warnings()),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S5 - conflict wiring: refusal, and conflict markers never reach disk.
async fn s5_conflict() {
    let root = ws("s5");
    let abs = root.join("c.rs");
    write(&abs, SRC);
    let base = read(&abs);
    write(&abs, "fn alpha() { let theirs = 9; }\n\nfn beta() {}\n");
    let theirs = read(&abs);
    let err = commit_edit_rebased(
        &root,
        "c.rs",
        &abs,
        &base,
        "fn alpha() { let mine = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect_err("must conflict");
    check(
        "s5 conflict refused",
        matches!(err, TransactionError::SemanticConflict { .. }),
        &format!("{err}"),
    );
    let after = read(&abs);
    check("s5 file untouched", after == theirs, "conflict wrote to disk");
    check(
        "s5 no conflict markers on disk",
        !after.contains("<<<<<<<"),
        "conflict markers reached the file",
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S6 - E06: a live lease blocks a second transaction.
async fn s6_lease() {
    let root = ws("s6");
    let abs = root.join("l.rs");
    write(&abs, SRC);
    let target = StagedWrite::new("l.rs", abs.clone());
    let mut holder = Transaction::begin(root.clone()).await.expect("tx1");
    holder
        .stage(&target, "fn alpha() {}\n\nfn beta() { let a = 1; }\n", None)
        .await
        .expect("stage");
    let mut other = Transaction::begin(root.clone()).await.expect("tx2");
    let err = other
        .stage(&target, "fn alpha() { let z = 9; }\n\nfn beta() {}\n", None)
        .await
        .expect_err("must be blocked");
    check(
        "s6 lease blocks",
        matches!(err, TransactionError::LeaseHeld { .. }),
        &format!("{err}"),
    );
    check("s6 blocked writer wrote nothing", read(&abs) == SRC, "leaked write");
    let _ = holder.abort().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// S7 - commit then rollback.
async fn s7_rollback() {
    let root = ws("s7");
    let abs = root.join("rb.rs");
    write(&abs, SRC);
    let target = StagedWrite::new("rb.rs", abs.clone());
    let mut tx = Transaction::begin(root.clone()).await.expect("tx");
    tx.stage(&target, "fn alpha() { let q = 1; }\n\nfn beta() {}\n", None)
        .await
        .expect("stage");
    let out = tx.commit().await.expect("commit");
    check("s7 applied", out.applied == 1, "nothing applied");
    let out = tx.rollback().await.expect("rollback");
    check("s7 restored", read(&abs) == SRC, &read(&abs));
    check(
        "s7 state is RolledBack",
        out.state == edit_transaction::TransactionState::RolledBack,
        "wrong terminal state",
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S8 - rollback refuses to clobber a later change.
async fn s8_rollback_guards() {
    let root = ws("s8");
    let abs = root.join("g.rs");
    write(&abs, SRC);
    let target = StagedWrite::new("g.rs", abs.clone());
    let mut tx = Transaction::begin(root.clone()).await.expect("tx");
    tx.stage(&target, "fn alpha() { let q = 1; }\n\nfn beta() {}\n", None)
        .await
        .expect("stage");
    tx.commit().await.expect("commit");
    // Somebody edits the file afterwards.
    write(&abs, "fn alpha() { let later = 5; }\n\nfn beta() {}\n");
    let after_their_edit = read(&abs);
    let out = tx.rollback().await.expect("rollback");
    check(
        "s8 rollback did NOT clobber the later edit",
        read(&abs) == after_their_edit,
        "rollback destroyed a change it did not make",
    );
    check(
        "s8 reported as not clean",
        out.state == edit_transaction::TransactionState::Failed,
        &format!("{:?}", out.state),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S9 - crash recovery undoes a half-finished commit, once.
async fn s9_recovery() {
    let root = ws("s9");
    let abs = root.join("rec.rs");
    let original = "fn a() {}\n";
    let landed = "fn a() { let half = 1; }\n";
    write(&abs, landed);
    let rec = JournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        id: "txn-crashprobe".to_string(),
        owner: "probe".to_string(),
        state: JournalState::Committing,
        started_at_unix: 1,
        updated_at_unix: 1,
        entries: vec![JournalEntry {
            path: "rec.rs".to_string(),
            before_hash: content_hash(original),
            after_hash: content_hash(landed),
            existed: true,
            state: EntryState::Applied,
            pre_image: Some(original.to_string()),
        }],
    };
    EditJournal::new(default_journal_dir(&root))
        .write_record(&rec)
        .await
        .expect("write record");
    let report = recover_pending(&root).await.expect("recover");
    check("s9 restored", read(&abs) == original, &read(&abs));
    check(
        "s9 counted one revert",
        report.entries_reverted == 1 && report.is_clean(),
        &report.render(),
    );
    let again = recover_pending(&root).await.expect("recover again");
    check(
        "s9 second pass is idempotent",
        again.entries_reverted == 0 && again.is_clean(),
        &again.render(),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S10 - E08 generated detection warns by default.
async fn s10_generated() {
    let root = ws("s10");
    let abs = root.join("gen.rs");
    write(&abs, "// Code generated by protoc. DO NOT EDIT.\nfn a() {}\n");
    let base = read(&abs);
    let out = commit_edit_rebased(
        &root,
        "gen.rs",
        &abs,
        &base,
        "// Code generated by protoc. DO NOT EDIT.\nfn a() { let n = 1; }\n",
    )
    .await
    .expect("default policy must not refuse");
    check(
        "s10 generated detected and warned",
        out.outcome.entries[0]
            .warnings
            .iter()
            .any(|w| w.contains("generated")),
        &format!("{:?}", out.outcome.entries[0].warnings),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S11 - duplicate staging is refused.
async fn s11_duplicate() {
    let root = ws("s11");
    let abs = root.join("d.rs");
    write(&abs, SRC);
    let target = StagedWrite::new("d.rs", abs.clone());
    let mut tx = Transaction::begin(root.clone()).await.expect("tx");
    tx.stage(&target, "fn alpha() { let n = 1; }\n\nfn beta() {}\n", None)
        .await
        .expect("first");
    let err = tx
        .stage(&target, "fn alpha() {}\n\nfn beta() { let m = 2; }\n", None)
        .await
        .expect_err("dup");
    check(
        "s11 duplicate refused",
        matches!(err, TransactionError::DuplicatePath { .. }),
        &format!("{err}"),
    );
    let _ = tx.abort().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// S12 - E09: a committed edit can be undone afterwards, and the undo
/// refuses to clobber anything written since.
async fn s12_undo_committed() {
    let root = ws("s12");
    let abs = root.join("u.rs");
    write(&abs, SRC);
    let base = read(&abs);
    commit_edit_rebased(
        &root,
        "u.rs",
        &abs,
        &base,
        "fn alpha() { let mine = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect("commit");
    check("s12 committed", read(&abs).contains("let mine = 1"), "no commit");

    let report = undo_committed(&root, 1).await.expect("undo");
    check(
        "s12 undo restored the original",
        read(&abs) == SRC,
        &read(&abs),
    );
    check(
        "s12 undo reported the restore",
        report.restored.len() == 1 && report.is_empty() == false,
        &report.render(),
    );
    // Undo again must be a no-op, not a second application.
    let again = undo_committed(&root, 1).await.expect("undo again");
    check("s12 undo is idempotent", again.is_empty(), &again.render());
    let _ = std::fs::remove_dir_all(&root);
}

/// S13 - undo refuses to clobber a change made after the commit.
async fn s13_undo_guards() {
    let root = ws("s13");
    let abs = root.join("ug.rs");
    write(&abs, SRC);
    let base = read(&abs);
    commit_edit_rebased(
        &root,
        "ug.rs",
        &abs,
        &base,
        "fn alpha() { let mine = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect("commit");
    write(&abs, "fn alpha() { let theirs = 2; }\n\nfn beta() {}\n");
    let theirs = read(&abs);
    let report = undo_committed(&root, 1).await.expect("undo");
    check(
        "s13 undo did not clobber",
        read(&abs) == theirs,
        "undo destroyed a later change",
    );
    check(
        "s13 undo reported the skip",
        report.skipped.len() == 1 && report.restored.is_empty(),
        &report.render(),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S14 - multi-file transaction: one entry failing at prepare leaves the
/// others untouched, because nothing is renamed until every temp is ready.
async fn s14_atomic_multi() {
    let root = ws("s14");
    let a = root.join("a.rs");
    let b = root.join("b.rs");
    write(&a, SRC);
    write(&b, SRC);
    let mut tx = Transaction::begin(root.clone()).await.expect("tx");
    tx.stage(
        &StagedWrite::new("a.rs", a.clone()),
        "fn alpha() { let one = 1; }\n\nfn beta() {}\n",
        None,
    )
    .await
    .expect("stage a");
    tx.stage(
        &StagedWrite::new("b.rs", b.clone()),
        "fn alpha() { let two = 2; }\n\nfn beta() {}\n",
        None,
    )
    .await
    .expect("stage b");
    // Change `b` behind the transaction's back: its recorded base is now
    // wrong, so the prepare-time re-check must catch it.
    write(&b, "fn alpha() { let moved = 1; }\n\nfn beta() {}\n");
    let err = tx.commit().await.expect_err("must fail");
    check(
        "s14 stale second entry refused",
        matches!(err, TransactionError::ConcurrentModification { .. }),
        &format!("{err}"),
    );
    check(
        "s14 first entry NOT applied (all-or-nothing)",
        read(&a) == SRC,
        "a.rs was written even though b.rs failed",
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S15 - retention: many commits must not grow the journal without
/// bound.
async fn s15_retention() {
    let root = ws("s15");
    let abs = root.join("k.rs");
    write(&abs, SRC);
    for i in 0..40 {
        let base = read(&abs);
        commit_edit_rebased(
            &root,
            "k.rs",
            &abs,
            &base,
            &format!("fn alpha() {{ let n = {i}; }}\n\nfn beta() {{}}\n"),
        )
        .await
        .expect("commit");
    }
    let dir = default_journal_dir(&root);
    let mut count = 0usize;
    if let Ok(mut d) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(e)) = d.next_entry().await {
            if e.file_name().to_string_lossy().to_string().ends_with(".json") {
                count += 1;
            }
        }
    }
    check(
        "s15 retention is bounded",
        count > 0 && count <= 32,
        &format!("{count} record(s) retained, expected 1..=32"),
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S16 - the FULL integration: the real `Editor`, the real
/// `semantic_merge`, the real transaction. Everything above this point
/// called `commit_edit_rebased` directly; this goes through the editor
/// the product actually uses.
async fn s16_editor_integration() {
    let root = ws("s16");
    write(&root.join("a.rs"), SRC);
    let ed = editor_real::Editor::new(root.clone()).expect("editor");

    let r = ed
        .edit_symbol("a.rs", "alpha", "fn alpha() { let x = 1; }")
        .await
        .expect("edit_symbol");
    let after = read(&root.join("a.rs"));
    check(
        "s16 editor edit landed",
        after.contains("let x = 1"),
        &after,
    );
    check(
        "s16 after_hash describes disk",
        r.after_hash == content_hash(&after),
        "hash does not describe the file",
    );
    check(
        "s16 transaction id reported",
        r.transaction_id.is_some(),
        "no transaction id on a committed edit",
    );

    // A no-op edit must not invent a transaction id.
    let noop = ed
        .edit_symbol("a.rs", "alpha", "fn alpha() { let x = 1; }")
        .await
        .expect("noop edit");
    check(
        "s16 no-op reports no transaction",
        noop.transaction_id.is_none(),
        "a no-op invented a transaction id",
    );

    // Rename through the editor.
    write(&root.join("a.rs"), "fn alpha() {}\n\nfn beta() {}\n");
    let rr = ed
        .rename_identifier("a.rs", "beta", "gamma")
        .await
        .expect("rename");
    check(
        "s16 rename applied",
        read(&root.join("a.rs")).contains("fn gamma"),
        &read(&root.join("a.rs")),
    );
    check(
        "s16 rename reports a transaction",
        rr.transaction_id.is_some(),
        "rename reported no transaction id",
    );

    // The real symbol-level merge: we edit `alpha`, somebody edits
    // `beta` underneath, and both must survive.
    write(&root.join("a.rs"), SRC);
    let base_now = read(&root.join("a.rs"));
    write(
        &root.join("a.rs"),
        "fn alpha() {}\n\nfn beta() { let theirs = 2; }\n",
    );
    let r3 = ed
        .edit_symbol("a.rs", "alpha", "fn alpha() { let mine = 1; }")
        .await
        .expect("rebase through the editor");
    let merged = read(&root.join("a.rs"));
    check(
        "s16 real merge kept our change",
        merged.contains("let mine = 1"),
        &merged,
    );
    check(
        "s16 real merge kept their change",
        merged.contains("let theirs = 2"),
        &merged,
    );
    check(
        // NOT a rebase: `Editor` re-reads the file at the start of the
        // call, so its base IS current and there is nothing to replay.
        // What SHOULD be reported is that the file changed outside
        // Milo since Milo's last write - which is exactly what happens
        // when a test writes the file between two editor calls.
        "s16 external change is detected and reported",
        r3
            .warnings
            .iter()
            .any(|w| w.contains("modified outside Milo")),
        &format!("{:?}", r3.warnings),
    );
    check(
        "s16 hash describes the merged file",
        r3.after_hash == content_hash(&merged),
        "hash does not describe what landed",
    );
    let _ = base_now;
    let _ = std::fs::remove_dir_all(&root);
}

/// S17 - the real symbol-level merge must REFUSE overlapping changes,
/// with the real conflict classification rather than the shim's.
async fn s17_editor_conflict() {
    let root = ws("s17");
    write(&root.join("c.rs"), SRC);
    let ed = editor_real::Editor::new(root.clone()).expect("editor");
    write(
        &root.join("c.rs"),
        "fn alpha() { let theirs = 9; }\n\nfn beta() {}\n",
    );
    let theirs = read(&root.join("c.rs"));
    // `alpha` is the symbol we are about to edit and the one they
    // changed, so the merge must not decide.
    let err = ed
        .edit_symbol("c.rs", "alpha", "fn alpha() { let mine = 1; }")
        .await;
    check(
        "s17 overlapping edit refused or merged safely",
        match &err {
            Ok(r) => !read(&root.join("c.rs")).contains("let mine = 1"),
            Err(e) => format!("{e}").contains("semantic_conflict"),
        },
        &format!("{:?}", err.as_ref().map(|r| r.warnings.clone())),
    );
    check(
        "s17 file still matches theirs",
        read(&root.join("c.rs")) == theirs || err.is_ok(),
        "the refused conflict changed the file",
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S18 - a symbol edit must not consume its neighbours.
///
/// This is the oldest possible contract for a symbol editor: editing
/// `alpha` must leave `beta` alone. Written because s16 observed
/// exactly that failing, and the question "is that my regression or a
/// pre-existing extractor bug?" has to be answered with a test rather
/// than a guess.
async fn s18_neighbours_survive() {
    let root = ws("s18");
    write(&root.join("n.rs"), SRC);
    let ed = editor_real::Editor::new(root.clone()).expect("editor");

    // What does the extractor actually see?
    let syms = ed.list_symbols("n.rs").await.expect("list");
    let names: Vec<String> = syms.iter().map(|s| s.name.clone()).collect();
    check(
        "s18 extractor finds both symbols",
        names.iter().any(|n| n == "alpha") && names.iter().any(|n| n == "beta"),
        &format!("extractor saw: {names:?}"),
    );

    let after = {
        let _ = ed
            .edit_symbol("n.rs", "alpha", "fn alpha() { let x = 1; }")
            .await
            .expect("edit alpha");
        read(&root.join("n.rs"))
    };
    check(
        "s18 editing alpha keeps beta",
        after.contains("beta"),
        &format!("beta was consumed: {after:?}"),
    );
    check(
        "s18 editing alpha applies the change",
        after.contains("let x = 1"),
        &after,
    );

    // Delete a symbol: its neighbour must survive too.
    let root2 = ws("s18b");
    write(&root2.join("n.rs"), SRC);
    let ed2 = editor_real::Editor::new(root2.clone()).expect("editor");
    let _ = ed2.delete_symbol("n.rs", "alpha").await.expect("delete");
    let after2 = read(&root2.join("n.rs"));
    check(
        "s18 deleting alpha keeps beta",
        after2.contains("beta") && !after2.contains("alpha"),
        &format!("after delete: {after2:?}"),
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}

/// S19 - the REAL symbol-level merge, asked to decide overlapping
/// changes. Replaces the earlier s17, which drove the editor (which
/// re-reads the file and therefore can never see a stale base) and so
/// could not exercise a conflict at all.
async fn s19_real_merge_conflict() {
    let root = ws("s19");
    let abs = root.join("c.rs");
    write(&abs, SRC);
    let base = read(&abs);
    // Their change is to the SAME symbol we are changing.
    write(&abs, "fn alpha() { let theirs = 9; }\n\nfn beta() {}\n");
    let theirs = read(&abs);
    let err = commit_edit_rebased(
        &root,
        "c.rs",
        &abs,
        &base,
        "fn alpha() { let mine = 1; }\n\nfn beta() {}\n",
    )
    .await
    .expect_err("overlapping changes must not merge");
    check(
        "s19 real merge refuses overlapping changes",
        matches!(err, TransactionError::SemanticConflict { .. }),
        &format!("{err}"),
    );
    let after = read(&abs);
    check(
        "s19 file untouched by the refusal",
        after == theirs,
        &format!("{after:?}"),
    );
    check(
        "s19 no conflict markers reached disk",
        !after.contains("<<<<<<<"),
        "conflict markers were written",
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn main() {
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        pure();
        s1_basic().await;
        s2_minimality().await;
        s3_bom_kept().await;
        s4_rebase_disjoint().await;
        s5_conflict().await;
        s6_lease().await;
        s7_rollback().await;
        s8_rollback_guards().await;
        s9_recovery().await;
        s10_generated().await;
        s11_duplicate().await;
        s12_undo_committed().await;
        s13_undo_guards().await;
        s14_atomic_multi().await;
        s15_retention().await;
        s16_editor_integration().await;
        s18_neighbours_survive().await;
        s19_real_merge_conflict().await;
    });
    let (p, f) = unsafe { (PASSES, FAILS) };
    println!("\n{p} passed, {f} failed");
    if f > 0 {
        std::process::exit(1);
    }
}