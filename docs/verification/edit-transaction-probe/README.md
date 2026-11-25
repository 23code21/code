# edit-transaction-probe — behavioural evidence for `edit_transaction.rs`

## What this is

A standalone harness that **executes the real
`crates/core/src/edit_transaction.rs`**, and — from scenario s16 on —
the real `crates/core/src/edit.rs` as well. Run 2026-10-19:
**61 passed, 0 failed** (`run-2026-10-19.log`).

It exists because `cargo check` proves a module compiles, not that it
behaves, and this module is the kind that fails silently: a transaction
that commits without journalling, a rollback whose state machine refuses
its own precondition, a guard that computes the wrong number, and a
symbol editor that deletes everything it was not asked to touch. All
four shipped past compilation and past every static gate in this
repository before the probe found them — see "What the probe caught".

## Why it is not a test suite

`milo-core` already has a test suite (`cargo test -p milo-core`, 6000+
tests). This is not a second one and it is not wired into it. It exists
because of an environment fact: on this host `milo-core` **cannot be
built**, because `libgit2-sys` and `libsqlite3-sys` are unconditional
dependencies whose C compilation fails here. `cargo check` works (it does
not link); `cargo build`/`cargo run` do not. So the crate's own tests
cannot run, and the module would otherwise have zero runtime evidence.

## What is real and what is shimmed

Stated plainly, because a probe that overstates its own reach is the
same defect as a control that only looks like one.

**Real:** `edit_transaction.rs` and `edit.rs` are the repository files,
included with `#[path]`. `content_hash`, `bounded_diff`,
`safe_truncate_string` and `is_reserved_windows_name` are copied
verbatim from the repository sources.

**Shimmed:** `resolve_workspace_path`, `checkpoint::{write_atomic,
fsync_dir, is_link_like, ensure_no_symlink_ancestor}`, and
`edit::semantic_merge`.

Two consequences worth being precise about:

* `semantic_merge` is shimmed for s4/s5, which therefore prove the
  rebase **wiring** — that it merges cleanly when the two sides touched
  different lines and refuses when they touched the same one — and not
  the symbol-level merge algorithm itself. That algorithm is pre-existing
  (E02); **s19 re-runs the conflict case through the real one.**
* `resolve_workspace_path` is shimmed, so no scenario here proves the
  path boundary. That boundary is `edit.rs`'s own and was not changed;
  it is exercised by the crate's existing tests, which cannot run on this
  host for the reason above.

## Reproducing

```powershell
# 1. Copy this directory somewhere and point the include at the repo.
#    In probe.rs, the module line is:
#      #[path = "C:/SYSTEME/MYLO/crates/core/src/edit_transaction.rs"]
#      mod edit_transaction;
# 2. From that directory:
cargo run --offline
```

Requires network-free resolution of `anyhow`, `serde`, `serde_json`,
`sha2`, `hex`, `tokio`, `tracing` — all pure Rust, no native
dependencies, which is the point.

## Scenarios

| id | what it establishes |
|---|---|
| pure | change-percentage arithmetic (identical files = 0 %, full rewrite ≥ 90 %), BOM detection, trailing-newline advisory vs blocking, CRLF→LF blocking, lease acquire/renew/reap, state-machine legality |
| s1 | an ordinary edit lands; hashes describe what is on disk |
| s2 | E07: LF payload into a CRLF file is refused **and the file is untouched** |
| s3 | a BOM the caller preserved is not treated as a violation |
| s4 | rebase wiring: two disjoint changes both survive; the hash describes the merged file; the rebase is surfaced as a warning |
| s5 | conflict wiring: overlapping changes refused, disk untouched, **no conflict markers ever reach the file** |
| s6 | E06: a live lease blocks a second transaction, which writes nothing |
| s7 | commit then rollback restores the pre-image, state is `RolledBack` |
| s8 | rollback refuses to clobber a change made after the commit, and reports `Failed` |
| s9 | crash recovery undoes a half-finished commit, exactly once |
| s10 | E08: generated code detected and warned, not refused, by default |
| s11 | duplicate staging of one path refused |
| s12 | E09: a committed edit is undoable afterwards, and undo is idempotent |
| s13 | undo refuses to clobber a later change and reports the skip |
| s14 | all-or-nothing: a stale second entry aborts before the first is renamed |
| s15 | retention is bounded: 40 commits do not grow the journal past the cap |
| s16 | **full integration through the real `Editor`**: edit, no-op reports no transaction id, rename, and an outside change is detected and reported |
| s18 | **a symbol edit does not consume its neighbours** — the regression test for defect 1 above, plus the same contract for `delete_symbol` |
| s19 | the **real** symbol-level `semantic_merge` refuses overlapping changes, leaves the file untouched, and writes no conflict markers |

s16–s19 include the repository's own `edit.rs`, so from those onward the
**real** `semantic_merge` is exercised rather than the shim, and
`EditResult::transaction_id` is checked on both the committed and the
no-op path.

## What the probe caught

Three defects that compiled cleanly and passed every static gate in this
repository:

1. **`Editor::edit_symbol` wrote the replacement as the WHOLE FILE.**
   The closure handed to `edit_at` ignored both the symbol and the
   source and returned the caller's text, which `edit_at` then took as
   the new file content. Every sibling of the edited symbol was
   deleted: editing `alpha` in a two-symbol file left only `alpha`.
   This is the primary editing tool of the product.

   It was invisible to the module's own tests because every one of them
   edited a file containing exactly one symbol. `delete_symbol` and
   `add_after_symbol` both honour `start_byte`/`end_byte`, so nothing
   else in the module exhibited it — which is what made it look like a
   deliberate whole-file replace despite the doc comment saying
   otherwise.

2. **`TransactionState::allows` had no `(Committed, RollingBack)` edge.**
   `rollback()` guarded on `state == Committed`, then called
   `transition()`, which is the enforcement point — and the table
   refused the move. Every "undo the last edit" returned
   `invalid_transition`. A guard that permits what the enforcement
   table refuses is a bug in one of the two; running it found which.

3. **`Transaction::begin` never built the journal handle.** It set
   `policy.journal_dir` and left `self.journal` as `None`, which only
   `with_policy` ever populated — and `edit.rs` opens a transaction
   with `begin` alone. So on the production path the write-ahead log
   never ran: crash recovery had nothing to reconcile and undo had
   nothing to read. Compiled, gate-clean, inert.

None is visible to a type checker. That is the argument for this
directory existing.