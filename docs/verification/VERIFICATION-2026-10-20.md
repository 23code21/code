# ============================================================================
# VERIFICATION REPORT - 20 October 2026
# ============================================================================
#
# Source state : working copy at `C:\SYSTEME\MYLO`, **no VCS** (there is no
#                `.git` anywhere above it). "Commit" cannot be named; the
#                identifying marker is the verification run below plus the
#                per-finding file:line references.
# Platform     : Windows, x86_64, `MSVC` toolchain, single `C:` volume
# Toolchain    : `rustc 1.99.0` / `cargo 1.99.0`, pinned by `rust-toolchain.toml`
#                (`channel = "1.99.0"`)
# Date         : 2026-10-20
#
# Continuation of `VERIFICATION-2026-10-19.md` (ADDENDUM 3). The environment
# freed up overnight: the `C:` volume went from 5 GB to 64 GB free and the
# concurrent `cargo`/`rustc` count fell from ~60 to ~16. That is the only
# reason the Rust half of the matrix could be run at all.
#
# ============================================================================
# 1. THE RUST COMPILE MATRIX - NOW MEASURED, NOT ASSUMED
# ============================================================================
#
#   Command : cargo +1.99.0 check -p milo-core --lib --message-format short
#   Exit    : 0
#   Command : cargo +1.99.0 check -p milo-cli --message-format short
#   Exit    : 0
#   Command : cargo +1.99.0 build -p milo-cli
#   Exit    : 0        -> target\debug\milo.exe (35.8 MB)
#
# The seven errors listed in 19.10 ADDENDUM 3 (`video.rs` x3, `MeterError` x2,
# the `Value`/`String` arm, the `redact_display(&str)`) are GONE. They were
# fixed by the session that owns those files, not by this pass.
#
# ============================================================================
# 2. THE E03/E04/E05/E06 SLICE, EXECUTED END TO END
# ============================================================================
#
# Two harnesses, both OUTSIDE the repository (no product tests were added):
#
#   A. `core-rt` - drives the REAL production path:
#      `milo_core::tools::ToolContext::execute` -> `run_transactional` ->
#      `milo_core::edit_tx`. It depends on `milo-core` as a path dependency,
#      so there is no copy of the code under test anywhere.
#      Result: 30 checks, 0 failures.
#
#   B. `milo.exe` - the REAL operator surface, run against the workspace
#      that harness A produced. Every command below was executed; the output
#      is the actual output.
#
# 2.1 THE FIVE MUTATING TOOLS, THROUGH THE DISPATCHER
#     write_file, edit_symbol, add_after_symbol, rename_identifier and
#     delete_symbol each produced exactly one transaction, and each left the
#     file with the expected content. The tool result names the transaction:
#         "  [transaction <id> - phase committed, 1 file(s)]"
#
# 2.2 A FAILING EDIT LEAVES NOTHING BEHIND
#     An edit of a symbol that does not exist fails. The file came back
#     byte-for-byte unchanged, no transaction was left open, and the failed
#     attempt is recorded rather than hidden.
#
# 2.3 A FOREIGN LEASE REFUSES THE WRITE
#     With the path leased by another holder:
#         "write_file: svc.rs is leased by intruder-holder until 1792454173
#          (fence 7)"
#     The file was not touched. The refusal names the holder and the fence.
#
# 2.4 `milo tx` - EVERY ACTION, AGAINST A REAL STORE
#     Command                                    Exit   Result
#     ------------------------------------------  ----   -----------------------
#     milo tx --workspace W status                0     7 transactions, newest
#                                                     first, with phase + label
#     milo --json tx --workspace W status         0     full structured manifest
#     milo tx --workspace W show <12-char prefix> 0    prefix resolved, diff
#                                                     shown
#     milo tx --workspace W journal <id>          0     6 records, "chain
#                                                     verified"
#     milo tx --workspace W leases --all           0     fence, TTL, holder
#     milo tx --workspace W rollback <id>         0     restored 1 file(s)
#     milo tx --workspace W recover               0     7 scanned, 0 interrupted
#     milo tx --workspace W gc --keep 1           0     6 transactions + 4 blobs
#                                                     removed, 171 B reclaimed
#     milo tx --workspace W show <unknown>        1     refused, with a pointer
#                                                     to `status`
#     milo --dry-run tx --workspace W recover     0     describes, changes
#                                                     nothing
#     milo --dry-run tx --workspace W rollback    0     describes, changes
#                                                     nothing
#
#     The rollback was verified by BYTES, not by exit code: the transaction
#     had deleted `fn beta`, the file was 30 bytes, after `milo tx rollback`
#     it was 57 bytes and `fn beta` was back in it.
#
#     The journal was verified before AND after that rollback: 6 records
#     "chain verified" before, 8 records "chain verified" after. The
#     rollback runs in a different process from the one that wrote the
#     journal, so it is the cross-process append that D-1 broke - and the
#     same operation on the same binary now keeps the chain intact.
#
# 2.5 A READ-ONLY COMMAND DOES NOT INITIALISE A WORKSPACE
#     On a directory that had never run a transaction, `status`, `leases` and
#     `show` left it COMPLETELY EMPTY - no `.milo/edit-tx` tree. The point is
#     not tidiness: the CLI documents these actions as read-only, and a
#     command that creates state contradicts its own documentation.
#
# ============================================================================
# 3. A HAZARD FOUND AND FIXED WHILE MEASURING
# ============================================================================
#
# `TransactionStore::recover()` rolled back EVERY non-terminal transaction.
# In a shared workspace that destroys the work of an agent that is editing
# RIGHT NOW - the exact thing E06 (file leases) exists to prevent.
#
# The lease is the liveness signal, so recovery now refuses to touch a
# transaction whose lease is still valid, and reports it as a skip with the
# holder's name. The holder identity is `"<pid>:<owner>"`, so the operator
# can see whether the holder is still alive, and `milo tx recover --force`
# is the explicit override for the case where it is not.
#
# Measured on a transaction that was sealed and then abandoned (a crash
# simulation; `EditTransaction` has no `Drop` impl, so dropping it strands
# it exactly as a crash would):
#
#     milo tx --workspace W status
#         4007f5a23701  prepared      1 file(s)  crash
#     milo tx --workspace W leases
#         fence 1        295s  crash.rs    24068:crasher    crasher
#     milo tx --workspace W recover                 exit 1
#         SKIPPED 4007f5a23701/crash.rs: still leased by crasher (holder
#         24068:crasher); not rolled back - a valid lease means the owner may
#         still be working on it
#         -> the file was left exactly as the crashed process left it
#     milo tx --workspace W recover --force          exit 0
#         rolled back 4007f5a23701a98d62a53ba41765190c95ae174d2228c15ee78dfc2558a876ae
#         -> the ORIGINAL bytes are back
#
# The cost of the safe default is that a crash is noticed one TTL late; the
# cost of the old behaviour was that another agent's edit vanishes. That
# trade is now explicit, documented and the operator's to make.
#
# ============================================================================
# 4. WHAT IS STILL NOT PROVEN
# ============================================================================
#
#   [ ] cargo clippy --workspace --all-targets -D warnings   not run (time)
#   [ ] the desktop shell (Tauri)                           see ADDENDUM 6
#   [ ] Linux / macOS behaviour                             single-platform host
#
# The `milo-core` and `milo-cli` compiles above are REAL and reproducible.
# The harnesses live outside the repository; they are evidence, not product.
# ============================================================================
# 5. FIVE DEFECTS THAT ONLY RUNNING COULD FIND
# ============================================================================
#
# Every one of these was invisible to the compiler. Each is in the E03/E04/
# E05/E06 slice, and each was found by driving the real surface.
#
# D-1  `Journal::open` NEVER RESTORED THE CHAIN HEAD
#      `crates/core/src/edit_tx.rs`, `Journal::open` / `Journal::absorb`
#      `absorb` verified the chain and returned the final sequence number,
#      but `open` set only `seq` and left `head` at `JOURNAL_GENESIS`.
#      Every journal that a SECOND process touched - which is every
#      `milo tx rollback`, `rebase`, `commit` and `recover` - therefore
#      appended its next record with `prev` pointing at the genesis hash.
#      The chain broke at exactly that record.
#      The break was SILENT: the append returned success, and the
#      corruption only surfaced when somebody verified the journal
#      afterwards ("journal ... is untrustworthy at record 5: previous-hash
#      link does not match").
#      FIX: `absorb` now returns the final head and `open` restores it.
#      PROOF: after the fix, a rebase + commit across two processes
#      produces a journal of 10 records that `milo tx journal` reports as
#      "chain verified".
#
# D-2  `seal` NEVER STORED THE WRITTEN BYTES
#      `crates/core/src/edit_tx.rs`, `EditTransaction::seal`
#      `seal` recorded the DIGEST of the content the writer had just
#      produced, but never put the bytes into the blob store. A rebase
#      needs the "ours" side of the three-way merge and loads it from the
#      store, so the merge could not be computed at all - the operator was
#      told "no three-way analysis could be computed; re-read the file
#      and stage the change again", which is advice that cannot work.
#      This is the same defect class `capture_base` exists to prevent
#      (name a version without keeping it), one step later in the same
#      transaction.
#      FIX: `seal` stores the bytes it read and puts their digest in the
#      manifest.
#
# D-3  THE SEMANTIC MERGE REPORTED FALSE CONFLICTS
#      `crates/core/src/edit.rs`, `segment_version`
#      The text after the LAST symbol was attached to that symbol. So
#      appending a function at the end of a file moved the trailing
#      newline from the old last symbol to the new one, and the old last
#      symbol no longer equalled its own base. The merge then reported
#      "1 symbol(s) changed differently on both sides" between two agents
#      who had never touched the same function - which is the exact case
#      the semantic merge exists to resolve.
#      Measured, not argued: the identical merge was CONFLICTING with a
#      trailing newline in the base and CLEAN (3/3) without it.
#      FIX: the trailing text belongs to the FILE, not to a symbol. It is
#      merged on its own (a disagreement about trailing whitespace is not
#      a disagreement about code) and appended at the end.
#      This is E02's canonical merge, so E05 inherits the fix.
#
# D-4  `rebase` WAS UNREACHABLE FROM THE PRODUCTION PATH
#      `crates/core/src/edit_tx.rs`, `EditTransaction::rebase`
#      The engine required the phase `Open`, and the CLI repeated the
#      rule. But the production order is adopt -> lease -> PREPARE ->
#      write -> seal, so by the time there is content to re-apply the
#      phase is already `Prepared`. The feature could only be reached by
#      a transaction that was sealed WITHOUT being prepared, which the
#      tool path never does.
#      FIX: `rebase` accepts `Open` and `Prepared`, and refuses a
#      transaction that never produced content - otherwise the merge
#      computes merge(base, base, theirs) = theirs, which silently
#      adopts the other holder's version and drops the intended change.
#      CLI: `milo tx rebase` matches, and `milo tx commit` was added as
#      the other half - a rebase merges and leaves the result staged;
#      `commit` is what puts it on disk.
#
# D-5  `commit` COULD ATTEST TO SOMEBODY ELSE'S CONTENT
#      `crates/core/src/edit_tx.rs`, `EditTransaction::commit`
#      An entry written by the external writer (the adoption bridge) was
#      skipped by the commit's base-hash re-proof, because re-proving the
#      BASE would fail by construction - the transaction had changed the
#      file itself. But nothing checked that the file still held the
#      content the transaction had sealed. If another holder took the
#      file over between the seal and the commit, the commit succeeded
#      and recorded the OTHER holder's content as this transaction's
#      result.
#      FIX: for a sealed entry the commit now verifies that the file
#      still holds the sealed digest, and refuses otherwise ("the content
#      this transaction wrote was replaced before the commit; the file
#      belongs to another holder now"). Nothing is restored - the file
#      belongs to the other holder now - and the transaction is closed as
#      FAILED so a human sees it.
#
# And one hazard fixed before it could bite (found by reading, not running):
#      `TransactionStore::recover()` rolled back EVERY non-terminal
#      transaction, including one whose lease was still valid - i.e. an
#      agent that was editing RIGHT NOW. The lease is the liveness signal,
#      so recovery now leaves a validly-leased transaction alone and
#      reports it as a skip, naming the holder. `milo tx recover --force`
#      is the operator's explicit override; the holder identity carries
#      the process id (`"<pid>:<owner>"`), so `milo tx leases` says whether
#      the holder is still alive.
#
# THE E05 FLOW, EXECUTED
#      theirs = base + an added symbol  ->  clean 3-way merge, 2 of 2
#      segments auto-merged, 0 conflicting; the merged file contains BOTH
#      our change and theirs; `milo tx commit` wrote it (+56 / -0 bytes);
#      the journal verifies.
#      theirs = base with the SAME symbol changed -> refused, naming the
#      symbol ("function alpha  base 3 / ours 3 / theirs 3 lines"), exit
#      1, the file untouched, and the transaction still `prepared` so the
#      operator can resolve it and retry.
# ============================================================================
# 6. THE DESKTOP
# ============================================================================
#
#   Command : cargo +1.99.0 check -p milo-desktop --message-format short
#   Exit    : 0
#
# The desktop shell compiles with the transaction wiring in place. It needs
# the coordinator at TWO points, and both are load-bearing:
#   `build_bundle`   - the agent starts transactionally
#   `send_message`   - this line REBUILDS the ToolContext on every send,
#                      so a coordinator attached only at startup would be
#                      overwritten before it was ever used
# Both fail closed, like the CLI: no journal, no edit.
# ============================================================================
# 7. A LINK FAILURE THAT WAS NOT A SOURCE DEFECT
# ============================================================================
#
#   Command : cargo +1.99.0 test -p milo-core --lib   (shared target dir)
#   Result  : exit 101, at LINK time:
#             "fatal error LNK1120: 553 unresolved externals"
#
# The unresolved symbols include plain `core::slice::sort::shared` and
# `core::ptr::drop_glue` - the standard library. A source defect cannot
# produce that; it is the signature of object files in the shared
# `target/` that were produced against a different metadata hash. The same
# shared directory had already produced "only metadata stub found for
# rlib dependency core" earlier in the day.
#
# The shared target directory is written by every session on this machine,
# and it is also the directory whose lock every session waits on. It is
# not a safe place to measure anything.
#
# The measurement was therefore repeated in an isolated target directory
# (`CARGO_TARGET_DIR` outside the repository), which no other session
# writes to.
# ============================================================================
