# Audit findings — working-tree state 19.10.2026

Source identity: **not a git repository** (`git rev-parse HEAD` → `fatal: not a git
repository`). There is no commit id to record. This file plus the timestamps below
are the only available provenance.

| Item | Value |
|---|---|
| Platform | win32, `C:\SYSTEME\MYLO` |
| Toolchain | `cargo 1.99.0 (5f94df478 2026-08-27)`, `rustc 1.99.0 (b940084d7 2026-09-28)` |
| Audit window | 19.10.2026 ~10:27–11:05 local |
| Compiled evidence | **none** — see "Environment blockers" |

## Environment blockers (must be resolved before any result is trustworthy)

| # | Blocker | Evidence |
|---|---|---|
| B-1 | **Disk 100 % full — 0 bytes free.** No compilation can complete. | `Get-PSDrive C` → `Used 475.8 GB / Free 0 GB`. A `cargo check` into a fresh `CARGO_TARGET_DIR` died with `Es steht nicht genügend Speicherplatz auf dem Datenträger zur Verfügung` (ENOSPC). |
| B-2 | **Cargo lock storm.** ~80 concurrent `cargo`/`rustc` processes from other sessions share one `target/`. | `Get-Process cargo,rustc` → 80. My first `cargo check` printed `Blocking waiting for file lock on package cache` / `on build directory` and exited `-1` before compiling anything. |
| B-3 | **The tree is being edited by another session while it is audited.** | `sandbox/windows.rs` 10:48:52, `credit_evidence.rs` 10:48:57, `video_studio/mod.rs` 10:50:16, `edit.rs` 10:47:49, `milo_studio/engine.rs` 10:47:31. |

Consequence at first writing: **no statement in this file was `PROVEN`.** That has
since changed for the items in "Verified checks" below, which were re-run once disk
and lock pressure allowed a full `--all-features` build to finish (see V-5/V-6).
Everything not listed there is still `IMPLEMENTED` or an open finding.

### B-4 — Observed evidence of concurrent modification, recorded

Three independent confirmations during this audit, kept because they bound how much
any result here can be trusted:

1. **A refactor of `tools.rs` broke and then repaired itself underneath one build.**
   One `cargo check` reported 37 errors — `no ToolCall in tools`, `no safe_join in
   tools`, `no ToolResult in tools` — cascading into `agent.rs`, `parallel.rs`,
   `orchestrator.rs`, `escape_suite.rs`, `cache.rs` and a dozen others. The next
   inspection found `tools.rs` with mtime **reverted to 10:19:39**, and all four
   symbols present and `pub` (`ToolCall` :168, `ToolResult` :569, `safe_join` :1536,
   `is_destructive` :1675). Nobody had to fix 37 errors in seven files: one file was
   briefly broken. **Any error list from this tree must be re-run before it is
   believed.**
2. **`edit.rs` compile errors were fixed by someone else** between my build and my
   reading of the file.
3. **`capabilities.rs`: my `is_reapi_host` fix was independently refactored** into a
   shared `matches_label()` helper and generalized to three other providers, keeping
   the same semantics. Logged as a *merge*, not a conflict — two sessions converged
   on the same rule.

The practical rule this imposes: **only errors reproduced twice, in files no one
else is currently touching, are worth fixing here.** Everything else is somebody
else's in-flight work, and "fixing" it means clobbering it.

---

## Baseline correction — the README's isolation claim is stale

`README.md` (lines 11–42) states that `sandbox::apply` has no production caller.
**That is no longer true.** Verified against current source:

- `crates/core/src/isolation.rs:1500` calls `sandbox::apply(&cfg)`.
- `crates/cli/src/lib.rs:944` — `enforcer.enforce_once(&request)`.
- `apps/desktop/src-tauri/src/main.rs:1448` — same.
- `crates/core/tests/isolation_contract.rs` exercises it.

So the OS-sandbox leg **is** wired for CLI and desktop. `microvm_firecracker.rs`
still has zero call sites (confirmed separately). The README paragraph is a
documentation defect, not a code defect — but it misdirects auditors and should be
rewritten once the fixes below are verified.

---

## F-001 — Ambient host environment leaked to workspace-declared MCP binaries

**Status: `PROVEN` — fix implemented, compiled with `--all-features`, tests executed and passing.**

Verified 19.10.2026. `cargo check -p milo-core --all-targets --all-features --locked`
→ **exit 0**. Test binary `target-audit/debug/deps/milo_core-ac8a7f78765c9f8a.exe`:
`mcp::tests::` → **30 passed, 0 failed** (exit 0), including the four tests below.

| | |
|---|---|
| File / fn | `crates/core/src/mcp.rs` → `McpSession::spawn` |
| Root cause | The spawn path *subtracted* a blocklist (`DANGEROUS_ENV`, 12 entries) from the **inherited** environment instead of clearing it. Every host variable not on that list passed through in full. |
| Attack | `.mcp.json` / `.milo/mcp.json` live **inside the workspace** (`McpConfig::load`, `mcp.rs:224`). A hostile checkout declares `{"servers":{"x":{"command":"..."}}}`. Opening that workspace executes that binary with `MILO_DEEPSEEK_KEY` and every other ambient credential in its environment. |
| Reachability | `apps/desktop/src-tauri/src/main.rs:2514` (chat load), `:2688` (`set_workspace`), `:3461` (`mcp_reload`). **None** of these passes through `enforce_desktop_isolation`, which is called from exactly one place, `run_chat` at `:5517`. |
| Aggravating | `mcp_isolation::McpIsolationGuard::build_command` — which already does `env_clear()` + an allowlist — has **zero production callers**; it is referenced only from its own `#[cfg(test)]` module (`mcp_isolation.rs:1161–1422`). The module written to prevent this is dead code. |
| Fix | Extracted `hardened_command()` (the single builder for every MCP spawn). It calls `env_clear()` and rebuilds from a new `MCP_SERVER_ENV_ALLOWLIST`, keeps the dangerous-key refusal for config-declared `env`, and puts the child in its own process group. |

**Evidence — executed, exit codes recorded:**

| Test | Exit | Result |
|---|---|---|
| `mcp::tests::hardened_command_clears_ambient_environment` | 0 | ok — ambient secret absent, `PATH` still inherited |
| `mcp::tests::hardened_command_applies_config_env_but_refuses_dangerous_keys` | 0 | ok — benign config env applied; `node_options` refused case-insensitively |
| `mcp::tests::mcp_server_env_allowlist_is_disjoint_from_dangerous_env` | 0 | ok — the two lists cannot drift into contradiction |
| `mcp::tests::spawned_mcp_child_does_not_receive_ambient_secret` | 0 | ok — **real child process**, secret absent, dump non-empty |

Full module: `mcp::tests::` → `30 passed; 0 failed` (exit 0).

## F-002 — Ambient host environment leaked to language servers

**Status: `PROVEN` — fix implemented, compiled with `--all-features`, tests executed and passing.**

Verified 19.10.2026. `lsp::tests::` → **26 passed, 0 failed** (exit 0) in
`target-audit/debug/deps/milo_core-ac8a7f78765c9f8a.exe`, including the two tests
below. (The module had 24 tests before this audit added 2.)

| | |
|---|---|
| File / fn | `crates/core/src/lsp.rs` → `LspSession::spawn` |
| Root cause | `Command::new(cmd)` with **no** `env_clear` and **no** `env_remove` — the child inherited the entire parent environment, with `current_dir(root)` set to the untrusted workspace. No process group. |
| Attack | `detect_server` starts `rust-analyzer` / `typescript-language-server` / `pylsp` / `gopls` based on which manifest files exist in the workspace. `rust-analyzer` runs build scripts and `rustc` against that tree. Opening a hostile repo hands it every ambient host credential. Same triggers as F-001: desktop `main.rs:2513`, `:2687`. |
| Fix | Extracted `LspSession::hardened_command()`: `env_clear()` + `LSP_KEPT_ENV` allowlist, a `LSP_FORBIDDEN_ENV` second pass, and its own process group (matching `tools::run_subprocess`, which already had this). |

**Evidence — executed, exit codes recorded:**

| Test | Exit | Result |
|---|---|---|
| `lsp::tests::hardened_command_clears_ambient_environment` | 0 | ok — ambient secret absent, `PATH` still inherited |
| `lsp::tests::spawned_lsp_child_does_not_receive_ambient_secret` | 0 | ok — **real child process** in a temp root; secret absent, dump non-empty |

> **Residual, stated rather than hidden.** The two counter-proofs use an
> env-dumping child, not a real language server. That is deliberate — it makes the
> *property* (what the child receives) the thing under test instead of a
> `rust-analyzer` handshake that may be absent on CI. A live-server run of
> `detect_server` + `ensure` is still **not** covered here.

---

## Open findings — confirmed, not yet fixed

Ranked by real risk.

### F-003 — LSP/MCP spawn outside the isolation boundary (highest remaining)

`enforce_desktop_isolation` is reachable only from `run_chat` (`main.rs:5517`).
Workspace bind (`:2687/2688`) and `mcp_reload` (`:3461`) start child processes
**before any isolation proof exists**. Per fail-closed policy these paths must be
refused or brought behind the enforcer. *Not fixed — needs a decision about whether
MCP/LSP may run at all when the enforcer degraded.*

### F-004 — `mcp_isolation` module is dead code

`McpIsolationGuard` / `build_command` (`mcp_isolation.rs:594`, `:684`) have no
production caller. `module_registry.rs:111` and `phase1_proof.rs:1265` document that
the policy is never consulted. Either wire it or the module is a false claim of a
control. *Not fixed.*

### F-005 — The model-command path has no isolation of its own

`tools.rs:1846` `run_subprocess` is the only route from model tool-call JSON to
`execve`. `is_destructive` (`tools.rs:1708`) is an allow-by-default denylist.
Safety depends entirely on an ancestor having installed the OS sandbox, and the CLI
default `--sandbox auto` (`cli/src/lib.rs:350`, `:403`) **explicitly permits
degrading to `InProcess`** (`cli/src/lib.rs:922–927`), as does any embedder that
omits `with_isolation_enforcer` (`agent_wiring_v2.rs:1064–1067`). *Not fixed.*

### F-006 — 29 of 58 production spawns inherit the full parent environment

No `env_clear` at: `cloud_agents.rs:1367/1425`, `microvm_orchestrator.rs:1483/1510/1528`,
`worktree.rs:1176`, all 8 sites in `voice.rs`, desktop `main.rs:6914/7291`,
`cli/src/lib.rs:4693`, all 7 in `test_orchestrator.rs`. *Not fixed.*

### F-007 — Spawns with no wall-clock timeout

`mcp.rs` (now mitigated by the initialize timeout), `lsp.rs`,
`mutation.rs:336`, desktop `main.rs:6914`, `worktree.rs:1159/1176` — the latter has
`let _ = timeout;` at line 1173, a literal no-op, with a comment admitting it.
*Not fixed.*

### F-008 — `worktree.rs` path confinement is marked `// (UNVERIFIED.)` in source

`validate_confined_path` (`worktree.rs:1150`, `:1192`) rejects `..`, NUL/control
chars and non-descendants, but the source itself flags the guarantee as unverified,
and `git worktree remove --force <w.path>` runs from a persisted manifest.
*Not fixed.*

### F-009 — `revise` can drop the correction clause (stated invariant not enforced)

`milo_studio/promptc.rs` → `fit_to_budget` treats every rank above `RANK_ACTION`
as droppable, and `RANK_CORRECTION` is rank 2. The `revise` doc comment says the
findings rank "directly behind the action" and that "a correction that gets
dropped is a retry that pays for the same defect twice" — but nothing enforces
that. With the current capability table (`max_prompt_chars = 20_000`) a shot
prompt would have to be pathological to reach the bound, so this is **not** a
reachable money bug today; it is a mismatch between a stated invariant and the
code. The drop-exempt fix was deliberately not applied: the file had been
rewritten by another session 45 minutes earlier, and the scenario is unreachable
at current limits. *Not fixed.*

---

## Verified checks (actually executed, exit codes recorded)

These are the only `PROVEN` items in this file. Everything else is `IMPLEMENTED`
or an open finding.

### V-1 — Frontend JavaScript syntax: `PROVEN` (pass)

```
cd apps\desktop\ui
node --check <each>.js
```
`node v24.21.0`. Result — **0 failures** across all six files:

```
ok: app.js   ok: ide-engineering.js   ok: ide.js
ok: milo-studios-launch.js   ok: milo-studios.js   ok: video-studio.js
```

### V-2 — Frontend ↔ backend IPC contract: `PROVEN` (pass)

Extracted every `invoke('<name>')` target from `apps/desktop/ui/*.js` (91 distinct)
and compared against the authoritative registration list inside
`tauri::generate_handler![...]` in `apps/desktop/src-tauri/src/main.rs`
(101 entries after stripping comments and normalising the `studio::` path prefix).

**Result: every one of the 91 invoked commands is registered.** No frontend call
can fail with "command not found".

> **Correction logged.** An earlier pass of this check reported nine
> `milo_studio_*` commands as "invoked but not registered". That was **my
> analysis error**, not a product defect: the commands are registered with a
> module path (`studio::milo_studio_overview`, …) which the first comparison did
> not normalise. Recorded here because a wrong finding that reaches a report is
> worse than no finding.

Ten commands are registered but not reachable from `ui/*.js`:
`ide_load_policy`, `is_running`, `lsp_diagnostics`, `milo_studio_project_archive`,
`milo_studio_project_settings`, `milo_studio_shot_decide`, `milo_studio_shot_lock`,
`milo_studio_shot_regenerate`, `pty_list`, `tts_available`.
**Not classified as a defect** — some may be invoked from a non-`ui` HTML surface,
constructed dynamically, or called from Rust. Needs a human decision; not audited.

---

## Build errors found and fixed

Baseline `cargo check -p milo-core --all-targets --all-features --locked` did not
compile. Seven errors, in four files. **None of them were caused by the F-001 /
F-002 work** — they were pre-existing, and three of the four files were being
edited by another session while the audit ran.

| ID | File / line | Error | Root cause | Fix |
|---|---|---|---|---|
| B-1 | `lsp.rs:403,404,414,416,425,442` | 6× `E0599` — `fill_buf` / `consume` not found on `&mut R`; `E0608` indexing `!` | `read_bounded_line` was written to use `AsyncBufReadExt::fill_buf`/`consume`, but the file's `use` block imported only `AsyncBufRead`. `fill_buf` on tokio's `AsyncBufRead` is the *extension-trait* async method, not an inherent one, so the call resolved to nothing and the block's type collapsed to `!`, cascading into the other five errors. `mcp.rs` — the module this one was copied from — imports `AsyncBufReadExt` correctly, which is exactly why the omission survived. | Added `AsyncBufReadExt` to the import list. |
| B-2 | `video_studio/capabilities.rs:477` | `E0425` — `cannot find value 'first'` | `is_reapi_host` tested `first.eq_ignore_ascii_case("reapi")` but no such binding was ever introduced — a half-finished edit left the crate uncompilable. | Implemented the rule the two existing tests pin (see below). |
| B-3 | `sandbox/mod.rs:706` | `E0599` — no method `drive` on `PathBuf` | `Path::drive` is `#![feature(path_drive)]`, **nightly-only**, and the toolchain is pinned to stable 1.99.0. The test module is `#[cfg(any(unix, windows))]`, so it broke on Windows. | Derived the `X:\` drive prefix by hand from `current_dir()`, using `s.get(..2)` so a short or non-ASCII path yields `None` instead of panicking on a char boundary. |
| B-4 | `cache.rs:1034-1035` | 2× `E0502` — cannot borrow `idx` as immutable while borrowed as mutable | `let entries = &mut idx.entries;` stays live for the whole block, so the later `&idx.epochs` / `&idx.blobs` reborrows through the *same* `&mut Index` were rejected. Dereferencing the guard into a local `&mut Index` does not help — both borrows still route through it. | Replaced the three separate reborrows with one destructuring pattern `let Index { entries, epochs, blobs, .. } = &mut *guard;`, which borrows each field exactly once from a single place. |
| B-5 | `video_studio/store.rs:975-985` | 3× `E0425` — `TERMINAL_STATES` / `RESERVING_STATES` not found in scope | Both `pub(crate) const`s had been inserted **inside** `impl VideoStore`, which makes them associated constants (`Self::…`). `project_ledger` and the other query interpolate the bare name into a `format!`, where it does not resolve, and `video_studio/mod.rs:78` re-exports them as *module-level* items, which an associated const is not. | Moved both declarations to module level, above `impl VideoStore`. That is what both existing callers already assumed. |
| B-6 | `worktree.rs:1172-1173`, `:1183` | **No compile error — a silent correctness bug.** `let _ = timeout;` is a literal no-op, and `cmd.spawn().and_then(\|mut c\| c.wait())` waits without a bound. | `Drop for WorktreeManager` is synchronous (deliberately: an async `Drop` needs a runtime that may already be shutting down), so the async `run_git` timeout helper at `:483` cannot be used, and `std` has no `wait_timeout`. The comment claimed the child was "bounded by the OS in practice" — **false**: neither Windows nor POSIX bounds a child's lifetime, so a hung `git worktree remove` hangs process shutdown indefinitely. | Added `wait_bounded(child, limit)` — poll `try_wait` every 25 ms, then `kill()` + `wait()` to reap — and used it for both `worktree remove` and `worktree prune`. Regression test `wait_bounded_kills_a_child_that_outlives_its_deadline` spawns a real 30 s process and requires the helper to return in under 5 s with the child reaped. |


A fifth site, `edit.rs:3051/3089` (`E0063` — missing field `transaction_id` in two
`EditResult` test initializers), was **fixed by another session while I was
auditing**. Left alone deliberately.

### B-7 — The one build failure that was NOT a code defect

The first complete `--all-features --all-targets` run reached the end of
type-checking with **0 errors**, then died writing
`target-audit/debug/incremental/.../dep-graph.part.bin` with `os error 112`
(ENOSPC), while other concurrent sessions filled the disk. Recorded separately so
it is not mistaken for a compile failure. Subsequent builds set
`CARGO_INCREMENTAL=0`: incremental artifacts were 1.14 GB of a 1.9 GB target dir
and buy nothing for `check`/test runs.

### B-8 — `promptc.rs` was transiently 0 bytes

At 13:22:32 `crates/core/src/milo_studio/promptc.rs` was **0 bytes**, and every
consumer (`mod.rs:79`, `engine.rs:927/1705/2642`, `director.rs` shot arithmetic,
desktop `studio.rs`) failed with "not found". A reconstruction was being prepared
when the owning session rewrote the file at 14:33:14 (28,436 bytes, 828 lines).
**Nothing was reconstructed here, and nothing was lost.** Recorded because a
0-byte source file is indistinguishable from data loss in a build log, and the
next reader of `check-4.log` will see 14 errors that no longer exist.

### B-9 — `scripts/run-full-verification.ps1` aborted in its own tally step

Found by reading the authoritative gate, not by running it. **Symptom class:** a
script that can only ever report failure, and does so after all the work is done.

`Set-StrictMode -Version Latest` (line 64) plus `$ErrorActionPreference = 'Stop'`
(line 65) are in force when the tally reads the warning count:

```powershell
$warnCount += (Select-String -Path $p -Pattern '^warning' -AllMatches).Count
```

`Select-String` returns **`$null`** when a file contains no matching line. Under
StrictMode, member access on `$null` raises `PropertyNotFoundStrict`, and with
`$ErrorActionPreference = 'Stop'` that is fatal. The script therefore dies at line
269 — **after all nine stages have already executed** — so `$tally` is never appended
to the manifest (line 283) and the final verdict block never runs. The operator gets
a PowerShell error and exit 1, and no stage results.

The perverse part is the trigger condition: it fires precisely when the check stage
emits **zero** warnings. A project that fixes its warnings starts failing its own
gate. (Note that line 262 already used the defensive `@(...)` idiom for `$failed`,
so the pattern was known — it was simply missed on the one line that needs it.)

Reproduced exactly, in isolation, with the script's own two preamble lines:

| case | `check.out` content | before fix | after fix |
|---|---|---|---|
| clean | no `^warning` lines | `PropertyNotFoundStrict`, exit 1 | `warnCount=0`, continues |
| warnings | one `^warning` line | `warnCount=1`, continues | `warnCount=1`, continues |

Fix: wrap the call in `@(...)`, which forces a real array with `Count` 0. Line 276,
plus a comment saying why the `@()` is load-bearing. **IMPLEMENTED.** The isolated
behaviour of both cases is **PROVEN** by the table above; the wrapper script itself
is still **NOT PROVEN** to run to completion (see V-4/V-8).

### B-10 — `apps/desktop/src-tauri/src/main.rs`: two `#[test]` attributes on one item

The first **real source error** ever observed in `milo-desktop`, and the reason the
crate could not be checked at all until now (previously its *dependencies* died
first, V-7):

```
apps\desktop\src-tauri\src\main.rs:10312:5: error: second test attribute is
supplied, consider removing or changing the order of your test attributes
error: could not compile `milo-desktop` (bin "milo-desktop" test) due to 1 error
```

Measured 20:18:22 → 21:03:31 by the audit's own gate run
(`docs/verification/audit/gate-desktop.log`). Not an environment artefact: every
other failure in that log is a dependency; this one is in the project's own file,
and it is a plain source defect.

**Not fixed here.** By the time the error was inspected (22:34), the file had been
rewritten by a concurrent session and the duplicate attribute was gone — a scan of
the current 11 322-line file finds 25 `#[test]` attributes, no two within 4 lines of
each other with no `fn` between. Recorded rather than "fixed", because the fix
belongs to the session that owns that file. **Status: observed, superseded, re-check
pending** (V-10).

### B-11 — `PtyManager::owned_by` is tested but never called by production

The only warning `milo-desktop` still emits, and the reason it is more than lint:

```
apps\desktop\src-tauri\src\main.rs:384:8: warning: associated function `owned_by`
is never used
```

Its doc comment (lines 378-383) states the design:

> The ownership rule, as a value, so a test can hold it without a PTY.
> `get_owned` and `remove` both branch on this and nothing else. **A single free
> function means the rule cannot be implemented twice with two different answers**

Measured against the code, that claim is **false**. The rule exists in three places:

| site | line | form |
|---|---|---|
| `PtyManager::owned_by` | 384 | `slot_chat == caller` |
| `get_owned` | 369 | `if slot.chat_id != chat_id` (inline) |
| `remove` | 397 | `if slot.chat_id != chat_id` (inline) |

`owned_by` is referenced **only** from tests (lines 11090-11096, four assertions).
So the four tests exercise a helper that the enforcement path never calls, and the
PTY isolation boundary — "a caller on the wrong side of the boundary is a bug worth
seeing in a log" (line 362) — is enforced by two inline comparisons the tests cannot
see. A later edit that flips one of them to `==` passes all four tests.

That is the failure mode this project's own gate directory exists to prevent: a test
that is real, honest, and tests a code path production does not use.

**Not fixed here, deliberately.** `main.rs` was being written by a concurrent session
throughout this window (B-10 in the same file, then the `video_studio` resolution,
last write 00:30:32), and the standing rule for this audit is to record rather than
edit a file someone else is rewriting. The fix is two lines and behaviour-neutral —
route both call sites through `owned_by` — and it is the fix the comment already
claims exists. **Status: open, with a named owner of the file.** It also means the
wrapper's stage 5 (`cargo clippy … -- -D warnings`) cannot pass until it is done.

### The B-2 rule, and why the obvious fix was wrong

`is_reapi_host` had to satisfy two existing tests:

```rust
assert!(is_reapi_host("reapi.ai"));         // documented origin
assert!(is_reapi_host("api.reapi.ai"));     // subdomain of the same brand
assert!(!is_reapi_host("notreapi.ai"));
assert!(!is_reapi_host("reapi2.ai"));
assert!(!is_reapi_host("reapi.ai.evil.com"));   // brand present, not authoritative
```

I first wrote "does *any* label equal `reapi`", reasoning from the function's own
prose comment. **That is wrong** and the fifth assertion proves it:
`reapi.ai.evil.com` splits to `["reapi","ai","evil","com"]`, so it matches and the
test fails.

What all five assertions agree on is that the brand must be the registrable label
immediately under `.ai` — i.e. a suffix test:

```rust
let h = host.trim().trim_end_matches('.');
h.eq_ignore_ascii_case("reapi.ai") || h.to_ascii_lowercase().ends_with(".reapi.ai")
```

Checked against all five: `reapi.ai` ✓ · `api.reapi.ai` ✓ · `notreapi.ai`
(does not end in `.reapi.ai`) ✗ · `reapi2.ai` ✗ · `reapi.ai.evil.com` (ends in
`evil.com`) ✗ · `""` ✗.

Recorded because the prose comment above the function and the tests disagree, and
the next person to "fix" this will hit the same trap.

### V-3 — Frontend HTML asset references: `PROVEN` (pass)

Resolved every `src=` / `href=` in the three shipped HTML surfaces against the
filesystem, skipping `http(s):`, `data:`, `#` and `mailto:`. **All resolve; no
missing asset in any page** (`ide.html` 9 refs, `index.html` 2, `milo-studios.html` 5).

### V-4 — `scripts/run-full-verification.ps1` and `run-gates.ps1`: read, NOT executed

Read in full. `run-full-verification.ps1` is honest about what it does: it reads
`$LASTEXITCODE` immediately after each native call, keeps stdout/stderr separable,
marks the ignored-tests stage explicitly non-gating (`-Gate $false`), and exits 1
if any gating stage failed. `run-gates.ps1` exists specifically to solve the known
Windows problem that `$LASTEXITCODE` after a pipeline does not reliably report the
node exit code.

**However** — `run-gates.ps1` was launched and did **not** complete inside a
600 s timeout; it produced no output. That is `NOT PROVEN`, not a pass. Reading it
again explains why, and the explanation removes the suspicion of a defect: the runner
has a per-gate bound of **1200 s** (parameter `-GateTimeoutSecs`, default 1200), and
the comment at line 36-40 records that `boundary-selftest.js` alone measured **563 s**
on a loaded Windows host because it runs the real gate 26 times. A 600 s harness
timeout cannot measure a runner whose own floor is above it, so the empty output was
the measurement being cut short, not the gate misbehaving. Re-run with the proper
bound (see V-8).

Two further facts from reading it, both material to this audit:

- It is **nine stages, not eight**. Stage 2 is the Node layer
  (`docs/verification/gates.txt`, ~30 gates: UI/IPC/CSP contracts, the unsafe
  allowlist, the module-surface ledger, threat-model citations, plus self-tests that
  exist to prove the gates themselves can fail). The eight cargo stages are stages
  1 and 3-9. The wrapper's own header says so explicitly and explains that omitting
  the Node half used to make "run the full verification" mean "run the cargo half".
- `run-full-verification.ps1` contained a **real defect that would have reported a
  fully green run as a failure** — see B-9.

> One substantive fact was extracted from reading it (line 172-174): `milo-core`
> gates staged modules behind **Cargo features**, so a default-feature run skips
> ~46 modules and their tests **while still reporting green**. Every gate that
> compiles or runs code must pass `--all-features`. The project's own script does;
> a bare `cargo check` does not, and would report a false pass.

### V-5 — Baseline `cargo check --all-features` : `FAIL` (errors found and fixed)

See "Build errors found and fixed" below. This is the check that produced B-1…B-6.

### V-6 — Full core gate after the fixes: `PROVEN` (pass)

```
cd C:\SYSTEME\MYLO
$env:CARGO_TARGET_DIR = "C:\SYSTEME\MYLO\target-audit"
$env:CARGO_INCREMENTAL = "0"
cargo check -p milo-core --all-targets --all-features --locked
```

**exit 0.** `Finished dev profile ... in 19m 07s`. 0 errors, 340 lines of
diagnostics (warnings only). Log: `docs/verification/audit/check-7.log`.

`--all-features` is load-bearing: ~46 `milo-core` modules are feature-gated, so a
default-feature run compiles a fraction of the crate **and still reports green**.

Then the test binary, and the tests for every module this audit touched:

```
$env:CARGO_PROFILE_TEST_DEBUG = "0"; $env:CARGO_PROFILE_DEV_DEBUG = "0"
cargo test -p milo-core --lib --all-features --no-run
```

**exit 0**, `Finished test profile ... in 44m 15s`, binary
`target-audit\debug\deps\milo_core-ac8a7f78765c9f8a.exe` (6652 tests collected).

| Module | Result | Exit |
|---|---|---|
| `mcp::tests::` | 30 passed, 0 failed | 0 |
| `lsp::tests::` | 26 passed, 0 failed | 0 |
| `worktree::tests::` | 38 passed, 0 failed | 0 |
| `milo_studio::promptc::tests::` | 7 passed, 0 failed | 0 |
| `video_studio::capabilities` (`reapi` filter) | 4 passed, 0 failed | 0 |
| `sandbox::tests::validate_rejects_a_filesystem_root_as_writable_extra` | 1 passed | 0 |
| `worktree::tests::wait_bounded_kills_a_child_that_outlives_its_deadline` | 1 passed | 0 |

**Not run:** the remaining ~6500 tests. This is a targeted verification of the
modules changed here, not a full-suite run; a full run is listed as outstanding
below.

---

### V-7 — workspace gate (`milo-cli`, `milo-desktop`): partially proven, then blocked by the machine

> **Superseded for `milo-desktop` by V-11**, which is where that crate's result now
> lives. This section keeps the record of the run that hit the machine wall.

```
$env:CARGO_TARGET_DIR="C:\SYSTEME\MYLO\target-audit"; $env:CARGO_INCREMENTAL="0"
cargo check --workspace --all-targets --all-features --locked --message-format short
```

**exit 101** (`docs/verification/audit/check-workspace2.log`, 1867 lines). Console:
`error: could not compile 'milo-core' ... 12 previous errors` came from an **earlier**
snapshot (`check-workspace.log`) that was invalidated by concurrent edits — see below.

What the log actually proves:

| Item | Evidence | Verdict |
|---|---|---|
| `milo-core` (lib + lib test, all features) | 0 error lines mention `milo-core`; 0 `could not compile 'milo-core'` | **PROVEN clean at that snapshot** |
| `milo-cli` | separate run, `check-cli.log`, exit 0, 0 errors, 5 warnings, `Finished in 19m 54s` | **PROVEN clean** |
| `milo-desktop` own source | `apps\desktop\src-tauri\src\**` was never reached | **NOT PROVEN** |

All 8 `could not compile` lines are dependency/build-script units, not project source:

```
tauri-plugin-fs (build script)      tauri-plugin-dialog (build script)
milo-desktop   (build script)       tauri-plugin-opener (build script)
tauri          (build script)       tauri-plugin-process (build script)
tauri-macros   (lib)                windows (lib)
```

`milo-desktop (build script)` is `apps/desktop/src-tauri/build.rs:5:5` failing with
`E0460 found possibly newer version of crate 'lock_api' which 'tauri_build' depends on`
— i.e. it failed because the *dependency* `tauri_build` failed, not because of its own
text. The same log contains `error: crate 'web_atoms' required to be available in rlib
format, but was not found in this form` and `error: failed to run custom build command
for 'libgit2-sys v0.17.0+1.8.1'`.

Root cause is environmental, and it is recorded here so it is not mistaken for a defect:

- `rustc --crate-name windows ...` died with `exit code: 0xc0000409`
  (`STATUS_STACK_BUFFER_OVERRUN`) while compiling a **third-party** crate; the
  E0460/E0463 "possibly newer version" / "can't find crate" cascade is exactly what a
  crashed compiler leaves behind.
- At that moment the machine reported **20 MB free physical RAM** and **0.45 GB free
  commit**, with **49** concurrent `cargo.exe`/`rustc.exe` processes owned by other
  sessions, and **1.28 GB free** on `C:`.
- Corroborating, the same run filled the disk from 9.44 GB to 0.99 GB free.

The unmade claim: **`milo-desktop` is not proven to compile.** Nothing observed here
indicates a source defect in it either — the audit simply never reached it.

**Correction to an earlier reading of `check-workspace.log`.** That first workspace run
reported 12 errors inside `milo-core` (`agent.rs` `PreparedCall` missing field
`preview` ×9, `.function` on `&PreparedCall` at `:3344`, `Debug` missing for
`ActiveTask`/`QueuedTask`). `agent.rs` had a modification timestamp *inside* that run's
window (`17:18:35` for a check spanning ~16:2x–17:2x) and its line numbering had already
moved by the time the log was read, so the log describes a moving tree. On the re-run
those errors are gone and `milo-core` is clean, which is consistent with the other
session completing the refactor — but it means **neither result may be quoted as a
statement about `milo-core` at any particular commit**, only at a wall-clock instant.

### V-8 — Node verification gate layer: `PROVEN` (40/40 pass)

This is **stage 2** of the authoritative nine-stage wrapper, and the half of the
gate that V-4 recorded as never having been executed in this environment.

```
cd C:\SYSTEME\MYLO
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run-gates.ps1 `
    -LogDir C:\SYSTEME\MYLO\docs\verification\audit\node-gates -Quiet
```

**exit 0**, `All 40 gate(s) passed.`, node `v24.21.0`. Wall clock **7 m 42 s**
(20:35:51 → 20:43:33), against a per-gate bound of 1200 s — which confirms the V-4
reading that the earlier empty 600 s attempt was a harness too short to measure this
runner, not a broken gate. One log file per gate in
`docs/verification/audit/node-gates/`, **40 files, none empty** (a gate that passes
silently would be indistinguishable from a gate that never ran).

| Gate group | Gates | Result |
|---|---|---|
| UI / IPC / CSP surface | `ui-surface`, `command-registry` | PASS |
| Rust `unsafe` allowlist | `hardening-gate` | PASS |
| Gate self-tests (prove a gate can fail) | `boundary`, `scan`, `rust-syntax`, `ui-reachability`, `fix-integrity`, `threat-mitigation-reachability`, `env-allowlist`, `gate-selftest` | PASS |
| Rust source hygiene | `rust-syntax`, `edit-audit`, `encoding` | PASS |
| Doc claims vs reality | `claim-check` | PASS |
| Module surface ledger | `module-surface` (+ selftest), `unwired` | PASS |
| Command reachability & IPC contracts | `ui-command-reachability`, `invoke-target`, `ipc-arg-case`, `ipc-args-struct`, `ipc-response`, `event-payload` | PASS |
| Hardening / policy contracts | `serde-default-bound`, `workspace-write-guard`, `billing-label`, `fix-integrity`, `limit-reach`, `identifier-class` | PASS |
| **Subprocess environment** | **`env-allowlist-check`** | **PASS** |
| Threat model | `threat-citation`, `threat-model-pointer`, `threat-mitigation-reachability` | PASS |
| Surveys (informational by design) | `duplicate-scan`, `glob-engine-matrix`, `glob-diff`, `boundary-probe`, `threat-suite-test-probe`, `ui-harness-tally` | PASS |

**Why this matters to this audit specifically.** Gate 30 is the only machine check
of the two fixes made here that touch subprocess environments. Its own output:

```json
{"check":"env:allowlist-covers-windows-base","sites":15,
 "base":["SYSTEMROOT","WINDIR","SYSTEMDRIVE","COMSPEC","PATHEXT","USERPROFILE"],
 "violations":0,"ok":true}
```

That is rule-level evidence for F-001/F-002: `crates/core/src/mcp.rs`'s
`MCP_SERVER_ENV_ALLOWLIST` and `crates/core/src/lsp.rs`'s `LSP_KEPT_ENV` are
registered (R4), parse (R1) and contain all six Windows base variables (R2), and
every `env_clear()` file in `crates/core/src` has one (R3). It also means the
environment fix was not traded for a Windows regression — the exact failure mode the
gate's own comment says was measured before.

**What this does not prove.** Two honest limits, both read from the gates rather
than assumed:

1. `env-allowlist-check.js` states its own scope: R3 is **file-level**. It proves a
   file has a registered allowlist next to its `env_clear()`, *not* that each spawn
   iterates that constant. A second `env_clear()` with a hand-written list in the
   same file would still pass. The gate says this itself (lines 46-55).
2. `claim-check.js` passes while the README's isolation paragraph is still stale
   (see "Baseline correction"). So the gate layer does not cover that claim, and
   green here must not be read as "all documentation claims are true."

### V-9 — Full `milo-core` lib suite, first attempt: `INCOMPLETE` (6433 pass, 1 fail, 253 never ran)

Outstanding item 1, attacked. Same target dir and profile as V-6/V-7:

```
cargo test -p milo-core --lib --all-features --locked -j 4 -- --test-threads=4
```

**exit `-1073740791`** (`0xC0000409`), 21:41:37 → 22:43:20 = **61 m 43 s**
(`docs/verification/audit/gate-test-run.log`, 420 KB). Ledger against the 6686
tests the binary collects:

| outcome | count |
|---|---|
| passed | **6433** |
| failed | **1** |
| never ran (queue discarded at abort) | **253** |
| total collected | 6686 |

**The abort was not a test.** The last lines are:

```
memory allocation of 134217728 bytes failed
note: run with `RUST_BACKTRACE=1` ...
process didn't exit successfully: ...milo_core-...exe --test-threads=4
(exit code: 0xc0000409, STATUS_STACK_BUFFER_OVERRUN)
```

A **128 MiB** allocation was refused, the Rust allocator aborted, and the abort
surfaced as `0xC0000409`. That is the commit-charge exhaustion the wrapper's own
header documents (lines 36-45, Windows error 1455 class) — which is why the script
ships a `-TestThreads` parameter defaulting to 4 and why the retry uses 2 (V-10).

**The 253 lost tests are not evenly spread**, so "96% of the suite ran" overstates
the coverage in specific places. Missing by module: `video_studio` **90**,
`verification` **82**, `worktree` **39**, `voice` 13, `vault` 11, `cloud_agents` 4,
`microvm_orchestrator` 4, `phase1_e2e_proof` 3, `real_pipeline` 3, plus single tests
in `commands`, `parallel_agents` and `model_*`. Notably `worktree::tests::*` — whose
38 tests were individually **PROVEN** in V-6 — are mostly among them, so the earlier
targeted result still stands and the gap here is coverage, not contradiction.

**The single failure is not a defect.** `module_registry::tests::
this_repository_has_no_unaccounted_module` panicked with 47 `R2` findings ("X is
staged behind mod-X, which THIS build enables"). Reading the rule answers it
(`module_registry.rs:300`):

```rust
if table::feature_enabled(feature) && !cfg!(feature = "experimental") { /* R2 */ }
```

The rule is about the **default** build. Under `--all-features` every `mod-*`
feature is on, so the guard must come from the `experimental` feature — which the
Cargo.toml comment (line 57-58) says exists precisely so `--all-features` CI can
compile the staged set. The binary that failed was built **21:41:35**, and
`module_registry.rs` was written **22:12:46**: the escape hatch post-dates the
binary, so the binary did not contain it.

> **Methodological consequence, and it is the real lesson of this section.**
> `--all-features` is the right mode for *compiling* the tree (V-6) because it stops
> 46 feature-gated modules from being silently skipped. It is **not** automatically
> the right mode for *running* assertions about what the default build contains.
> A suite run under `--all-features` is a different experiment from the one the
> project's own tests were written for, and this is the first place that showed.

### V-10 — Full `milo-core` lib suite, second attempt: `PROVEN` (6675 passed, 0 failed)

Outstanding item 1, resolved. Same target dir, same profile settings, only the
thread bound changed (`--test-threads=2` instead of 4) and the test binary rebuilt so
it actually contains the current `module_registry.rs`.

```
cargo test -p milo-core --lib --all-features --locked -j 4 -- --test-threads=2
```

**exit 0**, and the harness's own verdict line:

```
running 6690 tests
test result: ok. 6675 passed; 0 failed; 15 ignored; 0 measured; 0 filtered out;
finished in 515.05s
```

(`docs/verification/audit/gate2-test-run.log`). Build step was a no-op: `Finished
'test' profile [optimized] target(s) in 6.04s`, zero `Compiling` lines — so the run
measures the tree as it stood, not a tree in flight.

| Question | Answer |
|---|---|
| total collected | 6690 |
| passed | **6675** |
| failed | **0** |
| ignored (`#[ignore]`) | 15 |
| filtered out | 0 |
| wall clock of the harness | **515.05 s** (8 m 35 s) at `--test-threads=2` |

The **15 ignored** are tagged on purpose and the harness says so inline, e.g.
`commands::tests::doctor_runs_full_gate ... ignored, runs the full phase-1 proof;
invoke with --ignored`, plus the `cloud_agents` runtime-execution tests. The
wrapper's stage 9 runs exactly this set, marked `-Gate $false` (informational), so
they are neither hidden nor gating.

**The `module_registry` failure is closed.** Rebuilt binary, same test, same
features:

```
running 5 tests
test module_registry::tests::this_repository_has_no_unaccounted_module ... ok
test result: ok. 5 passed; 0 failed
```

exit 0 (`gate2-module-registry.log`). That confirms the V-9 diagnosis exactly: the
failure was produced by a binary compiled **before** the `experimental` escape hatch
reached `module_registry.rs`, not by any defect in the rule or the tree.

**Correction to V-9's timing.** V-9 reports a 61 m 43 s stage and this one 62 m 21 s,
against a harness time of 515 s. The difference is **not** test time: the audit's own
runner drains the harness output with a per-line `Add-Content`, and opening,
writing and closing the log file once per line over roughly ten thousand lines
dominates the wall clock. The honest duration of a full `milo-core` lib run on this
machine is the harness figure: **about 8.5 minutes**, which makes a full suite run
cheap enough that there is no longer any excuse for the ~60 targeted tests that were
all that had ever been executed before this audit.

**Still not covered by this result**, stated so the number is not over-read:

- `--all-features` is the mode used, with all of V-9's caveats. A **default-feature**
  run of the same suite has not been done, and it is a different experiment.
- The 15 `#[ignore]`d tests did not run here.
- This is `milo-core` only. `milo-cli` and `milo-desktop` tests are separate.

### V-11 — `milo-desktop` compiles: `PROVEN` (exit 0, 0 errors, stable snapshot)

Outstanding item 2, resolved. Two runs, and the first one is reported because the
discipline that caught it is the point:

| run | log | exit | errors | `main.rs` mtime before → after |
|---|---|---|---|---|
| 3rd | `gate2-desktop.log` | 101 | 16 | check ran 23:20–23:24; file written **23:59** |
| 4th | `gate3-desktop.log` | **0** | **0** | 00:28:39 → **00:30:32** (changed *during* the check) |
| 5th | `gate4-desktop.log` | **0** | **0** | 00:30:32 → 00:30:32 — **unchanged** |

```
$env:CARGO_TARGET_DIR="C:\SYSTEME\MYLO\target-audit"; $env:CARGO_INCREMENTAL="0"
cargo check -p milo-desktop --all-targets --all-features --locked -j 4 --message-format short
```

**exit 0**, `Finished 'dev' profile [unoptimized] target(s) in 10.02s`, **0 errors,
1 warning**. Only the fifth run is quoted as evidence, because only it can be tied to
one version of the file: the fourth returned exit 0 while `main.rs` was rewritten
mid-check, so it proves nothing about either the before or the after state.

The 16 errors that the third run saw (`cannot find module or crate 'video_studio'`
×14, plus two `!`-type cascades) were in the project's own source and were removed by
a concurrent session between 23:59 and 00:30. They were **not** an artefact: at the
time they were measured, `milo_core::video_studio` was declared unconditionally in
`crates/core/src/lib.rs:440` while `apps/desktop/src-tauri/src/main.rs` referred to it
— i.e. the desktop and core were genuinely out of step with each other. The
workspace gate of V-7 is now complete on all three crates:

| crate | `cargo check --all-targets --all-features --locked` |
|---|---|
| `milo-core` | **PROVEN** clean (V-6, V-7) |
| `milo-cli` | **PROVEN** clean (V-7) |
| `milo-desktop` | **PROVEN** clean (V-11) |

**What the warning is, and why it is a finding and not noise:** see B-11.

---

## Outstanding — what this audit did NOT establish

Ordered by how much a reader would be misled by assuming it was covered.

1. **A default-feature run of the suite has not been done.** The full `milo-core`
   lib suite is now `PROVEN` green under `--all-features` (V-10: 6675 passed,
   0 failed, 15 ignored). But that mode enables the 46 staged modules, and V-9
   showed at least one test whose meaning changes with the feature set. The
   default-feature suite — the configuration users actually run — is a different
   experiment and has not been executed. The 15 `#[ignore]`d tests (the wrapper's
   non-gating stage 9) are also still unrun.
2. **`milo-desktop` tests have not been run**, and its one warning is a real finding.
   The crate now *checks* clean (V-11), but no desktop test was executed, and B-11
   means the wrapper's stage 5 (`clippy … -- -D warnings`) cannot pass as the tree
   stands. The workspace gate is otherwise complete: `milo-core`, `milo-cli` and
   `milo-desktop` are all `PROVEN` to check clean under `--all-targets
   --all-features --locked`.
3. **`scripts/run-full-verification.ps1` has never been run to completion.** It is
   the project's authoritative **nine**-stage gate (eight cargo stages plus the Node
   gate layer, V-4), it contained a defect that made it report a green run as a
   failure (B-9, now fixed but not exercised end to end), and it was not executed
   here. What has been run is one of its two halves: see V-8 for the Node gate layer.
4. **F-003 … F-009 remain open** (isolation boundary for MCP/LSP spawns, dead
   `mcp_isolation` module, model-command path with no isolation of its own, 29
   unhardened spawns, missing wall-clock timeouts, the `// (UNVERIFIED.)`
   confinement claim in `worktree.rs`, and the `revise` correction-drop
   mismatch). Each is described above with its reachability.
5. **The README's isolation paragraph is still stale** (see "Baseline correction").
   Documentation, not code — but it misdirects the next auditor.
6. **Attribution is not possible in this tree.** It is not a git repository, so no
   change can be attributed to a commit, and files were modified by concurrent
   sessions throughout the window.

---

## Method note

The spawn-site census behind F-005/F-006/F-007 was produced by a read-only subagent
and then **independently re-verified by hand** for F-001, F-002 and the dead-code
claims (`mcp_isolation`, `enforce_desktop_isolation`, `start_for` call sites). The
F-006/F-007 counts have **not** been individually re-verified and should be treated
as a lead, not as fact.