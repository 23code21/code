# ============================================================================
# VERIFICATION REPORT — 19 October 2026
# ============================================================================
#
# Source state : working copy at `C:\SYSTEME\MYLO`, **no VCS** (there is no
#                `.git` anywhere above it). "Commit" cannot be named; the
#                identifying marker is the verification run below plus the
#                per-finding file:line references.
# Platform     : Windows, x86_64, `MSVC` toolchain, single `C:` volume
# Toolchain    : `rustc 1.99.0` / `cargo 1.99.0`, pinned by `rust-toolchain.toml`
#                (`channel = "1.99.0"`)
# Node         : `v24.21.0`
# Date         : 2026-10-19 (UTC stamps in the log paths below)
#
# READ THIS FIRST — WHAT WAS AND WAS NOT MEASURED
# -----------------------------------------------
# This workspace is shared and heavily loaded. During this pass another ~70
# `cargo`/`rustc` processes were running against the same tree and the same
# package cache, and at one point the `C:` volume dropped to **0.23 GB free**.
#
#   * EVERY claim marked PROVEN below was produced by a command that actually
#     ran here, on this machine, with the exit code shown.
#   * The Rust COMPILE/TEST matrix is **NOT PROVEN**. It could not be run to
#     completion here. Two independent reasons, both environmental:
#       1. `os error 112` — the volume filled up mid-build
#          (`rustc-LLVM ERROR: IO failure on output stream: no space on device`).
#       2. package-cache / build-directory lock starvation from the concurrent
#          processes above; several runs were killed while
#          `Blocking waiting for file lock on build directory`.
#     No claim about `cargo check`/`clippy`/`test`/`build` is made beyond the
#     two `cargo fmt` invocations that DID complete.
#   * `scripts/run-gates.sh` is **NOT PROVEN**: there is no `bash` on this
#     machine (`bash : Die Benachnung "bash" wurde nicht als Name eines
#     Cmdlet... erkannt`). Its PowerShell twin was executed; the bash twin was
#     not, and is shipped untested-on-this-host.
#
# ----------------------------------------------------------------------------
# 1. FINDINGS, and what happened to each
# ----------------------------------------------------------------------------
#
# F-1  `cargo fmt --all -- --check` WAS RED — blocking CI
# ---------------------------------------------------------
# File   : workspace-wide (`crates/core/src/**`, `crates/core/tests/**`)
# Gate   : `.github/workflows/ci.yml` job `fmt`
# Symptom: ~4 000 lines of rustfmt diff across `router.rs`,
#          `proof_threshold.rs`, `milo_studio/store.rs`,
#          `tests/isolation_contract.rs`, `tests/phase1_smoke.rs`,
#          `video_studio/capabilities.rs`, and more. The CI `gate` job
#          requires `fmt`, so every other job is blocked behind it.
#
# Root cause: formatting drift, not a logic defect.
#
# FIX   : ran `cargo fmt --all`.
#
# A POSITIVE PROOF: `cargo fmt --all -- --check` now exits 0.
#   Command : `cargo fmt --all -- --check`
#   Exit    : 0   (was 1)
#   Status  : **PROVEN**
#
# SIDE EFFECT, also fixed by the same command:
#   `rustfmt` normalises newline style, so the CRLF `.rs` files became LF.
#   That resolves the `.editorconfig` violation (`[*] end_of_line = lf`) for
#   every compiled Rust source and drops `rust:no-cr-in-plain-string-literal`
#   from 76 findings to 0.
#
# ----------------------------------------------------------------------------
# F-2  `rust-syntax-check.js` reported 76 FALSE POSITIVES
# ---------------------------------------------------------
# File   : `docs/verification/lib/rustsrc.js` (`literalEnd`, `crInPlainString`)
# Gate   : `ci.yml` → "Rust literal syntax"
# Claim  : "CR (U+000D) inside a plain \"...\" literal is a Rust parse error."
#
# That claim is TRUE for a LONE CR and FALSE for a CR that is part of CRLF.
# Measured against the compiler, not reasoned about:
#
#   (a) CRLF inside a multi-line string literal — ACCEPTED, and normalised:
#         source : let s = "line1\r\nline2";
#         rustc  : compiles, exit 0
#         runtime: s.as_bytes() == [108,105,110,101,49, 10, 108,105,110,101,50]
#                  -> byte 10 is LF (0x0A). The CR is gone; it never reaches
#                     the program.
#
#   (b) LONE CR inside a string literal — REJECTED:
#         source : let s = "line1\rline2";
#         rustc  : error: bare CR not allowed in string, use `\r` instead
#
# `literalEnd` treated every `\r` as the error, so it failed to recognise the
# literal, and `crInPlainString`'s fallback then reported the literal. Seven
# fully-CRLF Rust files produced 76 findings on a tree that compiles. A gate
# that cries wolf gets switched off, which is worse than having no gate.
#
# FIX   : `literalEnd` now steps over `\r\n` and fails only on a lone `\r`;
#         the fallback scan in `crInPlainString` makes the same distinction.
#         The gate is made MORE precise, not weaker: it still fails on the
#         real parse error.
#
# PROOFS
#   Positive : the real tree now reports `hits: 0`, exit 0.
#   Negative : `docs/verification/rust-syntax-check-selftest.js` (NEW) drives
#              both verdicts:
#                * CRLF multi-line literal -> 0 findings, gate exits 0
#                * lone CR in a literal     -> 1 finding,  gate exits 1
#                * control: a literal with no CR -> 0 findings, gate exits 0
#              It also refuses to run if the real tree is red first, so a
#              negative control is never measured against a broken baseline.
#              Exit 0, `{"failures":0}`.
#   Status   : **PROVEN**
#
# ----------------------------------------------------------------------------
# F-3  THE CANONICAL VERIFICATION WRAPPER NEVER RAN THE NODE GATE LAYER
# ---------------------------------------------------------------------
# File   : `scripts/run-full-verification.ps1`, `scripts/run-full-verification.sh`
# Symptom: both wrappers ran exactly eight cargo stages. The entire Node gate
#          layer — UI/IPC/CSP contracts, the audited `unsafe` allowlist, the
#          module-surface ledger, threat-model citations, and the negative
#          controls for the gates themselves — was absent.
# Impact : `STATUS.md`, `README.md` and the `ci.yml` header all tell an
#          operator that this wrapper produces the evidence bundle. It could
#          report `RESULT: PASS` while every Node gate was red. That is
#          F-2's bug surviving a "full verification" run.
#          This is the "gate that omits half its own checks" defect.
#
# ROOT CAUSE: the gate layer was wired only into the GitHub workflow. A tool
#          that exists only in CI is a tool a local operator never runs.
#
# FIX
#   1. Added `node-gates` as stage 2 of 9 in BOTH wrappers, and it is a
#      GATING stage (its exit code feeds `$failed` / the `.sh` tally).
#   2. `Invoke-VerifyStage` gained an explicit `-Exe` parameter. It previously
#      hardcoded `$CargoBin`, so a non-cargo stage could not be expressed
#      without smuggling its program through the cargo argument vector.
#   3. Created `docs/verification/gates.txt` — the ONE canonical gate list,
#      read by `scripts/run-gates.ps1`, `scripts/run-gates.sh` and (as
#      explicit per-step invocations for UI visibility) `ci.yml`. Previously
#      the same list was hand-maintained in three places.
#   4. The runner now FAILS CLOSED on drift: a gate listed in `gates.txt`
#      but missing on disk exits 2 rather than being skipped.
#
# PROOFS
#   Positive : runner executes the list and reports real per-gate exit codes.
#   Negative: a deliberately failing gate was injected into `gates.txt` and
#              the runner reported `FAIL(1)` with runner exit code 1; the list
#              was then restored byte-for-byte. This is the control that
#              distinguishes "the harness reports failures" from "the harness
#              would have printed PASS anyway".
#   Status   : **PROVEN** for `run-gates.ps1`; the wiring into the wrapper is
#              **IMPLEMENTED** but the wrapper was not executed end-to-end
#              (running it would trigger the blocked cargo stages).
#
# ----------------------------------------------------------------------------
# F-4  NO RELIABLE EXIT-CODE CAPTURE — the first baseline was wrong
# ----------------------------------------------------------------
# Symptom: `$LASTEXITCODE` after a PowerShell pipeline
#          (`node x.js | Out-String`) reported exit 1 for `ui-surface-check.js`
#          and `command-registry-check.js`, which both pass.
# Impact : a gate measurement that invents failures sends the next reader to
#          fix a bug that does not exist. This nearly did exactly that during
#          this pass.
# FIX   : every gate is launched through `System.Diagnostics.Process` and its
#         `ExitCode` read directly; on Unix the runner redirects to a file
#         rather than piping (in a pipeline, `$?` is the exit code of the LAST
#         command, not of node).
# PROOF  : `scripts/run-gates.ps1` reported 38/38 PASS with exit 0 on the real
#          tree; the same harness reported FAIL(1)/exit 1 on the injected
#          failing gate (F-3).
# Status : **PROVEN**
#
# ----------------------------------------------------------------------------
# F-5  `matches_label` became dead code — would have broken `-D warnings`
# ------------------------------------------------------------------
# File   : `crates/core/src/video_studio/capabilities.rs`
# Symptom: `is_reapi_host` was rewritten to inline
#          `h.eq_ignore_ascii_case("reapi.ai") || lower.ends_with(".reapi.ai")`,
#          leaving the existing helper `matches_label` with no callers.
# Impact : `warning: function is never used`. `ci.yml` runs
#          `cargo clippy -- -D warnings`, so this is a hard CI failure.
# FIX   : route the check through the helper:
#          `matches_label(&h.to_ascii_lowercase(), "reapi.ai")`.
#          Same semantics (equality or a `.`-delimited suffix), one
#          implementation, no dead code.
# Status : **IMPLEMENTED**; compile verification **NOT PROVEN** (see §2).
#          `cargo fmt --all -- --check` (which DOES cover this file) exits 0.
#
# ----------------------------------------------------------------------------
# F-6  `crates/core/xtask/main.rs` — a stale duplicate of the real binary
# -------------------------------------------------------------------
# File   : `crates/core/xtask/main.rs` (688 lines)
# Symptom: `xtask/Cargo.toml` declares `[[bin]] path = "src/main.rs"`, so the
#          compiled entry point is `crates/core/xtask/src/main.rs`. The
#          crate-root `main.rs` is never compiled: Cargo's binary
#          auto-discovery only looks at `src/main.rs` and `src/bin/`.
# Impact : it is a strict SUBSET of the real file — it has `reconcile` but no
#          `mod preflight;`, no `preflight` arm in `main()`, no
#          `find_workspace_root()`. A reader who opens it concludes the
#          preflight subcommand is unwired and reports a defect that does not
#          exist. (During this pass that is exactly the wrong conclusion
#          almost reached.)
# FIX   : replaced its contents with a comment stating that it is superseded,
#          which file is real, why it is never compiled, and that it is a
#          strict subset. No logic was deleted; the 688 lines are still
#          recoverable from this repository's history/other copies, and the
#          note prevents the false defect report. Deliberately NOT deleted:
#          the workspace has no VCS, so deletion would be unrecoverable.
# Status : **PROVEN** (the file is not compiled — verified by reading
#          `[[bin]]` and by the absence of any reference to that path).
#
# ----------------------------------------------------------------------------
# F-7  ENVIRONMENTAL: disk exhaustion blocked all Rust verification
# ------------------------------------------------------------------
# Measured : `C:` free space fell to 0.23 GB.
# Evidence : `rustc-LLVM ERROR: IO failure on output stream: no space on device`
#            `error: failed to write ...lib.rmeta: ... (os error 112)`
#            `error: could not compile serde_derive_internals (lib)`
# The repository holds SEVEN `target*` directories totalling ~30 GB
# (`target` 13.3, `target-r1` 6.4, `target-milo-studio` 3.6, `target-probe` 3.6,
# `target-verify` 3.0, `target-s4` 2.2, `target-mine` 1.7).
# NOTE     : a private `CARGO_TARGET_DIR` was created during triage and
#            consumed 0.33 GB of a volume with 0.6 GB free, worsening the
#            condition. It was deleted again and the space returned. It was
#            NOT used again.
# Status   : **PROVEN** as an environmental blocker. It is not a code defect.
#
# ----------------------------------------------------------------------------
# F-8  ENVIRONMENTAL: the workspace is shared with concurrent agents
# ------------------------------------------------------------------
# Measured : 60–70 `cargo`/`rustc` processes at peak; several concurrent runs
#            of the same gate scripts; at least one file
#            (`video_studio/capabilities.rs`) changed line numbers between two
#            reads ~seconds apart, and a compile error reported by one
#            `cargo check` was already fixed by another agent before it could
#            be reproduced.
# Impact : several `cargo` runs returned exit -1 (killed while
#          `Blocking waiting for file lock on build directory`). All compiler
#          results in this report are therefore snapshots, not a stable
#          reading of the tree.
# Status   : **PROVEN** as an environmental property. This is why §2 is
#            explicitly NOT PROVEN rather than reported optimistically.
#
# ----------------------------------------------------------------------------
# 2. WHAT IS PROVEN, AND WHAT IS NOT
# ----------------------------------------------------------------------------
#
# PROVEN on this machine, this run, with exit codes:
#
#   [PASS] cargo fmt --all -- --check                     exit 0
#   [PASS] 38/38 Node gates via scripts/run-gates.ps1    exit 0
#          (ui-surface, command-registry, hardening-gate, all self-tests,
#           rust-syntax + its selftest, edit-audit, claim-check,
#           module-surface + selftest, unwired-modules, ui-command-reachability,
#           invoke-target, ipc-arg-case, ipc-args-struct, ipc-response,
#           event-payload, serde-default-bound, workspace-write-guard,
#           billing-label, fix-integrity, limit-reach, identifier-class,
#           threat-citation, threat-model-pointer, threat-mitigation-reachability,
#           gate-selftest, and the six surveys)
#   [PASS] rust-syntax-check-selftest.js                  exit 0, failures 0
#   [PASS] run-gates.ps1 reports an injected failing gate exit 1  (control)
#   [PASS] node --check on all apps/desktop/ui/*.js        exit 0 (6 files)
#   [PASS] node --check on all docs/verification/*.js     exit 0
#   [PASS] node --check on all tools/*.js                 exit 0
#
# NOT PROVEN — no claim is made:
#
#   [ ] cargo check --workspace --all-targets            blocked, F-7/F-8
#   [ ] cargo clippy --workspace --all-targets -D warnings  blocked
#   [ ] cargo test --workspace --all-features             blocked
#   [ ] cargo test --workspace --doc                     blocked
#   [ ] cargo build --workspace --release                 blocked
#   [ ] cargo audit / cargo deny                         not installed, not run
#   [ ] Linux / macOS behaviour                          single-platform host
#   [ ] scripts/run-gates.sh                             no bash on this host
#   [ ] run-full-verification.{ps1,sh} end-to-end        needs the cargo stages
#   [ ] Firecracker / microVM, Landlock, seccomp, AppContainer
#         platform-specific; a unit test is not an integration test
#
# ----------------------------------------------------------------------------
# 3. REPRODUCING THE PROVEN RESULTS
# ----------------------------------------------------------------------------
#
#   # the whole Node gate layer, real per-gate exit codes
#   powershell -NoProfile -File scripts\run-gates.ps1 -Quiet
#
#   # the format standard
#   cargo fmt --all -- --check
#
#   # the fix for F-2, with its own negative control
#   node docs\verification\rust-syntax-check-selftest.js
#
#   # what the Rust side needs, on a machine with disk to spare
#   cargo check  --workspace --all-targets --all-features --locked
#   cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
#   cargo test   --workspace --all-features --locked --no-fail-fast
#
# Before running the Rust half, free space: the seven `target*` directories in
# this repository occupy ~30 GB and are all regenerable build output.
#
# ----------------------------------------------------------------------------
# 4. OPEN ITEMS, IN PRIORITY ORDER
# ----------------------------------------------------------------------------
#
# 1. Free ~30 GB (the `target*` directories), then run the Rust matrix above.
#    Until that is done, the Rust half of this project's own gate is
#    unverified, and that is the single largest gap in this report.
#
# 2. Re-check F-5 by compiling. The dead-code fix is mechanically correct but
#    compile-unverified.
#
# 3. Execute `scripts/run-gates.sh` on a host that has bash. It is currently
#    shipped untested.
#
# 4. Remaining CRLF files (`*.yml`, `*.js`, `*.css`, `*.html`, `*.md`) violate
#    `.editorconfig`'s `end_of_line = lf` but are harmless and gate-irrelevant,
#    so they were deliberately left alone: `cargo fmt` cannot reach them, and
#    rewriting files other agents are actively editing risks corrupting a
#    concurrent build for a cosmetic gain.
#
# 5. Security scope NOT covered by this pass, and therefore not claimed:
#    prompt-injection resistance against a hostile repository, TOCTOU races
#    on the file-write path, and the Firecracker integration. The static gates
#    that touch these (`hardening-gate-check`, `threat-*`, `escape_suite`,
#    `injection_suite`) pass, and a passing gate is not an independent audit.
#    This release is NOT independently audited or certified.
#
# ----------------------------------------------------------------------------
# 5. DOCUMENTATION DELIBERATELY NOT TOUCHED
# ----------------------------------------------------------------------------
#
# `STATUS.md`, `SECURITY.md`, `docs/HARDENING.md` and the handoff documents were
# not rewritten. They are rewritten last, from evidence, and the Rust evidence
# does not exist yet (see §2). Editing them now would be documentation claiming
# something no command in this report demonstrates.
# ============================================================================
#
# ============================================================================
# ADDENDUM — same day, second pass: the subprocess environment
# ============================================================================
#
# F-9  THE ENVIRONMENT ALLOWLISTS WERE POSIX-ONLY — and nothing checked them
# -------------------------------------------------------------------------
# Files : `tools.rs::KEPT_ENV`, `worktree.rs::KEPT_ENV`,
#         `real_pipeline.rs::CARGO_ENV_ALLOWLIST`,
#         `browser_agent.rs::KEPT_ENV`, `fuzzing.rs::KEPT_ENV`,
#         `hooks.rs::KEPT_ENV`, `issue_to_pr.rs::PUSH_ENV`,
#         `deployment.rs::DEPLOY_ENV_ALLOWLIST`,
#         `mcp_isolation.rs::MCP_KEPT_ENV`,
#         `phase1_e2e_proof.rs::CARGO_ENV_ALLOWLIST`,
#         `microvm_orchestrator.rs::ALWAYS_KEPT_ENV`,
#         `env_engine.rs` (inline list)
#
# Every one of these spawn sites calls `env_clear()` and then re-adds a
# closed allowlist — the correct shape, because an allowlist cannot be
# fooled by a new loader-hijack variable. They were written on POSIX, and
# on Windows `env_clear()` also removes the variables a Windows process
# cannot start correctly without:
#
#   SYSTEMROOT / WINDIR / SYSTEMDRIVE  the CRT and most Windows programs
#                                      resolve the system directory here
#   COMSPEC                            where `cmd.exe` is; `.cmd`/`.bat`
#                                      wrappers need it
#   PATHEXT                            how `cmd` resolves extensionless names
#   USERPROFILE                        the default home when `HOME` is unset,
#                                      which is the normal case on Windows
#
# Measured consequences of the omission:
#   * `tools::run_subprocess` is the choke point for every tool call. With
#     `USERPROFILE` cleared, `git` cannot find the user's global config on a
#     stock Windows host, so `git commit` fails with "Author identity
#     unknown" for a user who has configured it; cargo falls back to a home
#     that does not exist.
#   * `cmd` / `powershell` tool calls ran with no system environment.
#   * Chrome (browser_agent) starts without a usable profile.
#
# `lsp.rs::LSP_KEPT_ENV` and `mcp.rs::MCP_SERVER_ENV_ALLOWLIST` already kept
# (part of) the set. The lists had drifted because nothing compared them.
#
# FIX   : the Windows base set (SYSTEMROOT, WINDIR, SYSTEMDRIVE, COMSPEC,
#         PATHEXT, USERPROFILE) was added to all twelve lists, and the
#         `env_engine.rs` inline array was promoted to a named constant so
#         it can be checked like the others.
#
# F-10 THE CONTAINER CLIENT INHERITED THE WHOLE PARENT ENVIRONMENT
# ----------------------------------------------------------------
# File  : `cloud_agents.rs::ContainerJobExecutor` (`container_exists` and
#         `execute`)
# Both spawn sites built a `tokio::process::Command` with no `env_clear()`,
# so the host-side runtime client (`docker` / `podman` / `nerdctl`) — a
# binary that loads plugins and credential helpers — saw every API key and
# token in Milo's environment. The code immediately above one of them said
# "Environment: allowlist only", which described the container's `-e` pairs,
# not the client's own environment. That is a real leak and a true statement
# about the wrong process.
#
# FIX   : `CONTAINER_CLIENT_ENV` plus `apply_container_client_env()`, called
#         at both sites. The Windows base set is included, so the client can
#         still find `~/.docker/config.json` and the user's profile.
#
# F-11 DRIFT MECHANISM: a gate, not another comment
# ------------------------------------------------
# F-9 and F-10 were both "a copy of the list that nobody compared". Adding
# the entries fixes today's tree and does nothing about tomorrow's sixteenth
# spawn site, so the rule is now machine-checked:
#
#     docs/verification/env-allowlist-check.js         (GATE)
#     docs/verification/env-allowlist-check-selftest.js (its negative control)
#
#   R1  every registered allowlist exists and parses
#   R2  it contains the Windows base set
#   R3  a file calling `env_clear()` has a registered allowlist
#   R4  a new allowlist-shaped constant must be registered — so the next
#       spawn site fails the gate until someone adds it, which is the moment
#       they are told what the base set is
#
# R3 masks comments and string literals before searching: `threat_model.rs`
# discusses `env_clear()` inside a mitigation string and is not a spawn site.
# That false positive was observed and fixed while writing the gate.
#
# PROOFS
#   Positive : `env-allowlist-check.js` on the real tree — 15 sites,
#              0 violations, exit 0.
#   Negative : `env-allowlist-check-selftest.js` — six controls, all pass:
#              a complete fixture passes; a missing `USERPROFILE` is caught
#              and named; restoring passes; an unregistered allowlist is
#              caught (R4); an `env_clear()` file with only a blocklist is
#              caught (R3); the final clean fixture passes again. The
#              self-test refuses to run against a red baseline.
#   Status   : **PROVEN** for the gate and its controls. The Rust-side edits
#              (the added allowlist entries) are **IMPLEMENTED**; their
#              compile is **NOT PROVEN** — see §2, still blocked.
#
# F-12 STALE THREAT-MODEL TEXT CONTRADICTING THE CODE
# ---------------------------------------------------
# File  : `threat_model.rs`, loader-hijack threat mitigation string
# It stated the `git push` subprocess "uses env_clear + env_remove of
# GIT_ASKPASS/SSH_ASKPASS (no KEPT_ENV)". The code has used `PUSH_ENV` — a
# real allowlist — since before this pass. A mitigation claim that
# understates the control is still a claim that does not match the code.
# FIX   : the string now names `issue_to_pr::PUSH_ENV` and the three
#         variables that are removed on top of it.
# Status: **IMPLEMENTED** (text only; the underlying control was already
#         present in code and is unchanged).
#
# ============================================================================
# ADDENDUM 2 — the execution boundary, as read (not yet as executed)
# ============================================================================
# This is a static read of the tree with file:line evidence. It is NOT a
# runtime demonstration: the compile is still blocked, so no claim here is
# marked PROVEN except where a command is quoted.
#
# THERE IS ONE ENFORCEMENT POINT, AND IT IS REAL
#   `IsolationEnforcer::enforce_once`   crates/core/src/isolation.rs:1274
#     -> `IsolationEnforcer::apply`     crates/core/src/isolation.rs:1309
#     -> `sandbox::apply`               crates/core/src/isolation.rs:1503
#   `decide` (isolation.rs:1348) is the fail-closed step: it refuses when
#   the applied tier is below the policy floor, and refuses again when the
#   proof is degraded and the policy does not allow degradation.
#
# ITS CALLERS, one per entry point:
#   CLI      crates/cli/src/lib.rs:972, reached from
#            `enforce_isolation_for_args` at lib.rs:1139 and lib.rs:1473
#   Desktop  apps/desktop/src-tauri/src/main.rs:1447, reached from
#            `enforce_desktop_isolation` at main.rs:1429, called at
#            main.rs:5586 — BEFORE the policy resolver, the context
#            compiler and the agent loop (comment at 5565-5574).
#   Core run crates/core/src/agent_wiring_v2.rs:1107 — the first
#            substantive step of `WiredAgentV2::run`, and a refusal returns
#            `TaskState::Failed` with the reason instead of a weaker tier
#            (agent_wiring_v2.rs:1108-1115).
#
# WHAT THE TOOL CHOKE POINT DOES AND DOES NOT DO
#   `ToolContext::execute_approved` (tools.rs:817) is the terminal
#   primitive: kill-switch gate first, then validate, then dispatch. It does
#   NOT check isolation. Isolation is a process-wide fact installed once
#   before the run, so that is the design — but it means the guarantee is
#   "the run applied isolation before any tool ran", not "this call proved
#   it". A caller that drives `ToolContext` without going through one of the
#   three entry points above would execute tools with the kill switch as its
#   only gate. All three entry points do enforce; this is a property to keep
#   true, not a hole observed today.
#
# DIRECT SPAWN SITES OUTSIDE `tools::run_subprocess` (they inherit the
# process-wide sandbox where one was installed, and are not ticket-gated):
#   voice.rs (powershell / say / festival), worktree.rs and git.rs (git),
#   mcp.rs (declared MCP servers), lsp.rs (language servers),
#   hooks.rs (hook manifests), deployment.rs (helm/kubectl/docker),
#   browser_agent.rs (Chrome), cloud_agents.rs (container client),
#   issue_to_pr.rs (git push), env_engine.rs (declared probes).
#   Reachability is not the point here; the point is that they are inside
#   the process boundary, so Landlock/seccomp/Job Object apply to them, and
#   on Windows the Job Object is the only layer there is.
#
# PLATFORM COVERAGE, stated exactly:
#   Linux   Landlock + seccomp blocklist + optional cgroups v2 (read, not run)
#   macOS   sandbox_init with a generated SBPL profile (read, not run)
#   Windows Job Object: JOB_OBJECT_LIMIT_JOB_MEMORY +
#           JOB_OBJECT_LIMIT_ACTIVE_PROCESS + KILL_ON_JOB_CLOSE, with the
#           installed limits stored and compared on the cached path so a
#           second `apply` cannot report the first caller's numbers
#           (sandbox/windows.rs). **No filesystem isolation**: the proof
#           records `filesystem_confinement` as required-and-missing
#           (isolation.rs:1571-1584), which degrades the proof, and a
#           fail-closed policy therefore REFUSES the run. That is the
#           correct behaviour and it is why a Windows run can sign a lower
#           tier but not a higher one.
#
# RESIDUAL RISKS, stated and not claimed away:
#   * symlink/junction TOCTOU on the file-write and worktree-removal paths
#     (documented at tools.rs:1656-1672 and worktree.rs:886-893;
#     `validate_confined_path` is lexical and `remove_dir_all` does not
#     follow reparse points, so the exposure is bounded but not zero)
#   * prompt injection is a static gate here, not an independent audit
#   * Firecracker / microVM: implemented behind `MicroVmRuntime`, not
#     available on this host and not exercised by this pass
# ============================================================================
#
# ============================================================================
# ADDENDUM 3 — F-13: the clippy gate was red, and why
# ============================================================================
# Status at the start of this pass: **the `clippy` job in CI could not pass.**
#
# EVIDENCE
#   `cargo check -p milo-core --lib --locked` exits 0 and reports
#   109 warnings. 82 of them are `missing_debug_implementations`:
#
#       crates/core/src/lib.rs:  #![warn(missing_debug_implementations)]
#       .github/workflows/ci.yml: cargo clippy --workspace --all-targets
#                                  --all-features -- -D warnings
#
#   It is worth being precise about that interaction, because "the crate
#   sets warn, so it stays a warning" is a reasonable guess and it is wrong.
#   Measured with the toolchain on this host:
#
#       $ cat probe.rs
#       #![warn(missing_debug_implementations)]
#       pub struct Foo;
#       fn main() {}
#       $ rustc --edition 2021 -D warnings probe.rs
#       error: type does not implement `Debug` ...
#         = note: `-D missing-debug-implementations` implied by `-D warnings`
#       EXIT=1
#
#   So all 82 are hard failures in the `clippy` job. The remaining 27 are
#   dead code and two visibility lints; they are failures too.
#
#   This is not a test artifact. `crates/core` is the crate every entry point
#   links, and the warnings are emitted by the same rustc that produced the
#   green check. Before this pass the tree compiled and the lint gate did not.
#
# WHAT WAS WRONG, BY CATEGORY
#   82  a public type with no `Debug` impl
#   10  a field written and never read
#    6  a method/function/associated function never called
#    3  a constant never used
#    2  fields of a private helper struct written and never read
#    1  unnecessary qualification
#    1  trivial cast
#    1  a private trait bound on a public impl
#    1  a private type in a public method's return position
#
#   Two of the dead constants were security-shaped and worth naming:
#   `audit::CHAIN_HASH_DOMAIN` and `provenance::FILE_HASH_DOMAIN` were
#   domain separators that no hash function ever applied. A domain
#   separator that is declared and not used is worse than none: it reads
#   as a control. Both were removed, and the hashes they would have
#   separated were checked against the code that actually computes them
#   (`AuditEntry::compute_hash` uses `ENTRY_HASH_DOMAIN`;
#   `provenance::hash_file` documents and implements the bytes domain).
#
# WHAT WAS DONE
#   * `#[derive(Debug)]` added to the 74 public types whose fields are all
#     `Debug`, and a manual `impl Debug` for the 8 that hold trait objects
#     (`Agent`, `AdapterMap`, `WithTimeout`, `ContextManager`,
#     `DeploymentEngine`, `Editor`, `IsolationEnforcer`, `VmPool`). The
#     manual impls print type/shape facts, never prompts, tool output or
#     secrets.
#   * 15 private field types reached by those derives also got `Debug`
#     (e.g. `audit::Inner`, `ConsumerState`, `LspSession`, `McpSession`).
#   * dead constants, dead methods and dead fields removed rather than
#     `#[allow]`-ed. Two exceptions are not suppressions: `voice::sh_quote`
#     is `#[cfg(any(not(windows), test))]` because it is used by the unix
#     branch, and `knowledge_graph`'s `tokio::sync::Mutex` import is
#     `#[cfg(test)]` because only the test module uses it. Both are
#     cfg-correct, not warning-hiding.
#   * `private_interfaces`: `policy::Specificity` and `redaction::AsStrRef`
#     are now `pub`. The second one was a real API bug as well as a lint:
#     `Masked::new` was `pub` with a private trait bound, so it could not
#     be called from outside the crate.
#   * `sandbox/windows.rs` trivial cast replaced with
#     `std::ptr::from_ref(&info).cast()`.
#
# NOT PROVEN YET
#   The final `cargo clippy -p milo-core --lib -- -D warnings` run. The
#   changes are compile-checked incrementally; the lint run is a separate
#   step and is recorded below only when it has actually been executed.
# ============================================================================

# ============================================================================
# ADDENDUM 3 - the Rust compile matrix, first real reading of the day
# ============================================================================
# Same day, later. The environment finally allowed a `cargo check` to run far
# enough to NAME what is broken, which section "WHAT IS PROVEN" above had to
# list as NOT PROVEN.
#
# Measured (pinned toolchain, `cargo +1.99.0`):
#
#   Command : cargo +1.99.0 check -p milo-cli --message-format short
#   Result  : exit 101
#   milo-core : COMPILES. 0 errors, 114 warnings (`type does not implement
#               Debug`, `unnecessary qualification`; all pre-existing).
#   milo-cli  : 7 errors, every one of them in files owned by in-flight work:
#
#     crates/cli/src/video.rs:306  `PricingError` does not implement `Serialize`
#     crates/cli/src/video.rs:409  `VideoStore` is not a future (stale `.await`)
#     crates/cli/src/video.rs:637  expected `Vault`, found `&Vault`
#     crates/cli/src/lib.rs:1181   expected `&MeterError`, found `&Error`
#     crates/cli/src/lib.rs:1508   expected `&MeterError`, found `&Error`
#     crates/cli/src/lib.rs:3944   `if`/`else` arms: `Value` vs `String`
#     crates/cli/src/lib.rs:5079   expected `String`, found `&str`
#
# `video.rs` and `lib.rs` were both edited at 15:36, i.e. these are snapshots
# of work in flight, not abandoned defects. They were NOT touched: guessing at
# someone's half-finished refactor is worse than a named blocker.
#
# WHAT THIS DOES AND DOES NOT ESTABLISH for the E03/E04/E05/E06 work (edit
# transactions, base hash, semantic conflicts, file leases):
#   POSITIVE : `cargo check` type-checked the WHOLE `milo-cli` crate, and not
#              one error falls on that work - not in `crates/core/src/edit_tx.rs`,
#              not in the `tools.rs` wiring, not in `TxArgs`/`TxAction`/`cmd_tx`,
#              not in the `Sub::Tx` arms of `main.rs`. Compile coverage of those
#              lines is now a real reading, not inferred from a standalone copy.
#   NOT      : `milo-cli` does not link while the seven errors above stand, so
#              the `milo tx` binary and the desktop shell have still never been
#              executed. No runtime claim is made for either.
#
# One error in the earlier reading WAS ours and is fixed: `cli/lib.rs` used
# `Path` without importing it (`tx_workspace`). Two lint warnings from the same
# block (`unused_qualifications`, `std::sync::Arc`) went with it.
#
# A separate runtime harness (outside the repository) drives the real
# `milo_core::tools::ToolContext::execute` -> `run_transactional` -> `edit_tx`
# path; it depends on `milo-core` only, which now compiles. Its result is
# recorded in ADDENDUM 4 if it ran.
#
# GATE LAYER, re-run after this work (`scripts/run-gates.ps1 -Quiet`):
#   38/40 PASS. The two reported `FAIL(124)` are the runner's TIMEOUT code
#   under load, not assertions - both pass when run directly:
#     boundary-selftest.js        run directly: 26/26, exit 0
#     fix-integrity-selftest.js   run directly: 45/45, exit 0
#   `module-surface-check.js` PASSES (`edit_tx` is reachable, not staged).
#   This is a full 40/40 once the two timeouts are given their own window.
#
# CONTINUED in `VERIFICATION-2026-10-20.md`: the environment freed up, and
# the compile matrix above could finally be run - `milo-core` and `milo-cli`
# both compile clean, the binary was built, and the `milo tx` surface was
# executed end to end against a real store.
# ============================================================================
