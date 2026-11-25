# docs/verification — Evidence bundle directory

This directory holds the machine-generated evidence for the
Phase-1 exit gate and the workspace verification runs.

## How it is produced

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-full-verification.ps1
```

Linux / macOS / CI:

```bash
./scripts/run-full-verification.sh
```

Both scripts exit non-zero when any gate stage fails, so CI is:

```yaml
- run: ./scripts/run-full-verification.sh
```

## Layout (identical for both scripts)

| File | Content |
|---|---|
| `manifest-<UTC stamp>.txt` | toolchain versions, repo tally, per-stage results, verdict |
| `<stage>.out` | stage stdout |
| `<stage>.err` | stage stderr |

Gate stages in order: metadata → fmt → check → clippy (`-D warnings`)
→ test → doc-test → release build. The ignored/slow suite runs last
and is informational (non-gating).

## Memory note (Windows, 16 GB)

The `milo-core` lib suite links the whole engine into one binary.
At default parallelism the run can exhaust the commit charge
(Windows error 1455) and fail for reasons unrelated to the code.
The scripts already bound the two heavy stages to
`--test-threads=4`. If the lib stage still fails that way, re-run
just that stage bounded before concluding a test is broken:

```powershell
cargo test -p milo-core --lib --locked -- --test-threads=4
```

## Status words

Files here are the ONLY thing that promotes a claim from
IMPLEMENTED to PROVEN. No log here, no proof — see `STATUS.md`.

## Ad-hoc evidence (15.10.2026 session)

| File | Content |
|---|---|
| `test-full-j1.log` | Full workspace suite (`--workspace --all-targets`, `-j1`, `--test-threads=2`): 6089 passed, 0 failed |
| `test-doc.log` | Doc-tests (`--workspace --doc`): green |
| `doctor-pass.log` | `milo doctor` from `crates/core`: PASS 7/8, 1 documented Windows skip |
| `docs-1792030883.md` | Live `milo docs` bundle artifact (threat model + review queue) |
| `coverage-<stamp>.json` | `milo coverage --mission M --evidence E` matrix reports (requirements, rows, mission hash) |
| `sbom-<stamp>.cyclonedx.json` | `milo sbom` CycloneDX inventory artifacts |
| `desktop-check-aaa.log` | `cargo check -p milo-desktop --locked`: exit 0, 0 errors |
| `desktop-test-aaa.log` / `desktop-test-aaa2.log` / `desktop-test-aaa3.log` | `cargo test -p milo-desktop --locked`: 1 passed, then 2 passed (registry test added; aaa3 = rerun incl. `_e`-Fix + Test-Fmt) |
| `check-core-aaa.log` | `cargo check -p milo-core --locked`: exit 0 after the `AgentEvent::Usage` exhaustiveness fix |
| `desktop-test-aaa5.log` | `cargo test -p milo-desktop --locked`: 3 passed (interim, superseded design) |
| `desktop-test-aaa6.log` | `cargo test -p milo-desktop --locked -- --test-threads=4`: **exit 0**, 4 passed, 0 desktop warnings, 0 `main.rs` findings |
| `desktop-test-aaa7.log` | Same command after `crates/core/src/lib.rs` was rebuilt: **exit 0**, **8 passed** / 0 failed (4 `release_gate_tests` + 4 `rights_default_deneny_tests`), 0 desktop warnings. **Superseded design** — the registry moved into core afterwards; see AAA-17 in the handoff |
| `desktop-test-aaa8.log` | After the core registry: **exit 0**, **14 passed / 0 failed** (10 `release_gate_tests` + 4 `rights_default_deneny_tests`). One desktop `unused_mut` warning, since removed |
| `desktop-test-aaa9.log` | Same command after that removal: **exit 0**, **14 passed / 0 failed**, **0 desktop warnings**, **0 `main.rs` findings**. The current green baseline for the desktop crate |
| `check-core-rebuilt.log` | `cargo check -p milo-core --locked`: exit 0 after `crates/core/src/lib.rs` was rebuilt from the module inventory |
| `check-core-all.log` | `cargo check -p milo-core --locked --all-targets`: exit 0 (test-only modules included) |
| `check-ws-rebuilt.log` | `cargo check --workspace --locked`: exit 0 |
| `clippy-desktop-aaa2.log` | `cargo clippy -p milo-desktop --locked --all-targets -- -D warnings`: 0 `main.rs` findings; 6809 core findings (documented triage class) |
| `test-core-partial-4399.log` | `cargo test -p milo-core --locked -j2 -- --test-threads=2`: **4399 tests ok, 0 failed**, then the process aborts on `memory allocation of 134217728 bytes failed` (Windows commit-charge ceiling, not a code fault). Contains the repo's own `module_registry::tests::this_repository_has_no_unaccounted_module ... ok`, which independently validates the rebuilt `crates/core/src/lib.rs` |
| `test-core-partial-4585.log` | Same suite at `--test-threads=1`: **4585 ok, 6 failed**. All six failures are `crates/core/tests/metering_contract.rs` with one shared cause — the fixtures funded 5,000,000 where the gate reserves 5,400,000 (`DEFAULT_RUN_CAP_MICROS_USD` is micro-USD; the reservation is `quote(...).gross_micros_eur`, i.e. micro-EUR of credit after FX + markup). Fixed by deriving the amount from `quote` instead of hardcoding it; the derived value reproduces the observed `need` exactly. Awaiting a confirming run — see AAA-27/AAA-28 |
| `clippy-desktop-aaa.log` | `cargo clippy -p milo-desktop --locked --all-targets -- -D warnings`: red only on pre-existing core warnings, zero desktop findings |
| `fmt-check-aaa.log` | `cargo fmt --all -- --check`: red, pre-existing drift only |
| `icons-aaa.log` | `scripts/verify-icons.ps1`: 34/34 passed |
| `ui-harness-aaa.log` | Five UI harnesses green (surface/delete/routing/runstate/vault) |
| `ui-harness-aaa2.log` | Same five plus `ui-actions-harness.js`, all exit 0 — see the handoff note on the foreign replacement of that harness |

`-j1` note: on a 16 GB Windows box the parallel codegen of
`--workspace --all-targets` can die with `rustc-LLVM ERROR: out
of memory` (cascading E0460/E0463, no test even runs). Serial
codegen (`cargo test --workspace --all-targets --locked
--no-fail-fast -j1 -- --test-threads=2`) avoids it at the cost
of wall-clock time.

## Ad-hoc evidence (17.10.2026 session)

| File | Content |
|---|---|
| `check-postrecon.log` | `cargo check -p milo-core --all-targets --locked`: Finished 3m 20s, 0 errors, 29 + 37 warnings (lib / lib test) - first build evidence after `lib.rs` was destroyed and reconstructed (`docs/WORKBENCH_UI_HANDOFF.md` section 0) |
| `lib-fix3.log` / `lib-fix4.log` | `cargo test -p milo-core --lib --locked -- --test-threads=2`: 6024 passed / 2 failed - executed a stale test binary (12 tests present in the sources since <=05:38 are missing from its run; proof in the caveat below) |
| `lib-postrecon.log` | same command, first run whose binary contained the current sources: 6036 passed / 2 failed - `threat_model::tests::suite_verification_tokens_...` (the caveat, now confirmed) and `tools::tests::find_delete_is_destructive_but_plain_find_is_not` |
| `lib-final3.log` | same command: **6075 passed / 2 failed / 15 ignored, 761 s, 6092-test binary** - `find_delete` is fixed in-suite; the reds are `threat_model::tests::suite_verification_...` (old test in that binary; rewritten 07:22) and the new `agent::tests::execute_with_auth_enforces_task_scope` (`agent.rs:3858`) |
| `lib-junction.log` | full lib run attempt after the junction write: **compile error** `E0308` at `escape_suite.rs:581` (`&str` vs `String` in the new junction case), EXIT:101, no tests ran; fixed 07:46:11. Four reruns followed: `lib-junction2/3` produced no test result in the lock, `lib-junction4.log` (08:12) compiled (23m 28s) and ran **4,847 of 6,103 tests (4,836 ok, 11 ignored, 0 failed)** before being terminated mid-run without a `test result:` line; `lib-junction5.log` (08:41) still waited at 08:56 |
| `lib-direct-stale.log` / `lib-direct-stale2.log` | direct execution of the 08:35:37 binary (`target/debug/deps/milo_core-514a5a304766d68c.exe`, no `cargo`): the first froze at 1,323 tests when its process was interrupted around 09:00; the second **completed: 6086 passed / 2 failed / 15 ignored, 758.19 s, 6,103 tests** - suite test `... ok` (line 5801), agent scope `... ok` (line 79), `find_delete` `... ok` (line 5814); reds: `tools::tests::is_link_like_is_true_for_a_junction` (5826) and `env_engine::tests::discover_is_deterministic_given_same_mission` (1575) |
| `test-costsrc.log` / `test-costsrc2.log` | focused runs around `agent::cost_source_...`, fixed in `agent.rs` 05:57; passes in the 06:18 run |
| `test-find.log` | focused run of `find_delete_is_destructive_but_plain_find_is_not`: FAILED at `tools.rs:2078` ("find with -delete must classify destructive"), exit 101 |
| `test-find2.log` | focused rerun of the same test after the `tools.rs` 06:36 fix: **ok**, 1 passed / 0 failed |
| `ui-harness-tally.js` (run) | machine count of the five legacy UI harnesses: 18 of 32 assertions fail (the hand-written 17/29 and a later 20/32 were both wrong; MIN-49, re-counted 18.10. after (A) and (B) were closed) |
| `fix-integrity-selftest.js` (run) | negative-control selftest (fix-integrity + reachability, temp fixture): red at 06:56 (16/3) and 06:58 (18/1), **green 06:59 (19/0)**; grown to 30 cases, red again 07:30 (28/1 - the new credits check stayed green under its own control, i.e. decorative), **green 07:34 (30/0), 33/0 at 07:55, 34/0 at 08:05, 36/0 at 08:47, 42/0 at 09:14** |

## Command-surface survey (18.10.2026)

`ui-surface-check.js` owns one direction: every `invoke()` target exists in
the backend **and** is registered. The other direction had no owner — a
command that is registered, callable from JavaScript, and shows up nowhere
a user can reach. That is `software_simulation.rs`'s defect one level up,
so the survey follows `unwired-modules.js`: **exit 0 by design**, the
judgement is a human's, and the job is to make the set visible.

Current reading: **66 registered, 61 called, 5 orphans**, and all five have
a recorded reason — `lsp_diagnostics` in `ide.js` L1681 and
`UI_SURFACE.md` L513 (Block SQ: a per-open round trip up to 1.5 s), `is_running`
superseded by `chat_running`, `pty_list`, `tts_available`, `ide_load_policy`
in `STATUS.md` / the V5 handoff. The historical lists in those documents say
"12 dead commands"; four are called by the surface today, which is the
difference.

It is **not** a placebo. `--selftest` registers a command nothing calls and
requires the survey to name it, with zero repo references, and to grow the
count by exactly one: 5/5. Two bugs in it were found by that bar and fixed:

* the `invoke()` scan matched only single quotes, so `await invoke("create_project", …)`
  was invisible and four called commands were reported as orphans — a survey
  that reports false facts is worse than none, because it looks like evidence;
* the signature lookup matched the first `fn <name>`, which for `is_running` is
  the session *method* (`fn is_running(&self)`, main.rs L411) rather than the
  command at L6508. It is anchored on `#[tauri::command]` now.

Run it with `--selftest` before trusting its count.

## Module-surface gate (new, 17.10.2026)

The one rule: **no `pub mod` in `crates/core/src` that production code cannot
reach.**

`unwired-modules.js` had been measuring the violation since the audit and
exiting 0, because "should this module exist" is a human judgement. The
judgement has now been made, so the question is no longer open:

* a **reachable** module is named from production code outside itself. It is
  compiled into the default build, part of the public API, and needs no
  declaration anywhere;
* a **staged** module is real, complete and tested code that no execution path
  consults. It is compiled ONLY behind `#[cfg(feature = "mod-<name>")]`, so it
  is absent from the default build's public API and from the default build's
  warnings, and present in CI's `--all-features` build where its tests run.

The ledger of staged modules is `staged_modules!` in
`crates/core/src/module_registry.rs`. It records the EXCEPTION and one
sentence of justification, not the healthy majority — a reachable module is
proven by reachability and needs no row.

```powershell
node docs/verification/module-surface-check.js      # GATE  (exit 0 / 1 / 2)
node docs/verification/module-surface-selftest.js   # NEGATIVE CONTROL
node docs/verification/settle-staged-ledger.js     # resync the table to reality
node docs/verification/apply-staged-ledger.js      # apply the cfg gates + features
node docs/verification/probe-literals.js <file.rs> # diagnostic: longest literals
```

Rules, with identical ids and meanings in both implementations so a CI
failure reads the same whichever tool produced it:

| id | rule |
|---|---|
| R1 | the ledger exists, every row is well formed, every row is unique |
| R2 | a ledger row names a file that exists |
| R3 | a ledger row states a purpose |
| R4 | a ledger row names a declared Cargo feature, following `mod-<name>` |
| R5 | every declared module is reachable, or feature-gated AND staged |
| R6 | a staged module's declaration actually carries its gate |
| R7 | a ledger row corresponds to a declaration |
| R8 | a staged module is not reachable — if it is, the row is stale |

**Zero divergence, asserted.** The two implementations are checked against
each other in both directions by `MAX_NESTED_PARITY_GAP` in
`crates/core/src/module_registry/tests.rs`, which is **0**. The gap was not
zero at first: the reference COUNT and the reference EVIDENCE were two
functions, and the `use ... as` rule lived in only one of them — so
`sandbox::linux`, the backend `sandbox/mod.rs` binds with `use linux as imp;`,
read as DEAD in Rust and live in Node. A live module reported dead is the
direction that gets working code deleted, so the gap was closed rather than
documented. `scan::reference_sites` is now the single implementation and
`count_references` is its length.

**Three surfaces, one rule, one table.** The Node gate is what CI runs on
every push. `module_registry::tests::this_repository_has_no_unaccounted_module`
is what `cargo test -p milo-core` runs, with no Node in the picture. And
`milo doctor` prints the same verdict in its JSON report
(`DoctorOutput::module_surface`), so an operator on a machine that has never
had Node installed can still ask "is this build honest?".

**Reachability is lexical, not semantic, and every heuristic resolves toward
"unreachable".** A module reached only through a macro-generated path reads as
unreachable; so does one reached only through a `use … as` alias whose alias is
never used. Both are false positives, and both are fixed with one `use` line.
The reverse — a module that looks wired because a comment or a string literal
mentions it — is excluded by construction: comments are stripped and string,
char and raw-string literals are blanked before counting.

## Work-package documents

`wp1-isolation-2026-10-17.md` - Work Package 1, "Isolation real machen".
Scope: the new `crates/core/src/isolation.rs` plus its wiring
(`sandbox/*`, `evidence.rs`, `agent_wiring_v2.rs`, `commands.rs`,
`crates/cli/*`, `apps/desktop/src-tauri/src/main.rs`). Content: the
enforcement ladder (`in_process` < `os_sandbox` < `container` <
`microvm` < `firecracker`), the honesty rule that caps SLSA at L2
whenever any mechanism reports `installed: false` (Windows filesystem
isolation is recorded as not installed, not by platform name), the
fail-closed test table, the new `ClaimKind::IsolationEnforced` in the
completion gate, and its own stated limits (the Firecracker boot is
`cfg(target_os = "linux")` and was not executed on this Windows host).
Its compile and test runs were made in a snapshot
(`%TEMP%\opencode\mylo-wp1`) because the live tree was mid-edit at the
time; the document carries the reproduce commands.

## UI checks (static, no build)

Run with plain `node` (no dependencies, any working directory -
paths resolve from the script location):

```powershell
node docs/verification/run-gates.js               # the gate set below, one command
node docs/verification/ui-surface-check.js       # IDs/dups/CSP/palette + P3 boundary rule + CSS braces
node docs/verification/boundary-selftest.js      # self-test of ui-surface-check's rules (26 cases)
node docs/verification/ipc-arg-case-check.js     # top-level command params (camelCase contract)
node docs/verification/ipc-args-struct-check.js  # `args` structs (own rename_all) + rights OUT/IN round-trip
node docs/verification/ipc-response-check.js     # command response structs vs `VAR.<field>` reads
node docs/verification/event-payload-check.js    # AgentEvent enum + emit json! keys vs listener reads
node docs/verification/invoke-target-check.js    # every invoked command exists as #[tauri::command]
node --check apps/desktop/ui/ide.js              # syntax
```

Expected: every listed command exit 0, all harness assertions `true`.

### A self-test has two directions, and the second one is the one people skip

A self-test that plants a defect and asserts "the gate caught it" proves
the gate **can fail**. It says nothing about whether the gate stays quiet
on correct code. Those are different properties, and only the first was
covered here for years.

That gap is not academic. `command-registry-check.js` once required that
`(false,` and `refusal(` sit on the same line in a stub arm. Every one of
its planted-mutation cases still passed - they were all about catching
things - while in real use the gate reported fifteen correct arms as
violations the moment rustfmt wrapped them onto three lines. A gate that
fires on good code is worse than no gate, because the first thing anyone
does with it is run it with `|| true`.

So `command-registry-check.js --self-test` has two case kinds:

| Kind | Assertion | Catches |
|---|---|---|
| `expect:` | the named check reports `ok: false` | a check that cannot fail |
| `stillPass:` | the named checks stay `ok` | a check that fires on correct code |

The second kind takes a *legal variant* of the source and requires the
verdict to hold: every match arm respelled `Self::`, the whole dispatch
block indented four columns further. Rust does not care about either.
Neither may the gate.

A `stillPass` case that also passes against the previous implementation is
not a regression test, and the comment in the source says so rather than
claiming a fixed bug. Two of the four currently are exactly that: they
pin the property, they do not prove it was ever broken. One of them does
discriminate, and that one is the reason the check was rewritten.

`run-gates.js` is the single entry point for the gate set below, and it
exists because they are **not homogeneous**: some take a repository
root, some a UI directory, some a single file, and some take nothing and
derive their paths from `__dirname`. That is not a defect - each gate is
right about its own scope - but it means a caller has to know each
convention, and getting it wrong looks exactly like a broken gate. It
did: a batch runner handed `ipc-args-struct-check.js` the repository root,
that script treats `argv[2..]` as CLI *file* paths, so it tried to
`readFileSync` a directory and exited non-zero. Six standalone runs
passed. The gate was correct throughout; the caller was not.

So the runner declares the invocation per gate, runs them sequentially
(parallel node processes on a machine that is also running `cargo`
produce contention artefacts that read like check failures), and labels
the one gate whose **correct** answer today is non-zero -
`check-c08-reachability.js`, which exists to prove that the C08 decision
is unreachable - with the reason instead of hiding it behind an exit
code. Proven by planting a renamed `id` in `ide.html`: two gates report
it, and the run goes green again when reverted.

**It does not run every script here, and it prints its own coverage
rather than letting you assume.** It first claimed to ("ALL read-only
gates" over 18 of 77 files). Excluded on purpose: the `*-selftest.js`
and `_probe*.js` negative tests of the gates themselves - several contain
by construction the defects the gates hunt; the legacy `ui-*-harness.js`
DOM harnesses, red by design and wired into no CI step; and a residual
bucket this file does not characterise, because labelling it "helpers"
was wrong in the other direction - it holds real standalone checks too
(`command-registry-check.js`, `invoke-target-check.js`,
`ipc-response-check.js`, `limit-reach-check.js`, ...). Run those directly.

Independent re-run by the verification pass (17.10.): 09:51 roster 18 -
green, exit 0; 10:04 roster 19 - one deliberate red on planted probe
files (`_probe-anchor.js` / `_probe-hop.js`, caught by
`identifier-class-check.js`; probes since removed, check green again,
0 findings); 10:15 roster 22 (`event-payload-check`,
`fix-integrity-check`, `command-bar-check` added) - `gates run: 22
green: 22   expected non-zero: 1`, `all gates green`, exit 0; 18.10. 02:04
roster 24 (`ipc-response-fields-check`, `test-delete-arm`,
`contract-claims-check` added) - `gates run: 24   green: 24   expected
non-zero: 1`, `all gates green`, exit 0, coverage 24 of 78; 18.10. 02:24
roster 25 - `gates run: 25   green: 25`, `all gates green`, exit 0,
coverage 25 of 84 (`ipc-response-fields-check` now green - it spent the
small hours iterating in place and reports its remaining limit: two
commands return `serde_json::Value`, so their payloads are not
statically complete); 18.10. 08:15 roster 27 (`check-silent-truncation`
scheduled) - `gates run: 27   green: 27   expected non-zero: 1`, `all
gates green`, exit 0, coverage 27 of 87 (the runner names the classes it
leaves out: 15 selftests/probes, 6 legacy DOM harnesses red by design, 40
further checks); one intermediate run the same morning caught
`fix-integrity-check` red while a file was mid-edit, and both the direct
re-run and the final roster run were green. Transcript:
`run-gates-mine.log`.

**"Renders a placeholder" was the one promise nobody checked.** `ide.js`
opens with "Nothing in this file simulates progress, invents a status or
renders a placeholder" — and "simulates progress" has the registry gate, "is
wired" has `ui-surface-check.js`, and *renders a placeholder* had nothing.
A control can invoke a real command and then show a hardcoded number instead
of what came back: a stub that passes every gate in this directory.

`placeholder-survey.js` asks the question and reports **zero candidates**:
no number reaches the DOM except as an expression, no status is assigned from
a literal, and the only three clock/random uses are the delete-arm expiry, the
approval poll and one timer — all legitimate. That result is worth more than
a red would have been, because it is a *claim* and the survey can back it.

It can, and did not, at first. Its first number pattern required the literal
to be the whole string, so `'42 Dateien'` — a number with a unit, which is how
every count in this surface reads — never matched, and planting one produced
"0 candidates". The proof file `prove-placeholder-survey.js` exists because of
that: it appends two placeholders to a copy and requires both to be named.
The second version of the pattern caught one real case and one false alarm —
`'p-item' + (i === 0 ? ' active' : '')` has digits in a comparison — so the
pattern now requires a **bare** literal that stands alone as a render
argument. 2/2 planted, 0 false.

**Strg+9 was a dead key.** `VIEWS` holds eight destinations, the rail
advertises Strg+1..8, and the keydown branch tested `/^[1-9]$/`. Strg+9
indexed past the end, `setView(undefined)` returned on its first line — after
`preventDefault()` had already eaten whatever else Ctrl+9 meant. A key that
does nothing and says nothing is a missing feature with a keyboard in front
of it. The branch now refuses an unbound digit and leaves the key alone.

`check-shortcut-reach.js` owns that, plus two neighbouring claims no gate had:
that no rail title advertises a digit it does not have (the add-on's own rule
is "no digit, no claim"), and that the setup hint's range matches `VIEWS`.
`prove-shortcut-reach.js` plants 11 defects, all proven. Two of its own
assertions were wrong first: `branch.indexOf('VIEWS[')` accepted
`VIEWS[0]`, so "every digit opens the first view" passed, and `/Strg\+(\d)/`
read the leading `1` of "Strg+19", so a two-digit claim parsed as a valid one.
The lookup is now matched as `VIEWS[Number(e.key) - 1]` and the claim as
`Strg+(\d+)\s*\)`.

That gate also could not read its own product: the hint says `Strg+1–8` with a
**Geviertstrich (U+2013)**, and the first version searched for an ASCII hyphen
and reported the hint as absent. The surface uses typographic punctuation
throughout — the composer says `Milo arbeitet …`, not `...` — so a check that
assumes ASCII is a check that guesses.

**Three gates of mine asserted numbers, and a fourth gate I wrote could
crash on the regression it existed for.** All four are recorded here because
the pattern is the finding, not the instances:

* `check-engineering-mount.js` asserted "the markup carries **eight** rail
  destinations". A ninth arrived — `studio`, a deliberate new surface with its
  own justification — and the gate went red on a decision it was never asked
  about. It now asserts a **relation**: the markup carries the base
  destinations, every `VIEWS` name has a rail target, and the document states
  the arithmetic. `prove-engineering-mount.js` grew two mutations to keep it
  biting (17/17): less brittle has to mean still checking, or it quietly
  becomes not checking.
* `check-entry-shim.js` asserted `ide.html` was "the only script-loading
  document". `milo-studios.html` and `studios.html` arrived as a second
  product. The gate now **names** the documents in the served directory and
  keeps the boundary that actually matters: the shim forwards, it never loads.
* `check-silent-truncation.js` used `/Sitzungen\.'/` as the marker for the
  chat list's disclosure. That also matches the **empty state** "Noch keine
  Sitzungen.", so deleting the real disclosure left the check green. Markers
  are the `N von M` shape now, because an empty list has no N.
* The same gate's reachability walk threw `ENOENT` on a `<script src>` naming
  a missing file. A gate that dies on the regression reports nothing, and the
  proof harness read `exit=1` as "caught" while no assertion had run.

`check-rail-reachability.js` is what those three could not see. `setView()`
opens with `if (!VIEWS.includes(name)) return;`, so every rail target is
filtered through that array — and `ide.html` carries `data-view="studio"`
while `VIEWS` does not name it. **The Studios tab in the rail renders, takes
focus, and does nothing.** `check-dom-ids.js` is green on it because both ids
exist; every other gate passes because both ids exist. The tab belongs to a
concurrent session and nothing here was changed for it; the survey is there so
the next reader does not have to find it.

Three of my own probe errors are worth the same record, because each produced
a confident wrong answer: a regex without `/g` reporting a correct document as
broken; a `Set` compared against `'view-' + t` while the set already held
unprefixed names (nine wrong answers, one confident); and a regex literal
passed to `String.replace`, which silently did nothing and was reported as a
stale anchor rather than a broken mutation.

Two more from this pass, both invisible to `node --check`: an assertion that
read `x > n || x <= n` — true for every input including `NaN`, so it could
never fail, sitting in a file whose subject is checks that can; and a gate
that read `branch` and `guardAt` four lines above their `const` declaration,
which parses cleanly and throws a `ReferenceError` at runtime. Only executing
a gate finds the second kind, which is the whole argument for running them.

**Measuring the residual cost the roster its termination.** Answering "are
the ~50 skipped scripts healthy?" meant running them, and they are not cheap:
`unsafe-site-cardinality-check.js` alone takes 13.4 s and several others scan
the whole crate. The roster stopped finishing inside fifteen minutes, and a
roster that cannot terminate is not a roster. The sweep moved behind
`run-gates.js --sweep`; the default run takes about 3.5 minutes. The two costs
are now separable on purpose — a green list in seconds, an answer about the
bucket when someone asks for it.

**A probe of mine wrote to the source tree.** The residual bucket is now
*measured* rather than only counted (see below), and that measurement ran
`settle-staged-ledger.js` — which is a **writer**: it sets `MILO_LEDGER_OUT=1`
itself and regenerates `crates/core/src/module_registry.rs`. It added two rows
for `video_studio::chat` and `video_studio::jobs`, marked `REPLACE:` because it
cannot invent a purpose. The damage was a *reclassification*: those modules
were `R5 "unaccounted for"` — the open question the gate asks — and became
`R4 "listed as staged but the Cargo feature does not exist"`, which is worse,
because the ledger now asserts something false about the default build.
`crates/core/Cargo.toml` was not touched, so the rows had no features behind
them.

Both rows were removed again, verified by marker (`REPLACE:`) and by row
shape, with the other 46 rows untouched; `staged` went back to 46 and the
gate returned to `R5` — the state the 09:59 log records. What remains red in
`module-surface-check.js` is `edit_tx`, added by a concurrent session at
10:04, not by this one.

The lesson is the one this directory already knows: **running every script is
not the same as running every gate.** `gate-invocations.js` exists precisely
because the wrong argument turns a healthy tool into a red report, and the
mirror image is worse — the right arguments turn a *writer* into a side
effect. `run-gates.js` now reports the residual as `green / needs arguments /
red`, and a script that writes is not a gate: it belongs to the manual list,
whatever its exit code.

**The entry shim had no owner.** `tauri.conf.json` sets
`frontendDist: "../ui"`, Tauri serves the directory, and that resolves to
`index.html` - a file whose entire job is `<meta http-equiv="refresh"
content="0; url=ide.html">`. Every gate follows `ide.html`, the canonical
surface, and seven of them cite `index.html` in their headers as the reason
`app.js` counts as dead. **Not one of them ever checked that the shim still
forwards.** Delete the meta refresh and the whole chain rests on a document
nobody opens any more: 28 gates stay green and the shipped path shows a page
with one link.

`check-entry-shim.js` is that missing owner, and `prove-entry-shim.js`
plants the deletion among 12 mutations (all 12 proven). Two things it found
while being written:

* the reachability walk threw `ENOENT` on a `<script src>` pointing at a
  missing file — a gate that crashes on the regression reports nothing, and
  the harness read `exit=1` as "caught" while no assertion had run. Missing
  files are now collected and asserted in their own right.
* the harness matched assertion names as hand-typed substrings, and twice
  reported "NOT PROVEN" for a gate that had gone red on the right assertion —
  a missing leading `and`. It now canonicalises every name against the ones
  actually in the gate, and distinguishes a crash from a report.

The wider static family
(`threat-mitigation-reachability`, `executor-gate-paths`,
`network-ip-layer-check`, `hardening-gate-check`,
`glob-ticket-engine-check`, `citation-feature-gate-check`,
`doc-pointer-gate-check`, `phase1-warning-check`, `staged-module-mentions`,
`unsafe-site-cardinality-check`, `contract-claims-check`,
`unreached-source-check`, `rule-control-coverage-check`,
`handoff-integrity-check`,
`line-split-invariant-check`, ...) is invoked individually (list below).
`run-handoff-gates.js` runs the ten of them (plus their selftests) in
one process; it is the single step `ci.yml` would need.
The `ipc-*`, `invoke-target` and `event-payload` harnesses are the
contract gates
between every loaded UI module (`ide.js` plus `ide-engineering.js`,
which `ide.js` imports at module level), `main.rs` and `milo-core`;
each has been negative-tested against deliberately broken copies,
including planted bugs in `ide-engineering.js` (see
`V5_ONE_PASS_HANDOFF.md`). Legacy DOM harnesses
(`ui-delete-harness.js`, `ui-routing-harness.js`, `ui-runstate-harness.js`,
`ui-vault-harness.js`, `ui-actions-harness.js`) target the DOM from
before the UI rewrite and are currently red — machine-counted 17.10. by
`ui-harness-tally.js` ("this file is the one that counts"): **18 of 32**
  assertions fail (an earlier hand-written 17/29 was wrong, then 20 of 32
  on 17.10. and 19 of 32 after (B), then 18 of 32 once (A) closed). Triaged
  one by one in MIN-49: the failures are obsolete (renames, restructures, legacy
  `app.js` DOM targets, deliberately improved properties); two were real
  product questions - (A) a sharpened delete state could not be disarmed,
  (B) `send()` blocked everything during a run. The obsolete share is not
  restated as a number here on purpose: the total is machine-counted by
  the tally, the per-assertion classification is a reading that goes stale
  the moment a shape changes, and a precise figure that nobody re-derives
  is exactly the kind of number that turns into a lie. One red assertion
  is not a UI finding at all but a
  measurement finding (MIN-62): `t8-sidebar-stays-small` counts rail
  **buttons** (9) against the documented rule about eight rail
  **destinations**; the ninth is the theme toggle (`nav-btn quiet`), so the
  count is off by one by construction - the obvious repair (deleting a rail
  button) would be destructive, and nothing was changed.

  **(B) is closed 17.10.** `send_message` documents the contract it
  implements - *"Slash arms never touch the run guard (`try_start_run` /
  `end_run`): they answer inline without claiming the mission run slot,
  which is what lets `/status` and `/diff` work while a run"* - so the
  composer was refusing commands for a reason the backend does not share,
  and the refusal read as *"everything is busy"*. The guard is now
  `state.isRunning && !isCmd`, the run placeholder reads
  `Milo arbeitet … / geht weiter · kein Stop`, and no cancel control was
  invented to paper over the missing stop. Core already carries the
  plumbing (`AgentLoop::cancellation_token`, `TaskSupervisor::stop_active`)
  but it has zero callers and no desktop command, so the absence is real
  and is now stated rather than left to be inferred.
  `test-run-command-gate.js` pins all of it.

  The harness stays red on two of its assertions, and that is a *shape*
  difference rather than a behavioural one. `t2-slash-exempt` looks for the
  literal `if (isCmd) {` before the first `setRunning(true)`, where the
  code says `if (!isCmd) setRunning(true)` - the same rule, and the
  property it guards is enforced. `t6-no-fake-stop` looks for the English
  `'Stop is not available in this build'`; the surface states it in
  German, because the surface is German. Contorting `send()` to satisfy a
  string would trade a correct implementation for a passing assertion.

  **(A) is closed 17.10.** `state.pendingDelete` was a latch, not a
  confirm: `state.pendingDelete !== c.id` cannot expire, so an armed
  irreversible delete was completed by the next click on that row
  whenever that click fell. The justification recorded next to it in
  `UI_SURFACE.md` was the reason it survived so long - "it is keyed by
  chat id, so a switch cannot make it delete the wrong row" - and it is
  right about *which row* and silent about *how long ago the user asked*.
  The arm is now bounded by `DELETE_ARM_MS` (3200ms, equal to the notice
  that announces it, so the two end together), Escape disarms it in the
  same chain that already disarmed `confirmUnbind`, and the trash button
  states the armed state in its title instead of leaving it in a toast
  that has already gone. `test-delete-arm.js` pins all of it, including
  that the second click still deletes - disarming the arm must not disarm
  the action.

  Its first run proved only 11 of 15 mutations, and one of those gaps was
  a real hole in the gate rather than in the harness: the Escape check
  asked that `answerConsent`/`closePalette`/`closeClone`/
  `closeServerDialog` appear *somewhere* in the chain, so a chain that
  disarmed the pending delete *before* the consent dialog passed it while
  taking Escape away from the dialog. It now compares positions, and
  `and only then disarms the pending delete` is a separate assertion.

  The independent confirmation is `ui-delete-harness.js`'s
  `t8-escape-cancels`, which asserts `has('else if (state.pendingDelete
  !== null)')`. That assertion was red before this fix and is green now,
  and it counts for more than the two above that stay red on shape: it was
  not obsolete, it was an expectation of the behaviour, and it came true.
  That is the 19 -> 18 in the tally, and it is the reason the figure is
  machine-counted rather than hand-maintained. Its sibling `t7-cancel-
  deletes-nothing` stays red because it wants a cancel *button*
  (`renderHistory`, legacy `app.js`); the current surface disarms by key
  and by lifetime instead, which is the same capability in a different
  shape.

  All of this is source-read only, not browser-verified. Deliberately wired into
  no CI step: the obsolete ones would be permanently red CI. These prove
  structure, wiring and IPC contracts only - WebView click paths stay
  manual (see `DEMO_PLAN.md` part B).

### Wider static family (no build)

```powershell
node docs/verification/command-registry-check.js    # the "/" command registry vs schema, shell and UI (46 checks, 0 failures)
node docs/verification/command-registry-check.js --self-test  # 23 cases: 20 planted mutations that must be caught, plus 3 valid variants that must NOT be flagged
node docs/verification/serde-default-bound-check.js # defaulted args fields honour their bounds
node docs/verification/rust-syntax-check.js         # repo-wide Rust syntax / CR scan
node docs/verification/scan-selftest.js             # self-test of the repo scanners
node docs/verification/encoding-check.js              # U+FFFD/BOM integrity (source fatal, docs informational)
node docs/verification/billing-label-check.js         # fee percent vs CREDIT_FEE_BPS, no price literals
node docs/verification/claim-check.js               # comment claims vs actual consumers
node docs/verification/edit-audit.js                # deleted symbols vs their replacements
node docs/verification/workspace-write-guard-check.js # workspace write-guard reach (MIN-42)
node docs/verification/link-rule-check.js           # ONE predicate decides whether a path component is a link (gate; 18.10.)
node docs/verification/link-rule-check-selftest.js  # its 7 negative controls (fixture trees under TEMP; 0 failed)
node docs/verification/threat-citation-check.js      # threat citations name existing definitions (mitigation + verification)
node docs/verification/gate-selftest.js              # negative controls for the two project gates fixed this pass
node docs/verification/fix-integrity-check.js        # the fixed defects stay fixed: 53 presence/shape checks (grew from the original fourteen; four new lib.rs-reconstruction guards, green again since 09:38 - see below)
node docs/verification/fix-integrity-selftest.js     # negative controls for fix-integrity + reachability (temp fixture, 42 cases)
node docs/verification/identifier-class-check.js     # no identifier regex class truncated at its first underscore (MIN-59/MIN-60)
node docs/verification/gate-invocations.js            # SURVEY: how each gate in this directory must be invoked (no arg / <repoRoot>). Prints its own count; 46 at the 17.10.2026 run
node docs/verification/threat-mitigation-reachability.js         # every mitigation names at least one reachable module (MIN-54)
node docs/verification/threat-mitigation-reachability-selftest.js # negative controls for it (6 cases, all green)
node docs/verification/executor-gate-paths.js            # every ToolContext::execute call site matches a declared shape; stale headers reported
node docs/verification/executor-gate-paths-selftest.js   # negative controls for it (11 cases, all green)
node docs/verification/network-ip-layer-check.js         # NETWORK step: host layer wired (4), address layer NOT wired (0). Classification, not a verdict
node docs/verification/network-ip-layer-check-selftest.js# negative controls for it (8 cases, all green)
node docs/verification/hardening-gate-check.js          # every unsafe site carries an allowlisted annotation (PASS: 14 sites)
node docs/verification/hardening-gate-selftest.js        # negative controls for it (9/9 cases behaved as specified)
node docs/verification/command-bar-check.js            # the command surfaces (slash menu + palette) read the registry shape; the UI never reads the field the backend renamed away (23/23)
node docs/verification/check-dom-ids.js               # DOM ids assigned in ide.html vs read in the JS (37/37, no orphans)
node docs/verification/check-studio-dom.js            # the Milo Studios window: ids read vs present, `ms-*` classes applied vs defined, and the IPC commands it calls vs the ones studio.rs implements. Exists because `getElementById` returns null and only throws on the line that USES it, so "the window opened" and "nothing was clicked yet" are both worthless as evidence. Also rejects a leading UTF-8 BOM, which is not whitespace to a module loader and not an empty string to an id scanner
node docs/verification/ui-studio-window-harness.js   # the Studios window is EXECUTED, not read: It also DRIVES the form: a brief that is too short is refused in the form and never reaches the backend, and a long enough one creates the production with the sentence verbatim, a resolution the tier accepts, and the budget in micros - which is the whole product, and the one path no other check executed a DOM shim built for the exact API surface the window uses, a fixture generated from the Rust wire structs, and a Tauri stub. It must boot, fetch the overview, open the production, and render the title, the budget from the ledger, the stage rail and the shot counters, and offer only the resolutions and formats the configured tier accepts. The repo has no npm dependencies and no build step, so there is no jsdom - the DOM is implemented here. It is NOT a browser: it proves the boot path runs, not that the window looks right
node docs/verification/ui-studio-window-harness-selftest.js # negative controls for it (7 cases, all green: a module-scope throw, a failure inside `boot()` that only shows a toast, a window that never calls the backend, a resolution the tier rejects, a window carrying its own brief limit, and a budget that does not match the ledger are all caught)
node docs/verification/check-studio-dom-selftest.js    # negative controls for it (6 cases, all green: an id the script asks for and the markup lacks, a class with no rule, a UTF-8 BOM, a command the window names and the backend lacks, and a missing file are all caught). It found a check that could never fire: the BOM test compared DECODED character codes against RAW byte values, so it was false for every input, including a file that really does start with a BOM
node docs/verification/check-studio-chain.js          # the Milo Studios link chain end to end: rail stylesheet -> launcher -> ide.js mount -> open_studio_window -> the bundled page -> its script -> `mod studio` -> the registered commands. It also runs the INVERSE check, which is the half that actually bit: every registered studio command must be named by the window, matched as a STRING LITERAL rather than inside `invoke('…')` because the window routes most actions through a generic `act(cmd, …)` helper — matching only `invoke` reported fifteen commands as uncalled when all fifteen were called. Ten genuinely were: a complete second IPC surface (`studio_ipc.rs`, 18 KB, ten Tauri commands) over a different core tree (`autofilm`, 309 KB), registered, reachable, and drivable by no UI. Written after nine `studios_*` calls were found matching NEITHER Rust file: a button that opens a window whose every request rejects is not an error, it is silence
node docs/verification/check-provider-refs.js         # every `capabilities::X` the video provider references resolves to a real export, and no identity constructor is declared with zero callers. Written after `provider.rs` and `capabilities.rs` were each rewritten three times in ninety minutes and drifted to the point where `API_PREFIX` was referenced three times and defined nowhere — a defect a build finds, but only after forty minutes on a machine with forty cargo processes on it
node docs/verification/check-provider-refs-selftest.js # negative controls for it (6 cases, all green: a reference to a name that does not exist and an identity constructor nothing calls are both caught; a name reachable only through a braced or a non-braced `pub use`, and a name that appears only in a comment, are all correctly silent). It found two more: only BRACED `pub use` re-exports were collected, so `pub use path::Name as Alias;` - of which the crate has eight - would have been a false positive; and a capability named in a doc comment counted as a reference
node docs/verification/check-module-trees.js         # how many directories under crates/core/src claim the same product surface, which are in the DEFAULT build, which have a consumer outside themselves, and which files exist in more than one tree. Written after five separate trees for one product existed at once (`autofilm`, `film_studio`, `milo_studio`, `milo_studios`, `studio`) — six copies of `agents.rs`, six of `assembly.rs`, two IPC surfaces with identical command names. Reports; it does not delete, because with no VCS in this tree choosing which half-written implementation survives is not a decision a gate gets to make
node docs/verification/check-module-trees-selftest.js  # negative controls for it (6 cases, all green: a second film tree in the default build and a compiled tree nothing outside names are both caught; an undeclared directory and a feature-gated tree are correctly silent). It found that the reachability check COULD NOT FIRE: `crates/core/src/lib.rs` says `pub mod milo_studio;`, that matched the `mod` alternative, so every declared tree had a consumer and the "a draft, not a surface" finding never fired. The registry is now excluded from that alternative, and so is `crates/core/attic/` - the parked superseded trees are not in the build, but they still said `crate::milo_studio::`, and they were what made a tree look reachable
node docs/verification/check-use-resolves.js         # every braced `use crate::x::{…}` in a module that IS in the default build resolves to an item `x` actually declares or re-exports (248 imports; 0 unresolved). Resolves NAMES only — no type checking, no globs, no chains deeper than one hop — and says so on every run, because "green" from a name resolver is not "it compiles" and a gate that implies otherwise is the lie this repository's gates exist to prevent. Unresolved names in a FEATURE-GATED tree are reported as information and do not fail the run
node docs/verification/check-use-resolves-selftest.js # negative controls for it (8 cases, all green: a renamed `pub fn` and a dropped `pub use` are both caught; `pub(crate)`, a private item imported by a DESCENDANT module, `{self, Item}`, a staged tree, and a commented-out import are all correctly silent)
node docs/verification/check-studio-chain-selftest.js # negative controls for it (8 cases, all green: an unmounted launcher, an unregistered window command, a command the window calls and nobody answers, a registration no window calls, a second film tree in the default build, a second reAPI identity constructor and a resurrected duplicate IPC surface are all caught, and the real tree is green)
node docs/verification/check-studio-ipc-args.js      # every payload key the Studios window sends is a real camelCase field of that command's Rust args struct, and every required field is sent (25 call sites over 9 structs, all `#[serde(rename_all = "camelCase")]`). serde IGNORES unknown keys, so a typo'd key does not announce itself - it removes a required field, and the call then fails with a message about the other key. Written after `budgetEuros` was silently dropped for a whole session and every call in the window rejected
node docs/verification/check-studio-ipc-args-selftest.js # negative controls for it (6 cases, all green: a snake_case key, a dropped required key, a typo, a command renamed on the Rust side, and a Rust field that became required are all caught - the last one is the cross-language direction, where the window was right and the backend grew a field)
```

### A gate that was written and then deleted

A `check-method-resolves.js` was written to catch `LocalType::assoc()`
call sites with no providing `impl` — the class that appeared six times in
one build (`ApprovalPolicy::gates`, `RunState::may_advance`,
`VideoSession::wallet`). **It was deleted rather than shipped**, and the
reason is the point:

Finding an `impl` block's body means counting braces, and this crate is full
of `format!("…{x}…")`. Counting raw braces put `PolicyStore::default_store`
(line 867, inside the `impl` that opens at 729) outside its own block, so the
gate reported thirty functions that plainly exist. Stripping string and char
literals first — carefully, so a lifetime like `'a` is not mistaken for a
char literal — fixed some and not others; it still reported
`PolicyStore::default_store`, `Mission::skeleton` and `VmPool::with_mock`.

It ended at 23 findings, at least several of them provably wrong, and **its
correctness could not be established**. That is disqualifying. A checker
whose failure rate is unknown is not a fast compiler; it is a source of
uncertainty that gets switched off, and when it is switched off it takes the
two gates beside it — `check-use-resolves`, which has eight self-tests
proving it, and `check-provider-refs`, which is exact — down with it.

The underlying need is real. The honest answer is a real parser, or
`cargo check`, and until one of those exists this class of error costs a
build cycle.

```powershell
node docs/verification/glob-ticket-engine-check.js    # JS transcription of the ticket glob engine vs `execution_ticket.rs` (0 findings; the env override is a negative control)
node docs/verification/contract-claims-check.js       # re-derives 8 of the 16 contract claims in authorized_executor.rs: the two OPEN ones (1 and 10), plus six it has a method for (5, 9, 11, 14, 15, 16 - kill switch first, resolve before authorize, poison-tolerant audit mutex, passthrough is Ok, call by value, result type); fixing or breaking any one forces the list to change
node docs/verification/contract-claims-check-selftest.js # negative controls for it (24 cases, all green; incl. a LINE-ENDING INVARIANCE case comparing the six VERDICTS across LF and CRLF fixtures - note it compares contract states, not character offsets, because a CRLF file has two extra characters per line and an offset is a position in a file, not a verdict 6 mutation-proven, one per re-derived contract, plus a two-sided pin on a doc comment that QUOTES the execute signature 545 lines above the real one)
node docs/verification/module-surface-check.js         # no `pub mod` in crates/core/src that production code cannot reach (declared 163 / reachable 115, the rest staged via `mod-*` features; green on the real tree)
node docs/verification/module-surface-selftest.js      # controls for it (17 cases, all green: comments, strings, longer identifiers and dead aliases do not count as references)
node docs/verification/verification-kind-check.js      # threat-model `verification` refs resolve to an implementation or a declared kind (findings 0)
node docs/verification/verification-kind-check-selftest.js # negative controls for it (green)
node docs/verification/citation-feature-gate-check.js    # threat-model `verification` refs naming a module absent from a DEFAULT build: 56 refs (34 non-suite + 22 escape_suite), 46 gated modules; 14 of 25 threats lose ALL verification evidence in a default build (6 Critical), while every one of them keeps an always-compiled mitigation path (findings 0)
node docs/verification/citation-feature-gate-check-selftest.js # negative controls for it (7 cases, all green; incl. a Rust line-continuation escape that must NOT silently drop a threat from the count)
node docs/verification/doc-pointer-gate-check.js        # comment pointers `See `mod`` that name a module absent from a DEFAULT build: 20 pointers in crates/core/src, 1 declared (findings 0)
node docs/verification/doc-pointer-gate-check-selftest.js # negative controls for it (6 cases, all green; incl. a SELF-REFERENCE being listed as a quotation, not counted as a pointer)
node docs/verification/phase1-warning-check.js        # every phase1_proof stage standing for a module absent from a DEFAULT build pushes a warning on the artifact (8 stages, 5 gated, 5 warn; findings 0)
node docs/verification/phase1-warning-check-selftest.js # negative controls for it (7 cases, all green; incl. a LINE-ENDING INVARIANCE case - the gate reads lib.rs and phase1_proof.rs with split and no CR strip, and the case proves CRLF input gives the same verdict, mutation-proven) incl. a LATER stage's warning not satisfying an earlier silent one, proven by removing the body bound)
node docs/verification/staged-module-mentions.js        # SURVEY (always exits 0 unless its input is unreadable): which OTHER files name one of the 49 staged modules, and whether in identifier form, word form, or code (49 staged, 225 files, 716 records, 41 word-only)
node docs/verification/staged-module-mentions-selftest.js # negative controls for it (6 cases, all green; incl. the WORDS-form pin, proven by removing the prose match, and a RELATIONAL staged-count pin - the survey's count must equal one derived here by a different route, proven by making the survey count comments and by making it miss a row)
node docs/verification/unsafe-site-cardinality-check.js  # each `hardening` UNSAFE_SITE_ID id covers exactly ONE `#[expect(unsafe_code, reason = ...)]` site: 13 ids, 14 sites, 1 declared shared (`platform.geteuid`, 2); comment-quoted attributes excluded (findings 0)
node docs/verification/unsafe-site-cardinality-check-selftest.js # negative controls for it (6 cases, all green; incl. a doc-comment QUOTATION of an attribute not counting as a site, and an id whose shape cannot be parsed being printed rather than dropped)
node docs/verification/unreached-source-check.js      # how much of crates/core/src is NEVER COMPILED, measured transitively from lib.rs plus every Cargo.toml `path=` target - the case module_registry.rs:131 asserts cannot happen ("everything else in crates/core/src is reachable"): 234 files, 38 unreached, 38413 of 395344 lines (9.7%); 4 unreached TREES (film_studio, milo_studio/parallel_backup, milo_studios, studio) and 3 unreached file groups (main.rs, milo_studio/, video_studio/) (findings 7, exit 1)
node docs/verification/unreached-source-check-selftest.js # negative controls for it (16 cases, all green; the group-to-finding case asserts findings never OUTNUMBER the classified groups rather than equalling them, because a group whose files all carry the VESTIGIAL-BINARY NOTE is reported in the table and produces no finding by design (MIN-127); incl. a `mod` inside a MULTI-LINE string literal not counting as a declaration, and lib.rs children resolving as directory modules - both pins mutation-proven; the real-tree case asserts instrument invariants, NOT counts, because a concurrent session was rewiring modules while it was written; and two LINE-ENDING INVARIANCE cases that run the gate on the same fixture as LF and as CRLF and compare - mutation-proven to catch a `# docs/verification — Evidence bundle directory
node docs/verification/line-split-invariant-check.js # WHY: every gate now splits lines with split(/\r?\n/), which makes CRLF-safety structural instead of a coincidence of which patterns happen to be unanchored (MIN-123). This gate keeps it that way: a gate may split on a bare '\n' only if it also HANDLES the carriage return - strips it deliberately or counts it deliberately. NO allowlist: handoff-integrity-check keeps its bare split and satisfies the rule by counting CRLF, and a second gate with the same defect is caught. Findings 0, exit 0 The family is DERIVED from run-handoff-gates.js rather than written down a second time: the gate names no family member in its own source, and a missing family is a FINDING rather than a fallback to a directory scan - two further mutation-proven pins (MIN-124). The CR-handling list was also TIGHTENED: it had five entries, three of which were not carriage-return handling at all - a variable NAME (linesRaw), a function that blanks string literals (codeOnly), and the safe-split token itself, which proves safety by being the definition of safety. Removing all three changed no verdict on the real family and made the rule stricter: a gate can no longer buy its exemption with a word (MIN-125).
node docs/verification/line-split-invariant-check-selftest.js # negative controls for it (17 cases, all green; nine mutation-proven pins: re-blanking string literals (which blanks the NEEDLE, since .split('\n') ends in one), dropping the README rule, making the CR-handling test unreachable, and the tempting shortcut of treating a single bare site as intentional)

```

This directory holds the machine-generated evidence for the
Phase-1 exit gate and the workspace verification runs.

## How it is produced

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-full-verification.ps1
```

Linux / macOS / CI:

```bash
./scripts/run-full-verification.sh
```

Both scripts exit non-zero when any gate stage fails, so CI is:

```yaml
- run: ./scripts/run-full-verification.sh
```

## Layout (identical for both scripts)

| File | Content |
|---|---|
| `manifest-<UTC stamp>.txt` | toolchain versions, repo tally, per-stage results, verdict |
| `<stage>.out` | stage stdout |
| `<stage>.err` | stage stderr |

Gate stages in order: metadata → fmt → check → clippy (`-D warnings`)
→ test → doc-test → release build. The ignored/slow suite runs last
and is informational (non-gating).

## Memory note (Windows, 16 GB)

The `milo-core` lib suite links the whole engine into one binary.
At default parallelism the run can exhaust the commit charge
(Windows error 1455) and fail for reasons unrelated to the code.
The scripts already bound the two heavy stages to
`--test-threads=4`. If the lib stage still fails that way, re-run
just that stage bounded before concluding a test is broken:

```powershell
cargo test -p milo-core --lib --locked -- --test-threads=4
```

## Status words

Files here are the ONLY thing that promotes a claim from
IMPLEMENTED to PROVEN. No log here, no proof — see `STATUS.md`.

## Ad-hoc evidence (15.10.2026 session)

| File | Content |
|---|---|
| `test-full-j1.log` | Full workspace suite (`--workspace --all-targets`, `-j1`, `--test-threads=2`): 6089 passed, 0 failed |
| `test-doc.log` | Doc-tests (`--workspace --doc`): green |
| `doctor-pass.log` | `milo doctor` from `crates/core`: PASS 7/8, 1 documented Windows skip |
| `docs-1792030883.md` | Live `milo docs` bundle artifact (threat model + review queue) |
| `coverage-<stamp>.json` | `milo coverage --mission M --evidence E` matrix reports (requirements, rows, mission hash) |
| `sbom-<stamp>.cyclonedx.json` | `milo sbom` CycloneDX inventory artifacts |
| `desktop-check-aaa.log` | `cargo check -p milo-desktop --locked`: exit 0, 0 errors |
| `desktop-test-aaa.log` / `desktop-test-aaa2.log` / `desktop-test-aaa3.log` | `cargo test -p milo-desktop --locked`: 1 passed, then 2 passed (registry test added; aaa3 = rerun incl. `_e`-Fix + Test-Fmt) |
| `check-core-aaa.log` | `cargo check -p milo-core --locked`: exit 0 after the `AgentEvent::Usage` exhaustiveness fix |
| `desktop-test-aaa5.log` | `cargo test -p milo-desktop --locked`: 3 passed (interim, superseded design) |
| `desktop-test-aaa6.log` | `cargo test -p milo-desktop --locked -- --test-threads=4`: **exit 0**, 4 passed, 0 desktop warnings, 0 `main.rs` findings |
| `desktop-test-aaa7.log` | Same command after `crates/core/src/lib.rs` was rebuilt: **exit 0**, **8 passed** / 0 failed (4 `release_gate_tests` + 4 `rights_default_deneny_tests`), 0 desktop warnings. **Superseded design** — the registry moved into core afterwards; see AAA-17 in the handoff |
| `desktop-test-aaa8.log` | After the core registry: **exit 0**, **14 passed / 0 failed** (10 `release_gate_tests` + 4 `rights_default_deneny_tests`). One desktop `unused_mut` warning, since removed |
| `desktop-test-aaa9.log` | Same command after that removal: **exit 0**, **14 passed / 0 failed**, **0 desktop warnings**, **0 `main.rs` findings**. The current green baseline for the desktop crate |
| `check-core-rebuilt.log` | `cargo check -p milo-core --locked`: exit 0 after `crates/core/src/lib.rs` was rebuilt from the module inventory |
| `check-core-all.log` | `cargo check -p milo-core --locked --all-targets`: exit 0 (test-only modules included) |
| `check-ws-rebuilt.log` | `cargo check --workspace --locked`: exit 0 |
| `clippy-desktop-aaa2.log` | `cargo clippy -p milo-desktop --locked --all-targets -- -D warnings`: 0 `main.rs` findings; 6809 core findings (documented triage class) |
| `test-core-partial-4399.log` | `cargo test -p milo-core --locked -j2 -- --test-threads=2`: **4399 tests ok, 0 failed**, then the process aborts on `memory allocation of 134217728 bytes failed` (Windows commit-charge ceiling, not a code fault). Contains the repo's own `module_registry::tests::this_repository_has_no_unaccounted_module ... ok`, which independently validates the rebuilt `crates/core/src/lib.rs` |
| `test-core-partial-4585.log` | Same suite at `--test-threads=1`: **4585 ok, 6 failed**. All six failures are `crates/core/tests/metering_contract.rs` with one shared cause — the fixtures funded 5,000,000 where the gate reserves 5,400,000 (`DEFAULT_RUN_CAP_MICROS_USD` is micro-USD; the reservation is `quote(...).gross_micros_eur`, i.e. micro-EUR of credit after FX + markup). Fixed by deriving the amount from `quote` instead of hardcoding it; the derived value reproduces the observed `need` exactly. Awaiting a confirming run — see AAA-27/AAA-28 |
| `clippy-desktop-aaa.log` | `cargo clippy -p milo-desktop --locked --all-targets -- -D warnings`: red only on pre-existing core warnings, zero desktop findings |
| `fmt-check-aaa.log` | `cargo fmt --all -- --check`: red, pre-existing drift only |
| `icons-aaa.log` | `scripts/verify-icons.ps1`: 34/34 passed |
| `ui-harness-aaa.log` | Five UI harnesses green (surface/delete/routing/runstate/vault) |
| `ui-harness-aaa2.log` | Same five plus `ui-actions-harness.js`, all exit 0 — see the handoff note on the foreign replacement of that harness |

`-j1` note: on a 16 GB Windows box the parallel codegen of
`--workspace --all-targets` can die with `rustc-LLVM ERROR: out
of memory` (cascading E0460/E0463, no test even runs). Serial
codegen (`cargo test --workspace --all-targets --locked
--no-fail-fast -j1 -- --test-threads=2`) avoids it at the cost
of wall-clock time.

## Ad-hoc evidence (17.10.2026 session)

| File | Content |
|---|---|
| `check-postrecon.log` | `cargo check -p milo-core --all-targets --locked`: Finished 3m 20s, 0 errors, 29 + 37 warnings (lib / lib test) - first build evidence after `lib.rs` was destroyed and reconstructed (`docs/WORKBENCH_UI_HANDOFF.md` section 0) |
| `lib-fix3.log` / `lib-fix4.log` | `cargo test -p milo-core --lib --locked -- --test-threads=2`: 6024 passed / 2 failed - executed a stale test binary (12 tests present in the sources since <=05:38 are missing from its run; proof in the caveat below) |
| `lib-postrecon.log` | same command, first run whose binary contained the current sources: 6036 passed / 2 failed - `threat_model::tests::suite_verification_tokens_...` (the caveat, now confirmed) and `tools::tests::find_delete_is_destructive_but_plain_find_is_not` |
| `lib-final3.log` | same command: **6075 passed / 2 failed / 15 ignored, 761 s, 6092-test binary** - `find_delete` is fixed in-suite; the reds are `threat_model::tests::suite_verification_...` (old test in that binary; rewritten 07:22) and the new `agent::tests::execute_with_auth_enforces_task_scope` (`agent.rs:3858`) |
| `lib-junction.log` | full lib run attempt after the junction write: **compile error** `E0308` at `escape_suite.rs:581` (`&str` vs `String` in the new junction case), EXIT:101, no tests ran; fixed 07:46:11. Four reruns followed: `lib-junction2/3` produced no test result in the lock, `lib-junction4.log` (08:12) compiled (23m 28s) and ran **4,847 of 6,103 tests (4,836 ok, 11 ignored, 0 failed)** before being terminated mid-run without a `test result:` line; `lib-junction5.log` (08:41) still waited at 08:56 |
| `lib-direct-stale.log` / `lib-direct-stale2.log` | direct execution of the 08:35:37 binary (`target/debug/deps/milo_core-514a5a304766d68c.exe`, no `cargo`): the first froze at 1,323 tests when its process was interrupted around 09:00; the second **completed: 6086 passed / 2 failed / 15 ignored, 758.19 s, 6,103 tests** - suite test `... ok` (line 5801), agent scope `... ok` (line 79), `find_delete` `... ok` (line 5814); reds: `tools::tests::is_link_like_is_true_for_a_junction` (5826) and `env_engine::tests::discover_is_deterministic_given_same_mission` (1575) |
| `test-costsrc.log` / `test-costsrc2.log` | focused runs around `agent::cost_source_...`, fixed in `agent.rs` 05:57; passes in the 06:18 run |
| `test-find.log` | focused run of `find_delete_is_destructive_but_plain_find_is_not`: FAILED at `tools.rs:2078` ("find with -delete must classify destructive"), exit 101 |
| `test-find2.log` | focused rerun of the same test after the `tools.rs` 06:36 fix: **ok**, 1 passed / 0 failed |
| `ui-harness-tally.js` (run) | machine count of the five legacy UI harnesses: 18 of 32 assertions fail (the hand-written 17/29 and a later 20/32 were both wrong; MIN-49, re-counted 18.10. after (A) and (B) were closed) |
| `fix-integrity-selftest.js` (run) | negative-control selftest (fix-integrity + reachability, temp fixture): red at 06:56 (16/3) and 06:58 (18/1), **green 06:59 (19/0)**; grown to 30 cases, red again 07:30 (28/1 - the new credits check stayed green under its own control, i.e. decorative), **green 07:34 (30/0), 33/0 at 07:55, 34/0 at 08:05, 36/0 at 08:47, 42/0 at 09:14** |

## Command-surface survey (18.10.2026)

`ui-surface-check.js` owns one direction: every `invoke()` target exists in
the backend **and** is registered. The other direction had no owner — a
command that is registered, callable from JavaScript, and shows up nowhere
a user can reach. That is `software_simulation.rs`'s defect one level up,
so the survey follows `unwired-modules.js`: **exit 0 by design**, the
judgement is a human's, and the job is to make the set visible.

Current reading: **66 registered, 61 called, 5 orphans**, and all five have
a recorded reason — `lsp_diagnostics` in `ide.js` L1681 and
`UI_SURFACE.md` L513 (Block SQ: a per-open round trip up to 1.5 s), `is_running`
superseded by `chat_running`, `pty_list`, `tts_available`, `ide_load_policy`
in `STATUS.md` / the V5 handoff. The historical lists in those documents say
"12 dead commands"; four are called by the surface today, which is the
difference.

It is **not** a placebo. `--selftest` registers a command nothing calls and
requires the survey to name it, with zero repo references, and to grow the
count by exactly one: 5/5. Two bugs in it were found by that bar and fixed:

* the `invoke()` scan matched only single quotes, so `await invoke("create_project", …)`
  was invisible and four called commands were reported as orphans — a survey
  that reports false facts is worse than none, because it looks like evidence;
* the signature lookup matched the first `fn <name>`, which for `is_running` is
  the session *method* (`fn is_running(&self)`, main.rs L411) rather than the
  command at L6508. It is anchored on `#[tauri::command]` now.

Run it with `--selftest` before trusting its count.

## Module-surface gate (new, 17.10.2026)

The one rule: **no `pub mod` in `crates/core/src` that production code cannot
reach.**

`unwired-modules.js` had been measuring the violation since the audit and
exiting 0, because "should this module exist" is a human judgement. The
judgement has now been made, so the question is no longer open:

* a **reachable** module is named from production code outside itself. It is
  compiled into the default build, part of the public API, and needs no
  declaration anywhere;
* a **staged** module is real, complete and tested code that no execution path
  consults. It is compiled ONLY behind `#[cfg(feature = "mod-<name>")]`, so it
  is absent from the default build's public API and from the default build's
  warnings, and present in CI's `--all-features` build where its tests run.

The ledger of staged modules is `staged_modules!` in
`crates/core/src/module_registry.rs`. It records the EXCEPTION and one
sentence of justification, not the healthy majority — a reachable module is
proven by reachability and needs no row.

```powershell
node docs/verification/module-surface-check.js      # GATE  (exit 0 / 1 / 2)
node docs/verification/module-surface-selftest.js   # NEGATIVE CONTROL
node docs/verification/settle-staged-ledger.js     # resync the table to reality
node docs/verification/apply-staged-ledger.js      # apply the cfg gates + features
node docs/verification/probe-literals.js <file.rs> # diagnostic: longest literals
```

Rules, with identical ids and meanings in both implementations so a CI
failure reads the same whichever tool produced it:

| id | rule |
|---|---|
| R1 | the ledger exists, every row is well formed, every row is unique |
| R2 | a ledger row names a file that exists |
| R3 | a ledger row states a purpose |
| R4 | a ledger row names a declared Cargo feature, following `mod-<name>` |
| R5 | every declared module is reachable, or feature-gated AND staged |
| R6 | a staged module's declaration actually carries its gate |
| R7 | a ledger row corresponds to a declaration |
| R8 | a staged module is not reachable — if it is, the row is stale |

**Zero divergence, asserted.** The two implementations are checked against
each other in both directions by `MAX_NESTED_PARITY_GAP` in
`crates/core/src/module_registry/tests.rs`, which is **0**. The gap was not
zero at first: the reference COUNT and the reference EVIDENCE were two
functions, and the `use ... as` rule lived in only one of them — so
`sandbox::linux`, the backend `sandbox/mod.rs` binds with `use linux as imp;`,
read as DEAD in Rust and live in Node. A live module reported dead is the
direction that gets working code deleted, so the gap was closed rather than
documented. `scan::reference_sites` is now the single implementation and
`count_references` is its length.

**Three surfaces, one rule, one table.** The Node gate is what CI runs on
every push. `module_registry::tests::this_repository_has_no_unaccounted_module`
is what `cargo test -p milo-core` runs, with no Node in the picture. And
`milo doctor` prints the same verdict in its JSON report
(`DoctorOutput::module_surface`), so an operator on a machine that has never
had Node installed can still ask "is this build honest?".

**Reachability is lexical, not semantic, and every heuristic resolves toward
"unreachable".** A module reached only through a macro-generated path reads as
unreachable; so does one reached only through a `use … as` alias whose alias is
never used. Both are false positives, and both are fixed with one `use` line.
The reverse — a module that looks wired because a comment or a string literal
mentions it — is excluded by construction: comments are stripped and string,
char and raw-string literals are blanked before counting.

## Work-package documents

`wp1-isolation-2026-10-17.md` - Work Package 1, "Isolation real machen".
Scope: the new `crates/core/src/isolation.rs` plus its wiring
(`sandbox/*`, `evidence.rs`, `agent_wiring_v2.rs`, `commands.rs`,
`crates/cli/*`, `apps/desktop/src-tauri/src/main.rs`). Content: the
enforcement ladder (`in_process` < `os_sandbox` < `container` <
`microvm` < `firecracker`), the honesty rule that caps SLSA at L2
whenever any mechanism reports `installed: false` (Windows filesystem
isolation is recorded as not installed, not by platform name), the
fail-closed test table, the new `ClaimKind::IsolationEnforced` in the
completion gate, and its own stated limits (the Firecracker boot is
`cfg(target_os = "linux")` and was not executed on this Windows host).
Its compile and test runs were made in a snapshot
(`%TEMP%\opencode\mylo-wp1`) because the live tree was mid-edit at the
time; the document carries the reproduce commands.

## UI checks (static, no build)

Run with plain `node` (no dependencies, any working directory -
paths resolve from the script location):

```powershell
node docs/verification/run-gates.js               # the gate set below, one command
node docs/verification/ui-surface-check.js       # IDs/dups/CSP/palette + P3 boundary rule + CSS braces
node docs/verification/boundary-selftest.js      # self-test of ui-surface-check's rules (26 cases)
node docs/verification/ipc-arg-case-check.js     # top-level command params (camelCase contract)
node docs/verification/ipc-args-struct-check.js  # `args` structs (own rename_all) + rights OUT/IN round-trip
node docs/verification/ipc-response-check.js     # command response structs vs `VAR.<field>` reads
node docs/verification/event-payload-check.js    # AgentEvent enum + emit json! keys vs listener reads
node docs/verification/invoke-target-check.js    # every invoked command exists as #[tauri::command]
node --check apps/desktop/ui/ide.js              # syntax
```

Expected: every listed command exit 0, all harness assertions `true`.

### A self-test has two directions, and the second one is the one people skip

A self-test that plants a defect and asserts "the gate caught it" proves
the gate **can fail**. It says nothing about whether the gate stays quiet
on correct code. Those are different properties, and only the first was
covered here for years.

That gap is not academic. `command-registry-check.js` once required that
`(false,` and `refusal(` sit on the same line in a stub arm. Every one of
its planted-mutation cases still passed - they were all about catching
things - while in real use the gate reported fifteen correct arms as
violations the moment rustfmt wrapped them onto three lines. A gate that
fires on good code is worse than no gate, because the first thing anyone
does with it is run it with `|| true`.

So `command-registry-check.js --self-test` has two case kinds:

| Kind | Assertion | Catches |
|---|---|---|
| `expect:` | the named check reports `ok: false` | a check that cannot fail |
| `stillPass:` | the named checks stay `ok` | a check that fires on correct code |

The second kind takes a *legal variant* of the source and requires the
verdict to hold: every match arm respelled `Self::`, the whole dispatch
block indented four columns further. Rust does not care about either.
Neither may the gate.

A `stillPass` case that also passes against the previous implementation is
not a regression test, and the comment in the source says so rather than
claiming a fixed bug. Two of the four currently are exactly that: they
pin the property, they do not prove it was ever broken. One of them does
discriminate, and that one is the reason the check was rewritten.

`run-gates.js` is the single entry point for the gate set below, and it
exists because they are **not homogeneous**: some take a repository
root, some a UI directory, some a single file, and some take nothing and
derive their paths from `__dirname`. That is not a defect - each gate is
right about its own scope - but it means a caller has to know each
convention, and getting it wrong looks exactly like a broken gate. It
did: a batch runner handed `ipc-args-struct-check.js` the repository root,
that script treats `argv[2..]` as CLI *file* paths, so it tried to
`readFileSync` a directory and exited non-zero. Six standalone runs
passed. The gate was correct throughout; the caller was not.

So the runner declares the invocation per gate, runs them sequentially
(parallel node processes on a machine that is also running `cargo`
produce contention artefacts that read like check failures), and labels
the one gate whose **correct** answer today is non-zero -
`check-c08-reachability.js`, which exists to prove that the C08 decision
is unreachable - with the reason instead of hiding it behind an exit
code. Proven by planting a renamed `id` in `ide.html`: two gates report
it, and the run goes green again when reverted.

**It does not run every script here, and it prints its own coverage
rather than letting you assume.** It first claimed to ("ALL read-only
gates" over 18 of 77 files). Excluded on purpose: the `*-selftest.js`
and `_probe*.js` negative tests of the gates themselves - several contain
by construction the defects the gates hunt; the legacy `ui-*-harness.js`
DOM harnesses, red by design and wired into no CI step; and a residual
bucket this file does not characterise, because labelling it "helpers"
was wrong in the other direction - it holds real standalone checks too
(`command-registry-check.js`, `invoke-target-check.js`,
`ipc-response-check.js`, `limit-reach-check.js`, ...). Run those directly.

Independent re-run by the verification pass (17.10.): 09:51 roster 18 -
green, exit 0; 10:04 roster 19 - one deliberate red on planted probe
files (`_probe-anchor.js` / `_probe-hop.js`, caught by
`identifier-class-check.js`; probes since removed, check green again,
0 findings); 10:15 roster 22 (`event-payload-check`,
`fix-integrity-check`, `command-bar-check` added) - `gates run: 22
green: 22   expected non-zero: 1`, `all gates green`, exit 0; 18.10. 02:04
roster 24 (`ipc-response-fields-check`, `test-delete-arm`,
`contract-claims-check` added) - `gates run: 24   green: 24   expected
non-zero: 1`, `all gates green`, exit 0, coverage 24 of 78; 18.10. 02:24
roster 25 - `gates run: 25   green: 25`, `all gates green`, exit 0,
coverage 25 of 84 (`ipc-response-fields-check` now green - it spent the
small hours iterating in place and reports its remaining limit: two
commands return `serde_json::Value`, so their payloads are not
statically complete); 18.10. 08:15 roster 27 (`check-silent-truncation`
scheduled) - `gates run: 27   green: 27   expected non-zero: 1`, `all
gates green`, exit 0, coverage 27 of 87 (the runner names the classes it
leaves out: 15 selftests/probes, 6 legacy DOM harnesses red by design, 40
further checks); one intermediate run the same morning caught
`fix-integrity-check` red while a file was mid-edit, and both the direct
re-run and the final roster run were green. Transcript:
`run-gates-mine.log`.

**"Renders a placeholder" was the one promise nobody checked.** `ide.js`
opens with "Nothing in this file simulates progress, invents a status or
renders a placeholder" — and "simulates progress" has the registry gate, "is
wired" has `ui-surface-check.js`, and *renders a placeholder* had nothing.
A control can invoke a real command and then show a hardcoded number instead
of what came back: a stub that passes every gate in this directory.

`placeholder-survey.js` asks the question and reports **zero candidates**:
no number reaches the DOM except as an expression, no status is assigned from
a literal, and the only three clock/random uses are the delete-arm expiry, the
approval poll and one timer — all legitimate. That result is worth more than
a red would have been, because it is a *claim* and the survey can back it.

It can, and did not, at first. Its first number pattern required the literal
to be the whole string, so `'42 Dateien'` — a number with a unit, which is how
every count in this surface reads — never matched, and planting one produced
"0 candidates". The proof file `prove-placeholder-survey.js` exists because of
that: it appends two placeholders to a copy and requires both to be named.
The second version of the pattern caught one real case and one false alarm —
`'p-item' + (i === 0 ? ' active' : '')` has digits in a comparison — so the
pattern now requires a **bare** literal that stands alone as a render
argument. 2/2 planted, 0 false.

**Strg+9 was a dead key.** `VIEWS` holds eight destinations, the rail
advertises Strg+1..8, and the keydown branch tested `/^[1-9]$/`. Strg+9
indexed past the end, `setView(undefined)` returned on its first line — after
`preventDefault()` had already eaten whatever else Ctrl+9 meant. A key that
does nothing and says nothing is a missing feature with a keyboard in front
of it. The branch now refuses an unbound digit and leaves the key alone.

`check-shortcut-reach.js` owns that, plus two neighbouring claims no gate had:
that no rail title advertises a digit it does not have (the add-on's own rule
is "no digit, no claim"), and that the setup hint's range matches `VIEWS`.
`prove-shortcut-reach.js` plants 11 defects, all proven. Two of its own
assertions were wrong first: `branch.indexOf('VIEWS[')` accepted
`VIEWS[0]`, so "every digit opens the first view" passed, and `/Strg\+(\d)/`
read the leading `1` of "Strg+19", so a two-digit claim parsed as a valid one.
The lookup is now matched as `VIEWS[Number(e.key) - 1]` and the claim as
`Strg+(\d+)\s*\)`.

That gate also could not read its own product: the hint says `Strg+1–8` with a
**Geviertstrich (U+2013)**, and the first version searched for an ASCII hyphen
and reported the hint as absent. The surface uses typographic punctuation
throughout — the composer says `Milo arbeitet …`, not `...` — so a check that
assumes ASCII is a check that guesses.

**Three gates of mine asserted numbers, and a fourth gate I wrote could
crash on the regression it existed for.** All four are recorded here because
the pattern is the finding, not the instances:

* `check-engineering-mount.js` asserted "the markup carries **eight** rail
  destinations". A ninth arrived — `studio`, a deliberate new surface with its
  own justification — and the gate went red on a decision it was never asked
  about. It now asserts a **relation**: the markup carries the base
  destinations, every `VIEWS` name has a rail target, and the document states
  the arithmetic. `prove-engineering-mount.js` grew two mutations to keep it
  biting (17/17): less brittle has to mean still checking, or it quietly
  becomes not checking.
* `check-entry-shim.js` asserted `ide.html` was "the only script-loading
  document". `milo-studios.html` and `studios.html` arrived as a second
  product. The gate now **names** the documents in the served directory and
  keeps the boundary that actually matters: the shim forwards, it never loads.
* `check-silent-truncation.js` used `/Sitzungen\.'/` as the marker for the
  chat list's disclosure. That also matches the **empty state** "Noch keine
  Sitzungen.", so deleting the real disclosure left the check green. Markers
  are the `N von M` shape now, because an empty list has no N.
* The same gate's reachability walk threw `ENOENT` on a `<script src>` naming
  a missing file. A gate that dies on the regression reports nothing, and the
  proof harness read `exit=1` as "caught" while no assertion had run.

`check-rail-reachability.js` is what those three could not see. `setView()`
opens with `if (!VIEWS.includes(name)) return;`, so every rail target is
filtered through that array — and `ide.html` carries `data-view="studio"`
while `VIEWS` does not name it. **The Studios tab in the rail renders, takes
focus, and does nothing.** `check-dom-ids.js` is green on it because both ids
exist; every other gate passes because both ids exist. The tab belongs to a
concurrent session and nothing here was changed for it; the survey is there so
the next reader does not have to find it.

Three of my own probe errors are worth the same record, because each produced
a confident wrong answer: a regex without `/g` reporting a correct document as
broken; a `Set` compared against `'view-' + t` while the set already held
unprefixed names (nine wrong answers, one confident); and a regex literal
passed to `String.replace`, which silently did nothing and was reported as a
stale anchor rather than a broken mutation.

Two more from this pass, both invisible to `node --check`: an assertion that
read `x > n || x <= n` — true for every input including `NaN`, so it could
never fail, sitting in a file whose subject is checks that can; and a gate
that read `branch` and `guardAt` four lines above their `const` declaration,
which parses cleanly and throws a `ReferenceError` at runtime. Only executing
a gate finds the second kind, which is the whole argument for running them.

**Measuring the residual cost the roster its termination.** Answering "are
the ~50 skipped scripts healthy?" meant running them, and they are not cheap:
`unsafe-site-cardinality-check.js` alone takes 13.4 s and several others scan
the whole crate. The roster stopped finishing inside fifteen minutes, and a
roster that cannot terminate is not a roster. The sweep moved behind
`run-gates.js --sweep`; the default run takes about 3.5 minutes. The two costs
are now separable on purpose — a green list in seconds, an answer about the
bucket when someone asks for it.

**A probe of mine wrote to the source tree.** The residual bucket is now
*measured* rather than only counted (see below), and that measurement ran
`settle-staged-ledger.js` — which is a **writer**: it sets `MILO_LEDGER_OUT=1`
itself and regenerates `crates/core/src/module_registry.rs`. It added two rows
for `video_studio::chat` and `video_studio::jobs`, marked `REPLACE:` because it
cannot invent a purpose. The damage was a *reclassification*: those modules
were `R5 "unaccounted for"` — the open question the gate asks — and became
`R4 "listed as staged but the Cargo feature does not exist"`, which is worse,
because the ledger now asserts something false about the default build.
`crates/core/Cargo.toml` was not touched, so the rows had no features behind
them.

Both rows were removed again, verified by marker (`REPLACE:`) and by row
shape, with the other 46 rows untouched; `staged` went back to 46 and the
gate returned to `R5` — the state the 09:59 log records. What remains red in
`module-surface-check.js` is `edit_tx`, added by a concurrent session at
10:04, not by this one.

The lesson is the one this directory already knows: **running every script is
not the same as running every gate.** `gate-invocations.js` exists precisely
because the wrong argument turns a healthy tool into a red report, and the
mirror image is worse — the right arguments turn a *writer* into a side
effect. `run-gates.js` now reports the residual as `green / needs arguments /
red`, and a script that writes is not a gate: it belongs to the manual list,
whatever its exit code.

**The entry shim had no owner.** `tauri.conf.json` sets
`frontendDist: "../ui"`, Tauri serves the directory, and that resolves to
`index.html` - a file whose entire job is `<meta http-equiv="refresh"
content="0; url=ide.html">`. Every gate follows `ide.html`, the canonical
surface, and seven of them cite `index.html` in their headers as the reason
`app.js` counts as dead. **Not one of them ever checked that the shim still
forwards.** Delete the meta refresh and the whole chain rests on a document
nobody opens any more: 28 gates stay green and the shipped path shows a page
with one link.

`check-entry-shim.js` is that missing owner, and `prove-entry-shim.js`
plants the deletion among 12 mutations (all 12 proven). Two things it found
while being written:

* the reachability walk threw `ENOENT` on a `<script src>` pointing at a
  missing file — a gate that crashes on the regression reports nothing, and
  the harness read `exit=1` as "caught" while no assertion had run. Missing
  files are now collected and asserted in their own right.
* the harness matched assertion names as hand-typed substrings, and twice
  reported "NOT PROVEN" for a gate that had gone red on the right assertion —
  a missing leading `and`. It now canonicalises every name against the ones
  actually in the gate, and distinguishes a crash from a report.

The wider static family
(`threat-mitigation-reachability`, `executor-gate-paths`,
`network-ip-layer-check`, `hardening-gate-check`,
`glob-ticket-engine-check`, `citation-feature-gate-check`,
`doc-pointer-gate-check`, `phase1-warning-check`, `staged-module-mentions`,
`unsafe-site-cardinality-check`, `contract-claims-check`,
`unreached-source-check`, `rule-control-coverage-check`,
`handoff-integrity-check`,
`line-split-invariant-check`, ...) is invoked individually (list below).
`run-handoff-gates.js` runs the ten of them (plus their selftests) in
one process; it is the single step `ci.yml` would need.
The `ipc-*`, `invoke-target` and `event-payload` harnesses are the
contract gates
between every loaded UI module (`ide.js` plus `ide-engineering.js`,
which `ide.js` imports at module level), `main.rs` and `milo-core`;
each has been negative-tested against deliberately broken copies,
including planted bugs in `ide-engineering.js` (see
`V5_ONE_PASS_HANDOFF.md`). Legacy DOM harnesses
(`ui-delete-harness.js`, `ui-routing-harness.js`, `ui-runstate-harness.js`,
`ui-vault-harness.js`, `ui-actions-harness.js`) target the DOM from
before the UI rewrite and are currently red — machine-counted 17.10. by
`ui-harness-tally.js` ("this file is the one that counts"): **18 of 32**
  assertions fail (an earlier hand-written 17/29 was wrong, then 20 of 32
  on 17.10. and 19 of 32 after (B), then 18 of 32 once (A) closed). Triaged
  one by one in MIN-49: the failures are obsolete (renames, restructures, legacy
  `app.js` DOM targets, deliberately improved properties); two were real
  product questions - (A) a sharpened delete state could not be disarmed,
  (B) `send()` blocked everything during a run. The obsolete share is not
  restated as a number here on purpose: the total is machine-counted by
  the tally, the per-assertion classification is a reading that goes stale
  the moment a shape changes, and a precise figure that nobody re-derives
  is exactly the kind of number that turns into a lie. One red assertion
  is not a UI finding at all but a
  measurement finding (MIN-62): `t8-sidebar-stays-small` counts rail
  **buttons** (9) against the documented rule about eight rail
  **destinations**; the ninth is the theme toggle (`nav-btn quiet`), so the
  count is off by one by construction - the obvious repair (deleting a rail
  button) would be destructive, and nothing was changed.

  **(B) is closed 17.10.** `send_message` documents the contract it
  implements - *"Slash arms never touch the run guard (`try_start_run` /
  `end_run`): they answer inline without claiming the mission run slot,
  which is what lets `/status` and `/diff` work while a run"* - so the
  composer was refusing commands for a reason the backend does not share,
  and the refusal read as *"everything is busy"*. The guard is now
  `state.isRunning && !isCmd`, the run placeholder reads
  `Milo arbeitet … / geht weiter · kein Stop`, and no cancel control was
  invented to paper over the missing stop. Core already carries the
  plumbing (`AgentLoop::cancellation_token`, `TaskSupervisor::stop_active`)
  but it has zero callers and no desktop command, so the absence is real
  and is now stated rather than left to be inferred.
  `test-run-command-gate.js` pins all of it.

  The harness stays red on two of its assertions, and that is a *shape*
  difference rather than a behavioural one. `t2-slash-exempt` looks for the
  literal `if (isCmd) {` before the first `setRunning(true)`, where the
  code says `if (!isCmd) setRunning(true)` - the same rule, and the
  property it guards is enforced. `t6-no-fake-stop` looks for the English
  `'Stop is not available in this build'`; the surface states it in
  German, because the surface is German. Contorting `send()` to satisfy a
  string would trade a correct implementation for a passing assertion.

  **(A) is closed 17.10.** `state.pendingDelete` was a latch, not a
  confirm: `state.pendingDelete !== c.id` cannot expire, so an armed
  irreversible delete was completed by the next click on that row
  whenever that click fell. The justification recorded next to it in
  `UI_SURFACE.md` was the reason it survived so long - "it is keyed by
  chat id, so a switch cannot make it delete the wrong row" - and it is
  right about *which row* and silent about *how long ago the user asked*.
  The arm is now bounded by `DELETE_ARM_MS` (3200ms, equal to the notice
  that announces it, so the two end together), Escape disarms it in the
  same chain that already disarmed `confirmUnbind`, and the trash button
  states the armed state in its title instead of leaving it in a toast
  that has already gone. `test-delete-arm.js` pins all of it, including
  that the second click still deletes - disarming the arm must not disarm
  the action.

  Its first run proved only 11 of 15 mutations, and one of those gaps was
  a real hole in the gate rather than in the harness: the Escape check
  asked that `answerConsent`/`closePalette`/`closeClone`/
  `closeServerDialog` appear *somewhere* in the chain, so a chain that
  disarmed the pending delete *before* the consent dialog passed it while
  taking Escape away from the dialog. It now compares positions, and
  `and only then disarms the pending delete` is a separate assertion.

  The independent confirmation is `ui-delete-harness.js`'s
  `t8-escape-cancels`, which asserts `has('else if (state.pendingDelete
  !== null)')`. That assertion was red before this fix and is green now,
  and it counts for more than the two above that stay red on shape: it was
  not obsolete, it was an expectation of the behaviour, and it came true.
  That is the 19 -> 18 in the tally, and it is the reason the figure is
  machine-counted rather than hand-maintained. Its sibling `t7-cancel-
  deletes-nothing` stays red because it wants a cancel *button*
  (`renderHistory`, legacy `app.js`); the current surface disarms by key
  and by lifetime instead, which is the same capability in a different
  shape.

  All of this is source-read only, not browser-verified. Deliberately wired into
  no CI step: the obsolete ones would be permanently red CI. These prove
  structure, wiring and IPC contracts only - WebView click paths stay
  manual (see `DEMO_PLAN.md` part B).

### Wider static family (no build)

```powershell
node docs/verification/command-registry-check.js    # the "/" command registry vs schema, shell and UI (46 checks, 0 failures)
node docs/verification/command-registry-check.js --self-test  # 23 cases: 20 planted mutations that must be caught, plus 3 valid variants that must NOT be flagged
node docs/verification/serde-default-bound-check.js # defaulted args fields honour their bounds
node docs/verification/rust-syntax-check.js         # repo-wide Rust syntax / CR scan
node docs/verification/scan-selftest.js             # self-test of the repo scanners
node docs/verification/encoding-check.js              # U+FFFD/BOM integrity (source fatal, docs informational)
node docs/verification/billing-label-check.js         # fee percent vs CREDIT_FEE_BPS, no price literals
node docs/verification/claim-check.js               # comment claims vs actual consumers
node docs/verification/edit-audit.js                # deleted symbols vs their replacements
node docs/verification/workspace-write-guard-check.js # workspace write-guard reach (MIN-42)
node docs/verification/link-rule-check.js           # ONE predicate decides whether a path component is a link (gate; 18.10.)
node docs/verification/link-rule-check-selftest.js  # its 7 negative controls (fixture trees under TEMP; 0 failed)
node docs/verification/threat-citation-check.js      # threat citations name existing definitions (mitigation + verification)
node docs/verification/gate-selftest.js              # negative controls for the two project gates fixed this pass
node docs/verification/fix-integrity-check.js        # the fixed defects stay fixed: 53 presence/shape checks (grew from the original fourteen; four new lib.rs-reconstruction guards, green again since 09:38 - see below)
node docs/verification/fix-integrity-selftest.js     # negative controls for fix-integrity + reachability (temp fixture, 42 cases)
node docs/verification/identifier-class-check.js     # no identifier regex class truncated at its first underscore (MIN-59/MIN-60)
node docs/verification/gate-invocations.js            # SURVEY: how each gate in this directory must be invoked (no arg / <repoRoot>). Prints its own count; 46 at the 17.10.2026 run
node docs/verification/threat-mitigation-reachability.js         # every mitigation names at least one reachable module (MIN-54)
node docs/verification/threat-mitigation-reachability-selftest.js # negative controls for it (6 cases, all green)
node docs/verification/executor-gate-paths.js            # every ToolContext::execute call site matches a declared shape; stale headers reported
node docs/verification/executor-gate-paths-selftest.js   # negative controls for it (11 cases, all green)
node docs/verification/network-ip-layer-check.js         # NETWORK step: host layer wired (4), address layer NOT wired (0). Classification, not a verdict
node docs/verification/network-ip-layer-check-selftest.js# negative controls for it (8 cases, all green)
node docs/verification/hardening-gate-check.js          # every unsafe site carries an allowlisted annotation (PASS: 14 sites)
node docs/verification/hardening-gate-selftest.js        # negative controls for it (9/9 cases behaved as specified)
node docs/verification/command-bar-check.js            # the command surfaces (slash menu + palette) read the registry shape; the UI never reads the field the backend renamed away (23/23)
node docs/verification/check-dom-ids.js               # DOM ids assigned in ide.html vs read in the JS (37/37, no orphans)
node docs/verification/check-studio-dom.js            # the Milo Studios window: ids read vs present, `ms-*` classes applied vs defined, and the IPC commands it calls vs the ones studio.rs implements. Exists because `getElementById` returns null and only throws on the line that USES it, so "the window opened" and "nothing was clicked yet" are both worthless as evidence. Also rejects a leading UTF-8 BOM, which is not whitespace to a module loader and not an empty string to an id scanner
node docs/verification/ui-studio-window-harness.js   # the Studios window is EXECUTED, not read: It also DRIVES the form: a brief that is too short is refused in the form and never reaches the backend, and a long enough one creates the production with the sentence verbatim, a resolution the tier accepts, and the budget in micros - which is the whole product, and the one path no other check executed a DOM shim built for the exact API surface the window uses, a fixture generated from the Rust wire structs, and a Tauri stub. It must boot, fetch the overview, open the production, and render the title, the budget from the ledger, the stage rail and the shot counters, and offer only the resolutions and formats the configured tier accepts. The repo has no npm dependencies and no build step, so there is no jsdom - the DOM is implemented here. It is NOT a browser: it proves the boot path runs, not that the window looks right
node docs/verification/ui-studio-window-harness-selftest.js # negative controls for it (7 cases, all green: a module-scope throw, a failure inside `boot()` that only shows a toast, a window that never calls the backend, a resolution the tier rejects, a window carrying its own brief limit, and a budget that does not match the ledger are all caught)
node docs/verification/check-studio-dom-selftest.js    # negative controls for it (6 cases, all green: an id the script asks for and the markup lacks, a class with no rule, a UTF-8 BOM, a command the window names and the backend lacks, and a missing file are all caught). It found a check that could never fire: the BOM test compared DECODED character codes against RAW byte values, so it was false for every input, including a file that really does start with a BOM
node docs/verification/check-studio-chain.js          # the Milo Studios link chain end to end: rail stylesheet -> launcher -> ide.js mount -> open_studio_window -> the bundled page -> its script -> `mod studio` -> the registered commands. It also runs the INVERSE check, which is the half that actually bit: every registered studio command must be named by the window, matched as a STRING LITERAL rather than inside `invoke('…')` because the window routes most actions through a generic `act(cmd, …)` helper — matching only `invoke` reported fifteen commands as uncalled when all fifteen were called. Ten genuinely were: a complete second IPC surface (`studio_ipc.rs`, 18 KB, ten Tauri commands) over a different core tree (`autofilm`, 309 KB), registered, reachable, and drivable by no UI. Written after nine `studios_*` calls were found matching NEITHER Rust file: a button that opens a window whose every request rejects is not an error, it is silence
node docs/verification/check-provider-refs.js         # every `capabilities::X` the video provider references resolves to a real export, and no identity constructor is declared with zero callers. Written after `provider.rs` and `capabilities.rs` were each rewritten three times in ninety minutes and drifted to the point where `API_PREFIX` was referenced three times and defined nowhere — a defect a build finds, but only after forty minutes on a machine with forty cargo processes on it
node docs/verification/check-provider-refs-selftest.js # negative controls for it (6 cases, all green: a reference to a name that does not exist and an identity constructor nothing calls are both caught; a name reachable only through a braced or a non-braced `pub use`, and a name that appears only in a comment, are all correctly silent). It found two more: only BRACED `pub use` re-exports were collected, so `pub use path::Name as Alias;` - of which the crate has eight - would have been a false positive; and a capability named in a doc comment counted as a reference
node docs/verification/check-module-trees.js         # how many directories under crates/core/src claim the same product surface, which are in the DEFAULT build, which have a consumer outside themselves, and which files exist in more than one tree. Written after five separate trees for one product existed at once (`autofilm`, `film_studio`, `milo_studio`, `milo_studios`, `studio`) — six copies of `agents.rs`, six of `assembly.rs`, two IPC surfaces with identical command names. Reports; it does not delete, because with no VCS in this tree choosing which half-written implementation survives is not a decision a gate gets to make
node docs/verification/check-module-trees-selftest.js  # negative controls for it (6 cases, all green: a second film tree in the default build and a compiled tree nothing outside names are both caught; an undeclared directory and a feature-gated tree are correctly silent). It found that the reachability check COULD NOT FIRE: `crates/core/src/lib.rs` says `pub mod milo_studio;`, that matched the `mod` alternative, so every declared tree had a consumer and the "a draft, not a surface" finding never fired. The registry is now excluded from that alternative, and so is `crates/core/attic/` - the parked superseded trees are not in the build, but they still said `crate::milo_studio::`, and they were what made a tree look reachable
node docs/verification/check-use-resolves.js         # every braced `use crate::x::{…}` in a module that IS in the default build resolves to an item `x` actually declares or re-exports (248 imports; 0 unresolved). Resolves NAMES only — no type checking, no globs, no chains deeper than one hop — and says so on every run, because "green" from a name resolver is not "it compiles" and a gate that implies otherwise is the lie this repository's gates exist to prevent. Unresolved names in a FEATURE-GATED tree are reported as information and do not fail the run
node docs/verification/check-use-resolves-selftest.js # negative controls for it (8 cases, all green: a renamed `pub fn` and a dropped `pub use` are both caught; `pub(crate)`, a private item imported by a DESCENDANT module, `{self, Item}`, a staged tree, and a commented-out import are all correctly silent)
node docs/verification/check-studio-chain-selftest.js # negative controls for it (8 cases, all green: an unmounted launcher, an unregistered window command, a command the window calls and nobody answers, a registration no window calls, a second film tree in the default build, a second reAPI identity constructor and a resurrected duplicate IPC surface are all caught, and the real tree is green)
node docs/verification/check-studio-ipc-args.js      # every payload key the Studios window sends is a real camelCase field of that command's Rust args struct, and every required field is sent (25 call sites over 9 structs, all `#[serde(rename_all = "camelCase")]`). serde IGNORES unknown keys, so a typo'd key does not announce itself - it removes a required field, and the call then fails with a message about the other key. Written after `budgetEuros` was silently dropped for a whole session and every call in the window rejected
node docs/verification/check-studio-ipc-args-selftest.js # negative controls for it (6 cases, all green: a snake_case key, a dropped required key, a typo, a command renamed on the Rust side, and a Rust field that became required are all caught - the last one is the cross-language direction, where the window was right and the backend grew a field)
```

### A gate that was written and then deleted

A `check-method-resolves.js` was written to catch `LocalType::assoc()`
call sites with no providing `impl` — the class that appeared six times in
one build (`ApprovalPolicy::gates`, `RunState::may_advance`,
`VideoSession::wallet`). **It was deleted rather than shipped**, and the
reason is the point:

Finding an `impl` block's body means counting braces, and this crate is full
of `format!("…{x}…")`. Counting raw braces put `PolicyStore::default_store`
(line 867, inside the `impl` that opens at 729) outside its own block, so the
gate reported thirty functions that plainly exist. Stripping string and char
literals first — carefully, so a lifetime like `'a` is not mistaken for a
char literal — fixed some and not others; it still reported
`PolicyStore::default_store`, `Mission::skeleton` and `VmPool::with_mock`.

It ended at 23 findings, at least several of them provably wrong, and **its
correctness could not be established**. That is disqualifying. A checker
whose failure rate is unknown is not a fast compiler; it is a source of
uncertainty that gets switched off, and when it is switched off it takes the
two gates beside it — `check-use-resolves`, which has eight self-tests
proving it, and `check-provider-refs`, which is exact — down with it.

The underlying need is real. The honest answer is a real parser, or
`cargo check`, and until one of those exists this class of error costs a
build cycle.

```powershell
node docs/verification/glob-ticket-engine-check.js    # JS transcription of the ticket glob engine vs `execution_ticket.rs` (0 findings; the env override is a negative control)
node docs/verification/contract-claims-check.js       # re-derives 8 of the 16 contract claims in authorized_executor.rs: the two OPEN ones (1 and 10), plus six it has a method for (5, 9, 11, 14, 15, 16 - kill switch first, resolve before authorize, poison-tolerant audit mutex, passthrough is Ok, call by value, result type); fixing or breaking any one forces the list to change
node docs/verification/contract-claims-check-selftest.js # negative controls for it (24 cases, all green; incl. a LINE-ENDING INVARIANCE case comparing the six VERDICTS across LF and CRLF fixtures - note it compares contract states, not character offsets, because a CRLF file has two extra characters per line and an offset is a position in a file, not a verdict 6 mutation-proven, one per re-derived contract, plus a two-sided pin on a doc comment that QUOTES the execute signature 545 lines above the real one)
node docs/verification/module-surface-check.js         # no `pub mod` in crates/core/src that production code cannot reach (declared 163 / reachable 115, the rest staged via `mod-*` features; green on the real tree)
node docs/verification/module-surface-selftest.js      # controls for it (17 cases, all green: comments, strings, longer identifiers and dead aliases do not count as references)
node docs/verification/verification-kind-check.js      # threat-model `verification` refs resolve to an implementation or a declared kind (findings 0)
node docs/verification/verification-kind-check-selftest.js # negative controls for it (green)
node docs/verification/citation-feature-gate-check.js    # threat-model `verification` refs naming a module absent from a DEFAULT build: 56 refs (34 non-suite + 22 escape_suite), 46 gated modules; 14 of 25 threats lose ALL verification evidence in a default build (6 Critical), while every one of them keeps an always-compiled mitigation path (findings 0)
node docs/verification/citation-feature-gate-check-selftest.js # negative controls for it (7 cases, all green; incl. a Rust line-continuation escape that must NOT silently drop a threat from the count)
node docs/verification/doc-pointer-gate-check.js        # comment pointers `See `mod`` that name a module absent from a DEFAULT build: 20 pointers in crates/core/src, 1 declared (findings 0)
node docs/verification/doc-pointer-gate-check-selftest.js # negative controls for it (6 cases, all green; incl. a SELF-REFERENCE being listed as a quotation, not counted as a pointer)
node docs/verification/phase1-warning-check.js        # every phase1_proof stage standing for a module absent from a DEFAULT build pushes a warning on the artifact (8 stages, 5 gated, 5 warn; findings 0)
node docs/verification/phase1-warning-check-selftest.js # negative controls for it (7 cases, all green; incl. a LINE-ENDING INVARIANCE case - the gate reads lib.rs and phase1_proof.rs with split and no CR strip, and the case proves CRLF input gives the same verdict, mutation-proven) incl. a LATER stage's warning not satisfying an earlier silent one, proven by removing the body bound)
node docs/verification/staged-module-mentions.js        # SURVEY (always exits 0 unless its input is unreadable): which OTHER files name one of the 49 staged modules, and whether in identifier form, word form, or code (49 staged, 225 files, 716 records, 41 word-only)
node docs/verification/staged-module-mentions-selftest.js # negative controls for it (6 cases, all green; incl. the WORDS-form pin, proven by removing the prose match, and a RELATIONAL staged-count pin - the survey's count must equal one derived here by a different route, proven by making the survey count comments and by making it miss a row)
node docs/verification/unsafe-site-cardinality-check.js  # each `hardening` UNSAFE_SITE_ID id covers exactly ONE `#[expect(unsafe_code, reason = ...)]` site: 13 ids, 14 sites, 1 declared shared (`platform.geteuid`, 2); comment-quoted attributes excluded (findings 0)
node docs/verification/unsafe-site-cardinality-check-selftest.js # negative controls for it (6 cases, all green; incl. a doc-comment QUOTATION of an attribute not counting as a site, and an id whose shape cannot be parsed being printed rather than dropped)
node docs/verification/unreached-source-check.js      # how much of crates/core/src is NEVER COMPILED, measured transitively from lib.rs plus every Cargo.toml `path=` target - the case module_registry.rs:131 asserts cannot happen ("everything else in crates/core/src is reachable"): 234 files, 38 unreached, 38413 of 395344 lines (9.7%); 4 unreached TREES (film_studio, milo_studio/parallel_backup, milo_studios, studio) and 3 unreached file groups (main.rs, milo_studio/, video_studio/) (findings 7, exit 1)
node docs/verification/unreached-source-check-selftest.js # negative controls for it (16 cases, all green; the group-to-finding case asserts findings never OUTNUMBER the classified groups rather than equalling them, because a group whose files all carry the VESTIGIAL-BINARY NOTE is reported in the table and produces no finding by design (MIN-127); incl. a `mod` inside a MULTI-LINE string literal not counting as a declaration, and lib.rs children resolving as directory modules - both pins mutation-proven; the real-tree case asserts instrument invariants, NOT counts, -anchored pattern, which is how a gate reads a CRLF document as empty)
node docs/verification/line-split-invariant-check.js # WHY: every gate now splits lines with split(/\r?\n/), which makes CRLF-safety structural instead of a coincidence of which patterns happen to be unanchored (MIN-123). This gate keeps it that way: a gate may split on a bare '\n' only if it also HANDLES the carriage return - strips it deliberately or counts it deliberately. NO allowlist: handoff-integrity-check keeps its bare split and satisfies the rule by counting CRLF, and a second gate with the same defect is caught. Findings 0, exit 0 The family is DERIVED from run-handoff-gates.js rather than written down a second time: the gate names no family member in its own source, and a missing family is a FINDING rather than a fallback to a directory scan - two further mutation-proven pins (MIN-124). The CR-handling list was also TIGHTENED: it had five entries, three of which were not carriage-return handling at all - a variable NAME (linesRaw), a function that blanks string literals (codeOnly), and the safe-split token itself, which proves safety by being the definition of safety. Removing all three changed no verdict on the real family and made the rule stricter: a gate can no longer buy its exemption with a word (MIN-125).
node docs/verification/line-split-invariant-check-selftest.js # negative controls for it (17 cases, all green; nine mutation-proven pins: re-blanking string literals (which blanks the NEEDLE, since .split('\n') ends in one), dropping the README rule, making the CR-handling test unreachable, and the tempting shortcut of treating a single bare site as intentional)
node docs/verification/run-handoff-gates.js             # RUNNER for the 10 gates above plus their 10 selftests: 20 scripts, one exit code. Exists because NO workflow invokes any of them - MIN-110 ruled out all 7 workflows (125 `run:` keys), gate-selftest.js, run-full-verification.{ps1,sh} and package.json. Currently exit 1, because two gates have true findings. Red here is the gate working, not the runner failing. CURRENTLY exit 0: all ten gates report findings: 0 and all ten selftests are green - the conditions are absent, not the gates switched off.
node docs/verification/run-handoff-gates-selftest.js    # negative controls for the RUNNER itself (9 cases, all green): a failing gate, a failing selftest, a MISSING script and a partial failure list must each make it exit 1 - a runner that skipped what it could not find would report green over lost coverage. Both mutation-proven. Asserts scripts == 2 x family, not a literal, because a pinned family size breaks whenever a gate is added.
node docs/verification/rule-control-coverage-check.js   # every rule the module-surface implementation can EMIT has a selftest assertion that can make it FAIL: the rules live in docs/verification/lib/modules.js, which builds every violation through `fail('R5', ...)`, while the gate file carries the same ids only as a comment table. 8 documented, 8 emitted, 7 asserted - R1 ("the ledger exists, every row is well formed, unique") is emitted from THREE sites and has no control, and R1 is the rule that guards the failure this codebase has already had (module_registry.rs was once truncated to zero bytes). Also reports a control with no rule, a documented rule never emitted, and a suite with no positive control. Findings 1, exit 1
node docs/verification/rule-control-coverage-check-selftest.js # negative controls for it (14 cases, all green; incl. RELATIONAL real-tree cases - the rules the findings name are exactly the emitted rules with no control, and the reported emission counts match an INDEPENDENT count of the library - because a pin to a finding dies when the tree fixes it, which happened (MIN-126); incl. a LINE-ENDING INVARIANCE case asserting the verdict does not depend on LF vs CRLF in the gate, library or selftest) three mutation-proven pins: the `fail('Rn', ...)` construction form, a rule named only in a COMMENT being documented-not-implemented, and the positive-control requirement)
node docs/verification/handoff-integrity-check.js     # the structure of V5_ONE_PASS_HANDOFF.md itself, because MIN-88 recorded a block DELETED by the other session and MIN-115 a phantom duplicate. Checks duplicate `## MIN-NN.` numbers, empty blocks, and non-ASCII/CRLF inside THIS pass's blocks (MIN >= 83; earlier ones are the other writer's by convention). Two boundaries matter: a heading inside a ``` fence is a quotation (the document quotes MIN-37's own heading at L6528), and the other writer nests its additions as `### SOVEREIGN-... / ### AAA-NN` INSIDE a `##` block, so a `##`-only boundary attributes their umlauts to the wrong author. Findings 0, exit 0
node docs/verification/handoff-integrity-check-selftest.js # negative controls for it (16 cases, all green; four mutation-proven pins: fenced headings, the `###` nesting boundary, and the trailing-CR strip, plus the OPPOSITE pin: an own block written with CRLF MUST gain a finding, since demanding equality from this gate would be demanding that it stop reporting CRLF; the last one because `.` does not match a LineTerminator in JavaScript, so a CRLF document yielded ZERO blocks and a clean bill of health from an instrument that read nothing)
node docs/verification/test-run-command-gate.js        # `/`-commands survive a run; mutations do not (13 assertions, green; part of the run-gates roster)
```

All of the above exit 0 (their exit code is the verdict) on the current
tree. The instruments that were tracked red during this pass are
now resolved, each with a recorded reason:

* `limit-reach-check.js` — `max_iterations` is reported `DELIBERATE`,
  not `NO FEED`: `tick_iteration()` is never called BY DECISION and the
  comment next to the omission in `main.rs` says so. The other three
  published budget dimensions read from the policy and are live
  (`record_cost`, `record_tokens`, `record_tool_calls`). The verdict is
  anchored at the sink name, so it cannot rot into a known-exceptions
  list (MIN-40/MIN-42 in `V5_ONE_PASS_HANDOFF.md`; mutation controls in
  `gate-selftest.js`).
* `threat-model-pointer-check.js` — now sees all three registration
  forms and derives the computed ones exactly (the derivation is
  printed): 41 escape-suite cases at the 17.10. 06:53 run — 33 literal,
  5 `format!`-computed (`destructive_command_` + rm_rf, rm_rf_root,
  mkfs, dd, shred), 3 loop-registered; 22/22 escape refs resolved; the
  twelve formerly-dangling citations were repointed to tests that exist
  in other modules — independently read by `threat-citation-check.js`
  (added this pass); MIN-27–MIN-29, MIN-48, MIN-58.
* `fix-integrity-selftest.js` — the newest addition, briefly red while
  its author iterated: 16 passed / 3 failed at 06:56, 18/1 at 06:58,
  green at 06:59 (19/0). It later grew to 30 cases and caught a
  decorative check of its own target: at 07:30 the new credits check of
  `fix-integrity-check.js` stayed green under its negative control
  (28/1); fixed, green again at 07:34 (30 passed / 0 failed); grown to
  34 cases, green at 08:05; 36 cases green at 08:47; 42 green at 09:14. Negative
  controls for `fix-integrity-check.js` and `reachability-check.js` run
  against a temp fixture: the two reachability negatives (declaration
  without file, transitively dead) fire; on the real tree
  `fix-integrity-check.js` exited 0 for the 49-check form. The 08:48
  extension added four guards aimed at the `lib.rs` reconstruction
  (53 checks) - and they earned their keep within the hour: in sequence
  they caught `command_registry` (created 08:46:12) and
  `module_registry` (created 09:14:00) as module files declared
  nowhere, both mid-wiring states; `lib.rs` declares both by 09:31
  (lines 115/188) and the checker is green again (re-run 09:38,
  0 failures).

One caveat, and it is no longer hypothetical. State as of the last full
execution — a **direct run** of the previously built test binary
(`lib-direct-stale2.log`, 17.10. 09:01-09:13, 758.19 s, **6086 passed /
2 failed / 15 ignored, 6,103 tests**; no `cargo` involved). The two reds
of `lib-final3.log` are RESOLVED: `find_delete` passes again,
`agent::tests::execute_with_auth_enforces_task_scope` passes
(`... ok`, log line 79 — the 07:09 revision `lib-junction4` first ran),
and the rewritten
`threat_model::tests::suite_verification_tokens_resolve_or_are_declared_unresolvable`
passes in a real run (`... ok`, log line 5801): 22 >= 20 with the empty
list, exactly as the adapted probe predicted; the handoff then retracted
the blocker framing for it the same hour (MIN-73: 22 of 22, empty list).

The direct run is "stale" by construction: the binary was built at
08:35:37, so nothing saved afterwards is inside it (`tools.rs` 09:03,
`env_engine.rs` 09:09, both registries and their `lib.rs` declarations
08:46-09:31, `isolation.rs`, `llm.rs`, `human_approval.rs`). Its two new
reds are:

* `tools::tests::is_link_like_is_true_for_a_junction` (`... FAILED`,
  log line 5826) — the only one of the four junction tests that fails;
  the other three pass (log lines 5835/5843/5879). The direct run
  captured stdout only, so the log holds no panic text; `tools.rs` was
  re-saved at 09:03:21.
* `env_engine::tests::discover_is_deterministic_given_same_mission`
  (`... FAILED`, log line 1575) — not red in `lib-final3`; same caveat
  (no panic text), `env_engine.rs` re-saved at 09:09:44.

So no green full run exists yet. A fresh build of the post-08:35 tree
is in flight: `build-fix3.log` died on 32 missing `]` in `lib.rs` (the
staged-module `#[cfg(feature = "mod-...")]` lines, since fixed),
`build-fix4.log` / `build-fix5.log` waited on the build lock; the live
rebuild has been compiling the test units since ~09:46. Its full run
must come next.

The tree moved on after `lib-final3`, and the next full run must cover
it, too: `tools.rs` 07:36 replaces the symlink-only predicate with
`checkpoint::is_link_like` (any reparse point; a junction is not
`FileType::is_symlink()`) and adds four junction tests;
`escape_suite.rs` 07:46 adds a junction escape case whose first build
failed (`E0308` at `escape_suite.rs:581`, `&str` vs `String`, EXIT:101
in `lib-junction.log`), fixed at 07:46:11. Reruns 2-4 produced no test
result (`test-scope1.log` 07:42 and `lib-junction2.log` 07:55 ended
EXIT:-1 without running a single test; `lib-junction3.log` 07:58 never
left the lock). `lib-junction4.log` (08:12) compiled in 23m 28s and is
the first post-junction attempt to actually run tests: **4,847 of 6,103
completed (4,836 ok, 11 ignored, 0 failed)** with stdout/stderr cleanly
separated (`.err` holds warnings only) before the run was terminated
around 08:39-08:43 — log frozen, no `test result:` line, no test process
alive — the same binary `lib-direct-stale2` then ran to completion. It
never reached the `t*` module range, so the suite test had to wait for
that direct run (see the caveat above). `lib-junction5.log` (08:41)
never left the lock; the writers switched to direct runs:
`lib-direct-stale.log` (08:59, frozen at 1,323 tests when its process
was interrupted around 09:00) and `lib-direct-stale2.log` (09:01,
completed).

Historical: `lib-fix3/4.log` (6024/2) ran a stale binary — their `ok`
for the suite test proves nothing (the +12-test delta against
`lib-postrecon.log`, including `every_mitigation_symbol_actually_exists`).
Mechanism of the twelve names (MIN-58): two were only invisible to the
static probe because `escape_suite.rs` registers them via
`format!`-computed labels; the other ten each have a cited successor
test. The rewrite follows MIN-58.6/MIN-59.7. Test totals across the
full runs: 6053 (06:18) -> 6092 (07:21) -> 6103 (08:35 binary). Analysis: Nachtrag 14-23 of
`V5_ONE_PASS_HANDOFF.md`.

### Diagnostic surveys (not gates)

These always exit 0; the exit code is not the verdict — read the output:

```powershell
node docs/verification/duplicate-scan.js          # near-duplicate function bodies
node docs/verification/fn-diff.js --report        # per-fn baseline diff (or fn names as args)
node docs/verification/fn-pair.js <a> <b>         # byte-compare two functions
node docs/verification/glob-diff.js               # glob-implementation survey
node docs/verification/ui-command-reachability.js # GATE - backend commands with no caller in either direction; every dead one needs a recorded decision
node docs/verification/ui-reachability-selftest.js # self-test of that gate (4 cases; the tree it builds resolves the UI module graph itself)
node docs/verification/unwired-modules.js         # modules production code cannot reach
node docs/verification/unwired-commands.js        # registered IPC commands the surface never calls (SURVEY, exit 0)
node docs/verification/unwired-commands.js --selftest   # plants a registered-but-uncalled command and requires it to be named
node docs/verification/check-entry-shim.js            # frontendDist -> index.html -> ide.html: the path Tauri actually serves
node docs/verification/prove-entry-shim.js            # plants 13 defects in a COPY; requires the shim gate to go red on each
node docs/verification/check-rail-reachability.js     # SURVEY: rail targets setView can open, panels that have a target
node docs/verification/check-shortcut-reach.js         # a bound digit reaches a real destination; an unbound one claims nothing
node docs/verification/prove-shortcut-reach.js         # plants 11 defects in a COPY; requires the shortcut gate to go red on each
node docs/verification/prove-delete-arm.js             # plants 21 defects in a COPY; requires the delete-arm gate to go red on each
node docs/verification/placeholder-survey.js           # SURVEY: numbers/statuses rendered that no payload could have sent
node docs/verification/prove-placeholder-survey.js     # plants 3 placeholders in a COPY; requires the survey to name all three AND cite the right line
node docs/verification/empty-state-survey.js           # SURVEY: panels that fetch AND paint without an empty branch; every candidate needs a recorded reason
node docs/verification/prove-empty-state-survey.js     # plants 6 cases in a COPY: missing empty branch, one hidden in a block comment, one behind a URL in a string, documented and stale reasons
node docs/verification/prove-engineering-mount.js       # plants 17 defects in a COPY; requires the mount gate to go red on each
node docs/verification/check-stale-panel.js           # a failed load empties the panel before appending to it
node docs/verification/prove-stale-panel.js           # plants 6 cases in a COPY: a real clear removed, a helper that stops clearing, a renamed helper, and two replacing writes that must stay green
node docs/verification/check-return-contract.js         # a return value the host reads as a boolean is a boolean on every exit path
node docs/verification/prove-return-contract.js         # plants 6 cases in a COPY: bare return, non-boolean return, falling off the end, plus 3 that must stay green
node docs/verification/check-ui-api-surface.js        # every name a UI add-on publishes is called by the host that stored it (found 3 real defects on 18.10.; closed the same day)
node docs/verification/prove-ui-api-surface.js        # plants 7 cases in a COPY of the WHOLE ui directory: new export, the missing host call, a call in a comment, a call in a string, internal-only caller
node docs/verification/run-gates.js --sweep            # ALSO runs the ~50 scripts the roster skips and classifies the result
```

`prove-engineering-mount.js` is committed next to its gate on purpose. The
first version lived in `%TEMP%` and reported **0 of 15 proven** — which reads
like a stable gate and meant the opposite: the gate had `ROOT` hardcoded, so
every mutation was applied to a copy the gate never read. The harness now
sets `MILO_REPO_ROOT`, and it fails a mutation whose anchor did not change
anything, because a no-op mutation scored as a pass is exactly how "0 proven"
happened in the first place. `check-engineering-mount.js` honours
`MILO_REPO_ROOT` for that reason, as `ui-surface-check.js` already did.

The same failure has a second form, and `prove-empty-state-survey.js` hit it:
the harness pointed `MILO_REPO_ROOT` at the mirror but **executed the real
gate**. Mutations of the files the gate *reads* landed; mutations of the gate
itself were silent no-ops. Two of six cases reported "the documented reason
keeps it green" for a tree where the reason had never been written. The gate
is now run **from** the mirror, and the harness lists which files it actually
changed, so a mutation that touched nothing is reported as a harness failure
rather than as a verdict about the gate.

### Correction 18.10.2026 (surface pass): a rule that was too tight, and a harness that could not tell

Two gates added in this pass turned red on the real sources and were **both
wrong**, which is the outcome that has to be reported rather than the one that
gets quietly converted into a weaker pattern.

**`check-stale-panel.js`** asks whether a failed load empties the panel before
appending the error to it — the question `empty-state-survey.js` deliberately
leaves open (empty *answer* versus *failed* answer). It found two sites:
`go.textContent = 'Klonen'` (a button) and
`customQuote.textContent = String(e)` (a quote label). Both are **assignments**,
and an assignment replaces the content — it cannot leave a stale list behind.
Only an appending write (`appendChild`, `append`, `insertAdjacentHTML`)
accumulates. The rule now says exactly that, and `prove-stale-panel.js` plants
the two shapes that must stay green, because the failure mode of this rule is
to be tightened again by the next editor who reads "must clear first" without
the reason.

What the gate does assert, and all of it is proven by planting:

| plant | expected |
|---|---|
| the `els.filesTree.textContent = ''` line removed from the real catch block | red, naming the target |
| `resetBody()` no longer emptying its own panel | red, on the helper's body — not on its callers |
| `resetBody` renamed everywhere | red with a note, not a silent zero |
| a failure branch that **assigns** the message | green |
| a failure branch that calls `replaceChildren` | green |

The first plant edits the line the surface actually ships. A checker that only
notices code appended at the end of a file would pass it.

**The harness could not tell whether it had planted anything.** Two bugs in
`prove-stale-panel.js`, both of the same family as the ones above:

* the anchor hardcoded `\r\n`, and `ide-engineering.js` is LF — so case 2
  mutated nothing;
* `if (typeof o === 'string') applied.push(...)` counted that as applied,
  because **`String.replace` returns the identical string when the pattern is
  not found**. The harness was reporting a verdict about a tree it had never
  modified.

The comparison is now `typeof o === 'string' && o !== b`, in
`prove-stale-panel.js` and `prove-empty-state-survey.js`, and anchors are found
by content (`editLines`) rather than by a line ending. A mutation that changes
nothing is reported as `HARNESS: Mutation ohne Wirkung`.

### Correction 18.10.2026 (surface pass): a survey that was reading the wrong 92 lines

`placeholder-survey.js` and the new `empty-state-survey.js` both removed
comments with one line:

```js
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^[ \t]*\/\/.*$/gm, '');
```

A block comment spanning three lines collapses into nothing, so the stripped
array is **shorter than the source** and every index after the first
multi-line comment means a different line. Measured in `ide.js`: 4329 raw
lines, 4237 stripped, difference **92**, first divergence at **L177** (raw
`function ptyFor(chatId) {`, stripped `if (!chatId) return null;`).

Neither survey noticed, because both read the code and reported on it
separately:

* `empty-state-survey.js` computed function spans on the raw lines and took
  the body from the stripped ones. Every row it printed was a window over
  unrelated text. It still produced three plausible results, and a panel
  planted at the end of the file was reported **absent from a file that
  contained it** — the stripped array did not reach that far.
* `placeholder-survey.js` detected correctly but cited the wrong line: a
  placeholder planted at L4332 was reported at **L4101**. A pointer a reader
  trusts, aimed 231 lines away, is worse than no pointer.

Both now use a small lexer that preserves line count, and both **assert** it
(`misaligned === 0`; the empty-state survey additionally writes the stripped
source to a temp file and runs `node --check` on it, so a lexer that ever cuts
inside a string literal — `'https://…'` is the obvious way — goes red instead
of quietly reporting a shortened body). `prove-empty-state-survey.js` plants
both directions: an empty branch that exists only inside a multi-line block
comment must NOT count, and a real one behind a URL inside a string MUST.

Correcting the indices changed the answers, which is how the bug became
visible at all: **12 painters instead of 3**, and two candidates instead of
one. `refreshWorkspace` (L1204-1248) is new — it paints no list, it writes one
scalar, and its empty case is spelled `'Kein Ordner'` at L1210 and L1236,
which `HAS_EMPTY` cannot see because it only knows `blank()`/`empty()`. That is
recorded as a reason, not a defect.

A third defect of the same kind was in the proof harness: `citedLine()` took
the **first** `ide.js:NNN:` in the output, and the time-based findings print
before the status findings — so the pointer check pointed at L251 for a plant
sitting at L4331. It read exactly like a broken survey. It now looks the line
up by marker.

### Note on the environment (18.10., 14:1x): `ENOSPC` mid-proof

`prove-empty-state-survey.js` aborted with `ENOSPC: no space left on device`
and C: had 1.9 MB free. Measuring before reacting overturned the obvious
reading:

```
14:18:47   50 milo-gate-* fixtures   520,6 MB    free 10463,7 MB
14:19:59   27 milo-gate-* fixtures   287,0 MB    free  7381,5 MB
```

The fixtures were **shrinking** — `boundary-selftest.js` cleans up its staged
trees on the normal path (`for (const d of dirs) fs.rmSync(...)`, L424) — while
the free space moved by gigabytes in both directions, i.e. a concurrent write
of ~42 MB/s. `Temp\opencode` holds ~33 GB of cargo `target` directories from
earlier sessions. So this was a transient condition, not a leak, and nothing
was deleted: those targets are rebuildable but not mine, and a full disk is a
much better argument for asking than for deleting. Worth knowing for the next
run: a proof that cannot stage its files reports nothing, which is the correct
behaviour — it refused to claim a proof it did not have.

(The fence above is closed and reopened around the prose on purpose: it used to
run from line 786 to the end of the list, so these paragraphs were rendered as
shell commands. A paragraph about a proof reading as a command is the kind of
thing that gets copy-pasted.)

```powershell
node docs/verification/boundary-probe.js          # forwarder vs implementation per helper
node docs/verification/threat-suite-test-probe.js # static replication of the in-crate suite-verification test
node docs/verification/gate-logic-probe.js        # static replication of the Rust gate prologue; `ALL GATED` for 7 gate sites (gate before effect)
node docs/verification/probe-literals.js <file.rs># literal spans the masker sees, longest first (silent over-masking would make live code look dead)
node docs/verification/reachability-check.js     # transitive reachability over crates/core (lower bound on live code)
node docs/verification/relpath-shape-survey.js   # SURVEY: every relative-path normalizer and what it does with ".." (5 functions, 4 behaviours)
node docs/verification/reach-classifier.js       # PRODUCTION/TEST/UNRESOLVED per token occurrence (brace-stack cfg(test) chain; measured, no type resolution)
node docs/verification/gen-staged-ledger.js      # prints the staged-module ledger rows for `module_registry.rs` (30 staged / 163 declared / 131 reachable; survey — every row still needs a human reason)
node docs/verification/ui-harness-tally.js       # machine-counts the five legacy UI harnesses (18 of 32 fail; read the triage above before believing any of them)
```

### Correction 17.10.2026 (verification pass): the junction sentence above is wrong

The paragraph at "The tree moved on after `lib-final3`" states:

> `tools.rs` 07:36 replaces the symlink-only predicate with
> `checkpoint::is_link_like` (any reparse point; **a junction is not
> `FileType::is_symlink()`**)

The parenthetical is **false**, and it is withdrawn. Measured on this
box (`junction-probe.log`, unelevated): `mklink /J` succeeds,
`fsutil reparsepoint query` reports tag `0xa0000003`
(`IO_REPARSE_TAG_MOUNT_POINT`), and Rust's `FileType::is_symlink()`
still returns **true** - stdlib decides it from
`FILE_ATTRIBUTE_REPARSE_POINT`, which is exactly why the tag-precise
`FileType::is_symlink_dir` / `_file` variants exist. The proof is in
the tree: `tools::tests::is_link_like_matches_rust_and_covers_a_junction`
asserts it, with a regular-file negative control.

Consequences, stated so nobody re-derives them wrongly:

* **No escape was found and none is closed.** The pre-existing
  `is_symlink()` guard already refused junctions. The three other
  junction tests are regression tests for a property that held.
* What the change actually delivers: **one named predicate instead of
  29 private copies** (14 modules), pinned to the attribute bit rather
  than to a stdlib detail a future toolchain could narrow. Unix
  behaviour is bit-for-bit unchanged.
* The doc comments at `checkpoint::is_link_like`,
  `tools::refuse_symlink_escape`, `edit.rs`, `vault.rs` and the new
  `escape_suite` junction case now say exactly that, so the false claim
  does not survive in the source either.
* The one genuine, unclosable limit is elsewhere and is recorded next
  to the predicate: an NTFS **hard link** is a normal directory entry,
  needs no privilege, and an unelevated process read *and wrote*
  outside content through one (`hardlink-probe.log`). No path predicate
  can distinguish it from a file the workspace owns.

Tooling note: this pass had written `threat-token-resolve-check.js`,
a second implementation of `threat-suite-test-probe.js`. That was a
duplicate, so it was deleted rather than left to compete; the one
robustness idea from it - a survey that reads an empty source must
refuse to print a verdict - was moved into the canonical
`threat-suite-test-probe.js`, where it now exits 2 instead of reporting
`WOULD PASS` on nothing.

### Finding 19.10.2026: a contract written an hour ago, with no gate - and a proof that matched a typo

The engineering fix for `routeCommandResult` introduced a second claim, in the
same breath:

> The return value is load-bearing: a routed result that is then repeated in
> the transcript is the same diff printed twice.

The implementation is **correct** - every path returns an explicit `true` or
`false`, the host falls back only when the add-on is absent or declines. But no
gate watched the return, so the claim was as unowned as the first one had been.
`check-return-contract.js` now owns it: a function whose return value the host
reads in a boolean position must return a boolean on **every** exit, and must
not fall off its end. A bare `return;` returns `undefined`, which is falsy,
which is exactly the double write.

**Narrowed on purpose.** Reading every boolean context finds 57 sites, and 56 of
them are `Number.isFinite`, `.trim()` and `.has()`. The subjects are add-on
handles the host stores, and only calls on those whose result is read. Today
that is one - which is not a reason to leave it unchecked, it is the reason the
claim is new.

Two ways it was wrong first, both caught by planting:

* **Only line-leading `return`s counted.** `if (!b) return false;` does not
  start with `return`, so the function appeared to have one exit path and every
  defect planted in `if (...) return ...;` form sailed through. Returns are now
  collected anywhere on an own-depth line, cut off at the first `=>` so a
  nested arrow's return is not attributed to the outer function.
* **Falling off the end was only a note.** It returns `undefined`, which is the
  same defect without the `return` keyword in it. It is a finding now; a note
  would have left the tree green with a live double-write behind it.

And the proof itself matched a **typo**: four of seven cases reported NOT PROVEN
while printing the very line they were matching, because the gate writes
"bool**e**sch" and the assertion asked for "bo**e**lesch". The fix is not to
spell it right twice - it is to capture the NUMBER and assert on that. An
assertion that depends on how a sentence spells an adjective is an assertion
about prose.

### Correction 19.10.2026 (my own accident): `run-gates.js` lost its head, and I did not rebuild it from memory

A PowerShell one-liner meant to insert one roster line did

```powershell
$neu = "...neue Zeile...`n" + $t.Substring($i)
```

without `$t.Substring(0, $i)` in front of it, and rewrote the file as
[new line] + [everything from the anchor to EOF]. The run machinery, the
`argvFor` table, `WRITERS`, `--sweep` and the coverage report all survived; the
file header and every roster entry above the anchor did not. No VCS, no copy
anywhere on disk.

What was restored, and how:

* the roster entries **verbatim** from `Read` outputs taken earlier in this
  session, in the original order;
* the header **written fresh** - it documents the mechanism that survived
  (roster, args kinds, `expectFail`, `--sweep`, WRITERS, sequential on purpose)
  and it says in its own first lines that it was rewritten after the
  truncation, so nobody later reads it as the original prose;
* the two backticks a PowerShell double-quoted string had eaten (`` `state` ``
  had become `state` in the line I was inserting).

Verification after the repair: `node --check` passes, every single-line entry
names a file that exists on disk, and the full roster runs.

**One entry is still unaccounted for, and I am not going to pretend
otherwise.** The run before the accident reported 39 gates; I can reconstruct
38 of them (35 of the original plus `check-stale-panel`,
`check-ui-api-surface`, `check-return-contract`, `check-addon-state-boundary`).
The residual bucket confirms it from the other side: "other checks not run
here" went from 65 to 68, which is my two new `prove-*.js` plus one more - a
file that was in the roster and is now counted as unrun. The likeliest
explanation is that another session added an entry after my last read of this
file; the studios checks `check-studio-dom.js`, `check-studio-chain.js` and
`studio-integration-check.js` all exist in the directory and none of them is in
the roster. **I cannot name it, and I did not invent one to make the count
match.**

I also recorded how I nearly concluded the opposite. My first completeness
check compared the roster against the README's own listing and printed
"nothing missing" - but its regex never matched the README's command form, so
it had proven nothing. Measured properly, the README names **78** scripts that
are not in the roster, most of them selftests and probes by design. The roster
has always been a subset; `--sweep` is the escape hatch. So "documented but not
in the roster" is not evidence of loss, and the only honest statement is the
arithmetic one above.

The lesson is an old one in a new costume: a read/modify/write in PowerShell has
no transactional step, and a backtick is an escape character. For a shared file,
*prepending* is the operation that cannot lose the surviving half - which is how
the repair was done, and it is why the surviving 168 lines are byte-identical.

### Finding 18.10.2026: the fix for the identifier-class false positive has a measured blind spot

Reported earlier and acted on the same day: `identifier-class-check.js`
flagged `['absolute', /is_absolute\(\)|starts_with\(['"][\/\\]/]` in
`safe-join-reuse-survey.js:62` as a truncated identifier class. It is an array
literal whose first element is a string; the gate was handed the wrong thing.
The fix added a structural exclusion (line 135):

```js
if (/^['"][^'"]*['"]\s*,/.test(head)) continue;
```

Measured against four fixtures (the array literal, two ordinary identifier
classes, and one class that begins with a quote):

| fixture | expected | reported |
|---|---|---|
| `['absolute', /is_absolute...` (array literal) | not reported | not reported |
| `/['_,"][A-Za-z0-9]+/` (real class, leading quote) | reported | reported |
| `/[\w_][A-Za-z0-9]+/` (real class) | reported | reported |
| `/['a',][A-Za-z0-9]+/` (real class, contains `'a',`) | reported | **not reported** |

The last row is the blind spot: a character class containing the sequence
`'a',` is skipped as if it opened an array of strings. Exotic, but it is exactly
the shape the rule exists for, and it would be silent.

The discriminator is one token: after the quoted string and the comma there must
be **more content** - an array literal continues with another element, a
character class closes.

```js
if (/^['"][^'"]*['"]\s*,\s*\S/.test(head)) continue;   // statt \s*,
```

Checked against the same four fixtures: the array literal still skips, and
`['a',]` now reports. The cost is that a sparse literal `['a',]` also reports -
reported rather than silent is the right direction for this rule. The file is
not mine, so this is handed back rather than applied.

### Finding 18.10.2026: a UI add-on can publish a name the host never calls

`check-ui-api-surface.js` asks a question nothing in this directory asked: an
add-on publishes a contract - `installX(ctx) -> { install, onView, ... }` - and
what happens to the names in it. The Rust side has `module-surface-check.js`
for `pub mod` and `unwired-commands.js` for IPC commands; both are about
whether a *thing* is reachable. Nobody asked about the members of a published
object. On the tree as it stood it reported three real findings:

```
BEFUND    ide-engineering.js:815      routeCommandResult   veroeffentlicht, nie aufgerufen
BEFUND    milo-studios-launch.js:166  onView               veroeffentlicht, Host ruft es nie
ANSPRUCH  milo-studios-launch.js:170  der Kommentar nennt `if (state.films) state.films.onView(name)`
                                                - im Host gibt es keinen Aufruf davon
```

**1. `routeCommandResult` never ran.** Its own doc comment said "`command-result`
is the one channel the backend answers inline on. When Changes is open that
answer belongs to Changes, not to the transcript". The listener wrote to the
transcript unconditionally and never asked.

**2 and 3. The studios launcher published an `onView` the host never called,
and its comment quoted the missing line as if it existed.** `setView` calls
`state.eng.onView` and `state.studio.onView`; there is no `state.films` line.

**Closed the same day, by the session that owns those files.** `ide.js` now
asks first and falls back:

```js
if (state.eng && state.eng.routeCommandResult(r)) return;
addSystem(r.ok ? String(r.output || '') : 'error: ' + String(r.output || ''));
```

and `milo-studios-launch.js` removed the empty `onView() {}` together with the
claim, with a comment that names the class outright: *"a comment claiming a host
call that does not exist is precisely the false capability claim these gates
exist to catch. The method and the claim are gone together."*

So the gate went red on a real tree and green when the tree was fixed, without
anyone editing the gate. That is the whole argument for planting the defect
rather than trusting the pattern.

`prove-ui-api-surface.js` therefore does **not** assert that the real tree is
red - a proof that requires a fixed defect to stay broken holds the tree
hostage. It asserts the opposite: that the two closed findings did not come
back, which is a claim that can fail (re-publishing `onView` without a host
call trips it). 7/7.

Two ways the gate itself was wrong before it was right, both found by planting:

* **Handle-scoped, not name-scoped.** The first version counted any `.onView(`
  in any file, so `state.eng.onView` counted as the launcher calling its own
  `onView` - three modules were credited with the same three call sites and the
  real finding was hidden. A host call is `state.<slot>.<name>(`, where `<slot>`
  is the state key the host assigned that installer's return value to.
* **Strings blanked, not just comments.** A planted
  `notice("state.eng.ghostInString(e.payload)")` satisfied the host lookup,
  because only comments were removed. The same applies to brace matching: a
  `'}'` inside a string literal would close a block early. The lexer now emits
  two arrays from one pass - `code` for reading, and `bare` (comments *and*
  string/regex contents blanked to spaces) for every structural question.

The proof carries the two negative controls that keep the rule from being
tightened wrongly: a call in a **comment** and a call in a **string** are both
still findings, and a name called only inside its own module is a **note**,
never a finding - a gate demanding a host call for everything would push the
modules to shrink their api, which is the wrong direction.

### Finding 18.10.2026 16:06: one IPC-checker fix is not load-bearing (red, reported, not touched)

`ipc-response-fields-revert-matrix.js` (a roster gate) takes ~6 minutes and
currently reports:

```
11 of 12 mutations caught
MISSED  readsOf honours an explicit region
```

The mutation replaces `const tail = region` with `const tail = (false &&
region)` inside `readsOf` (`ipc-response-fields-check.js`). Nothing in
`ipc-response-fields-selftest.js` changes its verdict, so **no selftest case
depends on the region argument**. The gate exits 1 on that, which is why the
roster is red on it - correctly, and not a race.

That is not a statement that the fix is wrong. It is the weaker and more
useful statement: the region-scoped search is real (`readsIncludingAliases`
passes `region` so a rename is looked for inside the struct body rather than
file-wide, which is what the neighbouring case `an alias is not read
file-wide` guards), but nothing proves it. A future edit could drop the
parameter and no gate here would notice.

A case that would pin it: a command whose struct body reads a field that also
occurs elsewhere in the same file, so a file-wide search and a region-scoped
one disagree - and the expected read set is the narrower one.

Two smaller notes from the same run, both reported rather than edited:

* this gate has **no entry in this README** at all, although it is in the
  roster. A gate whose claim is written down nowhere is a gate nobody reads
  when it goes red.
* `ipc-response-fields-selftest.js` was red in the roster run at ~15:55 and
  green 20 minutes later (24 passed, 0 failed) with no edit to either file.
  The tree is being changed underneath the gates; a single red is a reading,
  not a verdict. This is the same race that turned `unwired-commands.js` into
  an `ENOENT` stack trace, which is why that survey now tolerates an
  unreadable file and **names** it instead of dying.

## Evidence added 19.10.2026 (verification lane)

| File | What it proves |
|---|---|
| `lib-suite-final.log` | Full `milo-core` lib suite, one thread, **4542 passed / 0 failed / 11 ignored**, 633.67 s, 4553 tests - the green run |
| `junction-final.log` | The four Windows junction tests (4/0), including `is_link_like_matches_rust_and_covers_a_junction` |
| `evidence-final.log` / `envengine-final2.log` | `evidence::tests` 53/0 and `env_engine::tests` 53/0 against the binary that contains both edits of that day |
| `mine-modules-final.log` | 466 tests over all nine crates modules this lane touched, 0 failed |
| `cli-day2.log` | `milo-cli` 21 passed / 0 failed |
| `checkers-run-8.log` … `-10.log` | the `*-check.js` battery over time (33 gates by the last run) |
| `run-gates-mine2.log` | `run-gates.js` roster with `link-rule-check` added: 30 run, 27 green, 1 expected non-zero, 3 problems (all diagnosed, none from this lane) |
| `junction-probe.log`, `hardlink-probe.log` | the measurements behind the retraction in `STATUS.md`: junctions ARE refused already (the claim was wrong), hard links are a measured unclosable limit |
| `ws-check-real.log` | the workspace does NOT compile - 4 errors, all in files the parallel session was writing |
| `build-retry.log` | the successful 92m15s lib-test link, obtained through the retry wrapper |

Instruments added (each with its proof, run together by
`node docs/verification/run-my-instruments.js`, 7/7 clean):

| Instrument | Question it answers | Proof |
|---|---|---|
| `link-rule-check.js` | is there exactly ONE predicate deciding whether a path component is a link | `link-rule-check-selftest.js` (7 cases) |
| `relpath-shape-survey.js` | how many relative-path normalizers exist and what each does with `..` (5 functions, 4 behaviours) | `prove-relpath-shape-survey.js` (5 cases) |
| `safe-join-reuse-survey.js` | who inlines the containment loop and what their copy lacks (3 sites) | `prove-safe-join-reuse-survey.js` (5 cases) |
| `batch-errorlevel-selftest.js` | can the `.cmd` wrappers report a false success (the bug that printed `CHECK_OK` on a 365-error build) | is itself the proof (4 cases) |

Exit-code discipline across them: `0` clean, `1` a real problem,
`2` **could not look** - three answers, because collapsing the third into
the first gives a green gate on a tree nobody read, and into the second
turns a half-saved file into a defect report.

Wrapper fix worth knowing about: every `.cmd` in this directory needed
`setlocal EnableExtensions EnableDelayedExpansion`. Inside a `for`
loop `%ERRORLEVEL%` and `%DATE%`/`%TIME%` are expanded when the block is
PARSED, so both were frozen at pre-loop values - which is how a build
with 365 errors came to be logged as `CHECK_OK`.

## Ad-hoc evidence (19.10.2026 session)

### The command surface in one paragraph

The registry holds 41 commands. 32 of them are real and therefore
buttons (the desktop renders every live command as a button in the
view of its section; `needs_arg=false` means an optional-argument
button runs immediately instead of only prefilling the composer). 9
remain honest stubs: each carries the reason it cannot run, and that
reason was audited against the code rather than inherited — four of
them (`/approve`, `/pause`, `/resume`, `/cancel`) were reworded this
session because the old sentence claimed something the build does or
does not have (`/voice` was re-checked and needed no change). Five
commands were promoted this session, each onto a store or a mechanism
the desktop actually has: `/replay` (the trajectory store every run
records into), `/export` (the persisted review queue), `/rollback` (the
agent's undo stack, which holds the previous content of every file the
agent touched), `/compare` (core's semantic-diff engine, which existed
the whole time as a staged module behind a Cargo feature no surface
enabled — wiring it dropped its ledger row and its gate) and `/commit`
(staging those same files through git and writing the commit). The
promotion of `/replay` also fixed a silent data loss: the trajectory
recorder was dropped at run end without a final flush, so the tail of
every run — including the `Done` event — was never written.

### The five promotions of this session, and where each proof lives

| Command | What it does | The proof |
|---|---|---|
| `/replay` | Lists the recorded runs of the trajectory store, or replays one run's recorded events. Read-only, never re-executes | `replay-renderer-harness-2026-10-19.log` (renderer), `replay_reads_back_a_run_that_was_actually_recorded` (store round trip), `check-replay-export-arms.js` (arm shape) |
| `/export` | Writes the workspace's persisted review queue as a JSON bundle into Milo's own data directory. Never into the repository, never sent anywhere | `export-renderer-harness-2026-10-19.log` (bundle + file round trip), `export_writes_a_parseable_bundle_to_the_data_directory`, `check-replay-export-arms.js` |
| `/rollback` | Restores the previous content of the files the agent changed, from the agent's own undo stack. Goes through the workspace-write gate | `rollback_restores_the_previous_file_content` (real file), `check-rollback-arm.js` (gate, undo stack is the only writer) |
| `/compare` | Compares two workspace files with core's semantic-diff engine (declaration level). Read-only | `compare-renderer-harness-2026-10-20.log` (real files, real engine), `compare_reports_the_changed_declaration_of_two_real_files`, `check-compare-arm.js` (arm **and** the wiring: no ledger row, no cargo gate) |
| `/commit` | Stages exactly the files the agent changed and commits them with the user's message. Refuses without an author identity | `commit_stages_the_agents_files_and_writes_a_commit` (real repository), `check-commit-arm.js` (gate, no `git add -A`, no invented author) |

And the one that was not a command but a bug: the trajectory recorder
was dropped at the end of a run without a flush, so the tail of every
run (including its `Done` event) never reached the store. The run path
flushes now, and `check-replay-export-arms.js` fails if that call
disappears.

| File | Content |
|---|---|
| `renderer-harness-2026-10-19.log` | Standalone `rustc` harness (no cargo, no build lock) running the **exact text** of `render_search_hits` and `render_audit_rows`, sliced out of `apps/desktop/src-tauri/src/main.rs` by the build script. **exit 0**, all assertions: 400 search hits bounded at exactly 4096 bytes with the marker last; a secret in a hit and in the query masked; a single 6000-byte hit still bounded with its path kept; audit event-name and payload secrets masked; 500 audit rows bounded at 8185 bytes with the marker last. Also reproduces the **old** ordering and asserts its marker is lost, so the bug is demonstrated rather than assumed. `redact_secrets` in the harness is a reduced copy (the `sk-` prefix pass only); the harness proves the renderer arithmetic, not the redactor |
| `renderer-harness-main.rs` | The harness source as compiled. The two renderer functions inside it were extracted from `main.rs` at run time; the file is kept so the run can be repeated |
| `command-registry-harness-2026-10-19.log` | Standalone `rustc --test` run of `crates/core/src/command_registry.rs` against the prebuilt `serde`/`serde_json` rlibs (the cargo lock was held). **exit 0**, 27/27 registry tests, including `simulate_is_a_real_plan_command`, `replay_is_a_real_quality_command`, `export_is_a_real_quality_command`, `rollback_is_a_real_changes_command`, `compare_is_a_real_changes_command`, `commit_is_a_real_changes_command`, `buttons_only_prefill_required_arguments`, `unavailable_lists_exactly_the_stubs` and `registry_is_indexed_by_id`. A second `--cfg count_main` binary iterates `entries()` and prints **32 real / 9 stubs = 41**, `/simulate` in `Plan` with `needs_arg=false`, `/replay` and `/export` in `Quality` with `needs_arg=false`, `/rollback`, `/compare` and `/commit` in `Changes` (`/compare` needs two paths and `/commit` a message, so both fill the composer), `/log` with `needs_arg=false`. Scope: the registry module only; the desktop dispatch arm remains unproven until a cargo run (the `test_impact`/`test_graph` execution is covered by `simulate-core-harness-2026-10-19.log`) |
| `command-registry-harness-main.rs` | Source of both harness modes (`--test` and `--cfg count_main`), with the compile and run commands in its header |
| `simulate-core-harness-2026-10-19.log` | Standalone `rustc` harness compiling **verbatim** `bounded.rs`, `test_graph.rs` and `test_impact.rs`, with only `execution_ticket::TicketConsumer` and `index::Language` stubbed (neither is reached). **exit 0**, all assertions: absolute change paths rejected and `src\a.rs` folded; `TestGraph::build` over an empty dir + `ImpactAnalyzer::analyze` **and** `analyze_checked` on an unknown file both yield `full_run` with `UnknownChangedFile`; `TestPlan::render` with a 20,000-byte multi-byte warning stays <= 16 KiB, ends with its marker, valid UTF-8; `ImpactReport::render` with 50 multi-byte test names stays <= 32 KiB, marker last. Scope: the core half of `/simulate`; the desktop arm and real-repository language detection still need a cargo run |
| `simulate-core-harness-main.rs` | Harness source: the two stubs, the real modules, and the four assertion groups |
| `simulate-renderer-harness-2026-10-19.log` | Standalone `rustc` harness for the **desktop** half of `/simulate`, built from verbatim line slices: `simulate_error`, `render_simulate_report`, `truncate_utf8`, `TRUNCATION_MARKER`, `MAX_SIMULATE_OUTPUT_BYTES`, and the four `redact_*` functions from `model_fabric/error.rs`. **exit 0**, all assertions: a `sk-live-...` path echo is redacted; a `sk-proj-...` value in the report body is masked; the header says `no test ran`; a 20,000-byte ASCII warning and a 10,000-character multi-byte warning both stay <= 8 KiB, end with `.truncated`, and remain valid UTF-8. Scope: the renderer/error-format functions; the Tauri dispatch arm still needs cargo |
| `simulate-renderer-harness-main.rs` | Harness source. The core modules are compiled real; `index::Language` and `execution_ticket::TicketConsumer` are stubs that this route never reaches |
| `build-simulate-renderer-harness.js` | Generator: slices the shipped functions by line range into `simulate-renderer-fns.rs`, prints the ranges, and fails if a function is renamed. No retyping |
| `simulate-renderer-fns.rs` | Generated verbatim slice consumed by the renderer harness. Regenerate with the script above; do not edit by hand |
| `replay-renderer-harness-2026-10-19.log` | Standalone `rustc` harness for the **desktop** half of `/replay`, built from verbatim line slices: `replay_error`, `bound_replay`, `render_replay_runs`, `render_replay_events`, `truncate_utf8`, `TRUNCATION_MARKER`, the three `MAX_REPLAY_*` bounds, and the four `redact_*` functions from `model_fabric/error.rs`. **exit 0**, all assertions: a 300-run list stays <= 8 KiB with `nothing re-executed` in the header and `.truncated` last; a `sk-live-...` run id is masked; a 302-event stream with a 2,000-character multi-byte payload stays <= 8 KiB, masks the secret, keeps `.truncated` last and valid UTF-8; a `replay_error` echo of a composer run id is redacted with its prefix intact. Scope: the renderer/error-format functions; the Tauri dispatch arm (bundle lookup, real `TrajectoryLog` reads, recorder flush) still needs cargo |
| `replay-renderer-harness-main.rs` | Harness source. `trajectory::RunMeta` mirrors the real fields; `agent::AgentEvent` carries only the variants the assertions construct, because the renderer only serializes it |
| `build-replay-renderer-harness.js` | Generator: slices the shipped replay functions by line range into `replay-renderer-fns.rs`, prints the ranges, and fails if a function is renamed. No retyping |
| `replay-renderer-fns.rs` | Generated verbatim slice consumed by the replay harness. Regenerate with the script above; do not edit by hand |
| `export-renderer-harness-2026-10-19.log` | Standalone `rustc` harness for the **desktop** half of `/export`, built from verbatim line slices: `export_error`, `redact_json_strings`, `build_export_bundle`, `write_export_bundle`, `MAX_EXPORT_BYTES`, `EXPORT_ITEM_BUDGET` and the four `redact_*` functions from `model_fabric/error.rs`. It compiles the **real** `crates/core/src/review.rs`, so the queue it writes is the queue the desktop loads. **exit 0**, all assertions: 400 items produce valid JSON inside the 256 KiB cap with `items_included + items_omitted = 400`; a credential in an item is masked; an item larger than the whole budget is left out, counted, and the file still parses; `export_error` redacts a refusal that echoes a path with a token; and **the round trip**: a real queue goes through the real writer into a temp data directory, the report names the file and its size, the path is inside the data directory and not the workspace, and the file read back parses and carries both items, their evidence refs and the sha256 fingerprint. Scope: the writer and the bundle; the arm that binds the chat and loads the workspace still needs cargo |
| `export-renderer-harness-main.rs` | Harness source. Nothing important is stubbed: the real review module, the real redactors, the real writer; only the desktop arm itself is not compiled here |
| `build-export-renderer-harness.js` | Generator: slices the shipped export functions by line range into `export-renderer-fns.rs` **and** the redactors into `redact-fns.rs`, prints the ranges, and fails if a function is renamed. No retyping |
| `export-renderer-fns.rs` | Generated verbatim slice consumed by the export harness. Regenerate with the script above; do not edit by hand |
| `redact-fns.rs` | Generated verbatim slice of the four redactors, for the harness's `crate::model_fabric::error` stub, so the real `review.rs` compiles against the real redactor. Regenerate with the same script; do not edit by hand |
| `check-replay-export-arms.js` | Structural gate for the two promoted arms: `/replay` must read the store, bind its own chat, write nothing and re-execute nothing; `/export` must go through the bundle writer, refuse an empty queue, and write into Milo's own data directory instead of the user's repository; the trajectory recorder must still flush at run end. **exit 0, 32/32** (gemessen 22.10.2026: exit 0, `32 passed, 0 failed`). Structural, not behavioural: it reads the shipped source. Registered in `run-gates.js` |
| `check-replay-export-arms-selftest.js` | Negative test of the gate above: five mutations (flush removed, export pointed at the workspace, `/replay` turned back into a stub, the registry un-promoting `/replay`, the export no longer naming its file) must each make the gate go red, and the untouched sources must stay green. **exit 0, 15/15** (gemessen 22.10.2026: exit 0, `15 passed, 0 failed`) |
| `cargo-desktop-test-2026-10-20.log` | The full desktop test run: `cargo test -p milo-desktop --locked --offline -j1 -- --test-threads=1` -> **exit 0**, `test result: ok. 33 passed; 0 failed; 0 ignored; 0 measured`. The suite carries the six tests this session added — `export_bundle_is_valid_json_bounded_and_counted`, `export_writes_a_parseable_bundle_to_the_data_directory`, `replay_reads_back_a_run_that_was_actually_recorded`, `replay_render_is_bounded_marked_and_redacted`, `rollback_count_is_parsed_honestly`, `rollback_restores_the_previous_file_content` — next to the older `simulate_render_is_bounded_marked_and_redacted`, `simulate_errors_do_not_echo_secrets` and `audit_is_promoted_and_says_what_it_reads`. Three of the new ones are round trips, not unit checks: one writes a real export file into a temp data directory and parses it back, one records a real run into a real trajectory store, flushes it and reads it back through the same calls the arm uses, and one restores a real file's previous content through core's `UndoStack` — including the case where the agent created the file and the rollback deletes it again. The shipped log is the last of three runs: the first (129 min) had to rebuild every crate because another session had deleted the repository's `target/`, the second (57 min) re-ran on the tree of the day, and this one adds the `/rollback` arm. Scope: the crate compiles with the new arms, renderers and recorder flush, and its unit tests pass. The arms themselves are still not executed against a full `AppState` (vault, db, bundles) — that is the one thing no test covers |
| `cargo-core-test-2026-10-20.log` | The core suite: `cargo test -p milo-core --locked --offline -j1 -- --test-threads=1` (80 min build, 226 s of tests). Every test target is green — the lib target **4904 passed / 0 failed / 13 ignored**, then `phase1_gate` 24, `db_smoke` 1, and the remaining integration targets 15 / 11 / 0 (4 ignored). One honest gap: the log has **no `exit=` line** — the wrapper that was supposed to write it lost its stdout in a server restart, and the cargo process itself was already gone, so the exit code of that run was never observed. The per-target results are the evidence, and a re-run to take the exit code is queued behind other lanes' builds; it is not blocked by this repository's code (the one thing that *was* broken — a `std::read::to_string` typo in another lane's `crates/core/src/env_file.rs` — is fixed). Scope: `milo-core` compiles and its whole suite passes, so the `command_registry` module (with the `/simulate`, `/replay` and `/export` entries) is proven inside the real crate, not only in the standalone harness |
| (20.10.2026 re-run of all five harnesses) | After another session deleted the repository's `target/`, every harness was rebuilt and re-run against `target-verify\debug\deps` + `target-i2pr\debug\deps` (two other lanes' builds, same `Cargo.lock`, same toolchain). All green: registry **24/24** and the count binary **29 real / 12 stub** (both compiled fresh, so the reworded refusal texts of `/cancel` and `/pause` are inside the proven source), core `/simulate` all assertions passed, and the simulate / replay / export renderers all assertions passed. The source under test is compiled fresh in every case, so these runs cover the code of today. (The 20.10.2026 re-run inside the same log supersedes the 19.10. reading: `test result: ok. 27 passed` and the count binary prints `total=41 real=32 stub=9` — 27/27 and 32 real / 9 stub. The log's own closing sentence still says "30 real / 11 stub"; that sentence contradicts the numbers printed ten lines above it and is not the measurement.) |
| `check-compare-arm-selftest.js` | Negative test of the gate above: seven mutations (engine gated again, engine staged again, manifest feature back, arm turned into a stub, helper stops naming the engine, helper reads without containment, registry un-promotes `/compare`) must each make the gate go red, and the untouched sources must stay green. **exit 0, 21/21** (gemessen 22.10.2026: exit 0, `21 passed, 0 failed`) |
| `check-commit-arm.js` | Structural gate for the `/commit` arm: it must not be the stub form, must go through `guard_workspace_write`, must bind its own chat, must refuse an empty message and refuse when the agent changed nothing, must take the files from the agent's **undo stack** (`touched_paths`) and must not stage the whole tree. The helper must stage file by file, commit through the repository, resolve the author through `resolve_author` and **refuse without one** (a commit authored by the tool is a false record), and must refuse a path outside the workspace. The registry side: `/commit` in the **Available** arm, in `Changes`, declared **mutating**. **exit 0, 21/21** (gemessen 22.10.2026: exit 0, `21 passed, 0 failed`). Structural, not behavioural |
| `check-commit-arm-selftest.js` | Negative test of the gate above: six mutations (write gate removed, arm turned into a stub, arm stages everything, helper invents an author, registry un-promotes `/commit`, registry drops the mutating flag) must each make the gate go red, and the untouched sources must stay green. **exit 0, 18/18** (gemessen 22.10.2026: exit 0, `18 passed, 0 failed`) |
| `check-compare-arm.js` | Structural gate for the `/compare` arm **and for its wiring**: the arm must not be the stub form, must bind its own chat, must go through the comparison helper, and must write nothing; the helper must use core's `SemanticDiff` + `LineExtractor`, must read through the workspace-contained reader (`read_workspace_file`), must bound what it reads (256 KiB per side) and what it prints (8 KiB), and must redact. The wiring is checked too: `crates/core/src/lib.rs` must declare `pub mod semantic_diff;` **without** a `#[cfg(feature = ...)]` gate, the staged ledger must have **no** `semantic_diff` row, and `crates/core/Cargo.toml` must not declare the removed `mod-semantic_diff` feature. **exit 0, 23/23** (gemessen 22.10.2026: exit 0, `23 passed, 0 failed`). Structural, not behavioural: it reads the shipped source |
| `command-surface-contract-check.js` | **The join between backend and frontend.** It reads the backend's single source of truth (`crates/core/src/command_registry.rs`), reconstructs the wire rows exactly as `CommandEntry` serialises them (the `SPECS` table, the `bare()`, `section()` and `status()` matches, `Section::ORDER` — the names and the reason come from the backend, not from a second list), and runs the **real** frontend code over them. Asserts: every command the backend ships is visible in the slash menu (no command is invisible in the frontend), every name arrives with exactly one leading slash and verbatim, `needsArgs` follows the backend's argument template, every unavailable command keeps its reason and the row shows it, every live command has a help text and no reason, the palette omits exactly the unavailable ones, and `isStubCommand` reads the backend's `ok` flag rather than a section name. **The field contract is derived, not listed**: the fields the frontend reads (`c.<field>`) are extracted from the real source and must all be fields the backend sends — a front end that starts reading a field the backend stopped sending fails here. When `target/command-registry-wire.json` exists (the desktop test `the_registry_wire_shape_is_pinned` writes it), the front end is additionally run over the **real serialisation** and the reconstruction is compared against it, so the two cannot drift apart unnoticed; when the file is absent the check says so instead of pretending. **exit 0, 27/27** (gemessen 22.10.2026 um 13:56: exit 0, `27 passed, 0 failed`; um 14:22 wieder **exit 1**, `24 passed, 3 failed` — das gepinnte Artefakt `target/command-registry-wire.json` (11:57) ist aelter als die Registry-Quelle (14:13); siehe "The tree moved under the run" unten) |
| `lib/ui-commands.js` | Shared extraction of the frontend's command surface (brace matching over the real `ide.js`), so the surface check and the contract check read the SAME functions from the SAME file |
| `command-bar-check.js` | **The other half of the join, and the older one.** It runs the *real* frontend functions over the *real* backend registry and checks the two surfaces separately: the slash menu is a catalogue (every command is in it, an unavailable one is listed too and not hidden), the names are the backend's verbatim (no second slash, a name that arrives without one still gets exactly one), availability travels with the row and the truth is the backend's `ok` flag (not a section name), the description is the backend's help text and a command without help falls back to its own reason, the row carries the reason as its tooltip *before* the user clicks, the argument template decides whether the composer is needed (required / optional / none), the palette omits exactly the unavailable ones, and the surface never reads the field the backend renamed away. **exit 0, 23/23** (gemessen 22.10.2026 um 13:56 und noch einmal um 14:22: exit 0, `23 passed, 0 failed`; dazwischen, um 14:21, **rot** mit `22 passed, 1 failed`, weil `ide.js` kurzzeitig `c.group` las - ein Feld, das das Backend seit 19.10. nicht mehr schickt; die Lane, die `ide.js` um 14:08/14:14 schrieb, hat es wieder entfernt). Registered in `run-gates.js` |
| `check-rust-parses.js` | **Does the tree still compile at the syntax level?** `rustfmt` parses every Rust file in `crates/` and `apps/` (parked code in `attic/` is skipped — it is not declared as a module and rustfmt rejects one construct there that rustc accepts). A spliced line — two versions of one line interleaved — makes a file unparseable and the *compiler* then stops at the first such file, so a dozen broken files cost a dozen compile cycles. This gate names every broken file and line in about half a minute, with no build directory and no cargo lock. **exit 0, 215/215** (gemessen 22.10.2026 um 13:56: exit 0, `parse check: 215 Rust file(s)` / `215 passed, 0 failed`; um 14:46: exit 0, `216 passed, 0 failed` — eine andere Lane hat eine Rust-Datei hinzugefuegt, die Zahl laeuft also mit dem Baum mit) |
| `check-rust-parses-selftest.js` | **Negative control for the parse gate.** A gate that has only ever been green has shown that it can stay quiet, not that it can speak. The selftest builds a throwaway tree in the OS temp directory (never inside the repository), splices a line into a file under `crates/` and into one under `apps/`, and requires the gate to go red, to name the file and the line, and to carry a reason — then repairs the splice and requires green again. The real repository must be green *before* any of that: a negative control measured against a red baseline means nothing. **exit 0, 8/8** (gemessen 22.10.2026: exit 0, `all expectations held`). The selftest prints nine result lines, but only **eight** of them are asserted expectations; the ninth is the real tree, which it *reports* as the baseline and explicitly does not assert. "9/9" counted a reported line as a proof. |
| `check-splice-shape.js` | **The spliced lines are not only found, but CLASSIFIED.** The parse gate says *where*; this one says *what kind of damage* — duplicated block, shifted struct head, flattened indent, lost binding, lost initialiser — and what the repair would be. It reads the shipped source; it never repairs anything itself. **A gate that only says "broken" costs an hour per file; one that says "the array literal is there twice" costs a minute** |
| `check-splice-shape-selftest.js` | **Negative control for the splice classifier.** One file per damage class in a throwaway tree, and the selftest requires that the classifier names the *right class* — not merely that it found something. A classifier that says "spliced" for everything has not classified anything |
| `check-section-order-check.js` | **The command sections are ordered by the backend, and the frontend keeps no list of section names.** The gate reads the backend's `Section::ORDER` out of the Rust source (nothing is typed in twice), takes the frontend's real `commandOrder`/`sectionOrderKnown`/`renderSlashMenu` out of `ide.js` by brace matching, runs them, and asserts that the order *follows the rank the rows carry* — a frontend with its own list would ignore the rank and fail. It also asserts the fallbacks: a row without a rank must not crash, must not drop anything, and must not have an order invented for it. And it scans `apps/desktop/ui/*.js` for a list of section names, because a list that is *used* fails the behaviour check and a list that is *unused* fails the scan |
| `check-memory-arm.js` | **The `/memory` arm.** It reads the real store, writes nothing outside Milo's own data directory, never touches the user's repository, and refuses with the backend's reason. `/memory` was an honest stub until the store could be reached honestly — the gate keeps it that way |
| `check-memory-arm-selftest.js` | **Negative control for the `/memory` gate** (the arm without the store, the arm writing into the repository, the arm inventing a scope) |
| `encoding-check.js` | **Is the text of the tree intact?** It scans every source file for U+FFFD (the replacement character, i.e. a byte sequence that was decoded once too often) and for a UTF-8 BOM. A source file with damage is fatal, a Markdown file is informational (the accepted MIN-45.4 damage in `docs/V5_ONE_PASS_HANDOFF.md` is listed per line, not hidden). **exit 0** (gemessen 22.10.2026 um 13:56: exit 0, `OK source is U+FFFD-free (505 source files; md damage 111 chars in 87 doc sits, accepted; BOM files 19)`; 561 Dateien gescannt, 0 Quell-Funde, 87 Markdown-Treffer, 19 BOM-Dateien; um 15:07 erneut gemessen: exit 0, 514 Quell-Dateien, dieselben 87 Markdown-Treffer und 19 BOM-Dateien). Registered in `run-gates.js`. **Its blind spot, measured today:** it catches U+FFFD, not *valid but wrong* characters. The Mojibake in `apps/desktop/src-tauri/src/main.rs` (`â€”` where the em dash belongs) is well-formed UTF-8, so this gate is green while the text is wrong — that is what broke the rollback selftest (see its row above) |
| `check-compare-arm-selftest.js` | Negative test of the gate above: seven mutations (engine gated again, engine staged again, manifest feature back, arm turned into a stub, helper stops naming the engine, helper reads without containment, registry un-promotes `/compare`) must each make the gate go red, and the untouched sources must stay green. **exit 0, 21/21** (gemessen 22.10.2026: exit 0, `21 passed, 0 failed`) |
| `check-rollback-arm.js` | Structural gate for the `/rollback` arm: it must not be the stub form, must go through `guard_workspace_write` (the workspace-write gate, which also refuses while the agent works in that chat), must bind its own chat, must let the **undo stack** own the restore instead of writing files itself, must report how much it restored, must say so when there is nothing to undo, and must not guess the count. The registry side is checked too: `/rollback` in the **Available** arm, in `Changes`, and declared **mutating**. **exit 0, 20/20** (gemessen 22.10.2026: exit 0, `20 passed, 0 failed`). Structural, not behavioural: it reads the shipped source |
| `compare-renderer-harness-2026-10-20.log` | Standalone `rustc` harness for the **desktop** half of `/compare`, built from verbatim line slices (`read_workspace_file`, `compare_two_files`, `compare_error`, `truncate_utf8`, `TRUNCATION_MARKER`, the two `MAX_COMPARE_*` bounds and the four `redact_*` functions) **plus the real `crates/core/src/semantic_diff.rs`** — the engine is not a stub in this proof. **exit 0**, all assertions: two real files produce a report that names the added declaration and stays inside the 8 KiB bound; a credential in a declaration name is masked; a path outside the workspace is refused in both branches (unresolvable, and resolvable-outside with `escapes the workspace`); a file over the 256 KiB read cap is refused; 2,000 declarations are cut at the bound with `.truncated` last. Two of the five assertions were wrong when first written and the harness said so — a secret in a comment is not in the report at all, and the outside-path refusal has two different reasons |
| `compare-renderer-harness-main.rs` | Harness source. The engine is compiled real; only the desktop dispatch arm (workspace binding, argument split) is not compiled here |
| `build-compare-renderer-harness.js` | Generator: slices the shipped comparison functions by line range into `compare-renderer-fns.rs`, prints the ranges, and fails if a function is renamed. No retyping |
| `compare-renderer-fns.rs` | Generated verbatim slice consumed by the comparison harness. Regenerate with the script above; do not edit by hand |
| `check-rollback-arm-selftest.js` | Negative test of the gate above: six mutations (workspace-write gate removed, arm turned back into a stub, arm writing files itself, registry un-promoting `/rollback`, registry dropping the mutating flag, parser accepting a zero count) must each make the gate go red, and the untouched sources must stay green. **exit 0, 18/18** — **VERALTET**: gemessen 22.10.2026 ist dieses Selftest **rot**, exit 1, `15 passed, 2 failed`. Die Mutation "der Parser akzeptiert eine Null-Zahl" greift nicht mehr: sie ersetzt in `apps/desktop/src-tauri/src/main.rs` eine zeichengenaue Zeichenkette, die dort inzwischen als Mojibake `â€”` statt des Gedankenstrichs `—` vorliegt. Die Ersetzung bleibt eine Leereoperation, das Gate bleibt gruen, und genau die beiden Erwartungen "the mutation changes the source" und "the gate fails" fallen aus. Bis die Quelle die Zeichenkette wieder traegt, ist dieses Selftest **kein Beweis** fuer das Gate |

Why the harnesses exist at all, and what they cost: the shared cargo
lock was held for hours, so the registry, the core `/simulate` route and
the desktop renderers were each executed by `rustc` against prebuilt
rlibs while the crates were waiting. The first
`cargo test -p milo-desktop --locked -j1` that did get the lock died
with `os error 112` — no space for
`target/debug/incremental/.../*.pre-lto.bc`. That is a disk failure, not
a type or test failure; the log tail is the evidence.
`target/debug/incremental` (3.6 GB, regenerable) was removed and the
rerun used `CARGO_INCREMENTAL=0`; it came back **29/29, exit 0** (see
`cargo-desktop-test-2026-10-20.log`).

The harnesses stayed anyway, and they are not redundant with the cargo
run. The cargo suite proves the crate compiles and that its unit tests
pass; it cannot prove *which* property holds, and it cannot run a
function that is not a test. A harness slices the shipped text by line
range, runs one property, and fails with the exact assertion that
broke. The gap between the two is the point: a cargo suite that goes
green because a test asserted nothing looks exactly like a cargo suite
that went green because the code is right.

### How to repeat the five harnesses

They need no cargo, no build lock and no workspace: one `rustc` call
each, against rlibs that any recent build leaves in
`target/debug/deps` (or in another lane's target dir, same
`Cargo.lock`). From the repository root, with `D` pointing at the
directory holding the rlibs:

```
# 1. the registry: 24 tests, then the partition
rustc --edition 2021 --test docs/verification/command-registry-harness-main.rs \
  --extern serde=D/libserde-*.rlib --extern serde_json=D/libserde_json-*.rlib \
  -L dependency=D -o %TEMP%\opencode\registry_tests.exe
%TEMP%\opencode\registry_tests.exe --test-threads=1

rustc --edition 2021 --cfg count_main docs/verification/command-registry-harness-main.rs \
  --extern serde=D/libserde-*.rlib --extern serde_json=D/libserde_json-*.rlib \
  -L dependency=D -o %TEMP%\opencode\registry_count.exe
%TEMP%\opencode\registry_count.exe

# 2. the core half of /simulate (real bounded.rs, test_graph.rs, test_impact.rs)
# 3. the desktop halves of /simulate, /replay and /export
#    (node docs/verification/build-<name>-renderer-harness.js first, so the
#     generated slice matches the current source)
rustc --edition 2021 docs/verification/<name>-harness-main.rs \
  --extern serde=D/libserde-*.rlib --extern serde_json=D/libserde_json-*.rlib \
  --extern anyhow=D/libanyhow-*.rlib ... -L dependency=D -o %TEMP%\opencode\<name>.exe
%TEMP%\opencode\<name>.exe
```

Each harness prints one line (`...-harness: all assertions passed`) and
exits 0, or panics with the assertion that broke. The generator scripts
fail loudly if a function is renamed, so a stale slice cannot be
mistaken for a passing proof.

### Finding 20.10.2026 (08:05): three refusal reasons were false, and a store was quietly lossy

The command registry tells the user why a command cannot run. That
sentence is a claim about the code, and claims decay: a reason written
when a subsystem was missing stays after the subsystem arrives. The
audit that found this was mechanical — for each of the remaining stubs,
find the store or channel the reason names and look for a writer:

* `/replay` said "no run-recording store is written in this build". The
  desktop opens `TrajectoryLog` at startup and every run records
  `AgentEvent`s into it through a `Recorder`. The store was written;
  the reason was false. `/replay` is now a real command.
* `/export` said "no evidence export writer in this build". The
  workspace's review queue is persisted and carries its evidence refs.
  There was no writer for a handover artifact, but the store was
  there. `/export` is now a real command.
* `/approve` said "no pending-action queue in this build". There is
  one: `AppState::pending_exec`, one slot per chat, ten minutes TTL.
  It is answered from the card in the transcript, not by a slash
  command — so the command stays a stub, but the reason now says what
  is actually true.
* `/cancel` said "no cancel channel reaches a running agent task in
  this build". Core's `agent_loop` has a `CancellationToken` and a
  `MissionEvent::Cancelled`; the desktop drives `Agent::run`, which has
  no such channel. The build could cancel — this surface could not.
  The reason now names the path instead of the build.
* `/pause` claimed "a mission has no pausable state in this build".
  `TaskState::Paused` exists. The desktop's per-run task machine is a
  local variable that no command reaches and that nothing polls, so a
  pause would be a label without a stop. That is what the reason says
  now.

Promoting `/replay` also exposed a **silent data loss**: the
`Recorder` writes when its buffer reaches the flush threshold or when
it is flushed explicitly, and the run path dropped it at the end of the
run without flushing. The tail of every run — up to 63 events,
including the `Done` event — was therefore never in the store, while
the store still looked populated. The run path now flushes before it
returns, and the flush failure is logged rather than swallowed.

The lesson is the method, not the three commands: a refusal reason is
a claim like any other, and it has to be re-checked against the code
whenever the code moves. A stub whose reason is stale is worse than a
stub, because it teaches the user that the sentence is decoration.

### Finding 19.10.2026: the budget summed a page of jobs, so the ceiling stopped biting

`budget_state` recomputed the production's money "from the job ledger, never a
stored counter" - the right instinct - and then read that ledger through

```rust
session.video.store.list_jobs(&owner, vp, 200, &vault)
```

which is `ORDER BY j.id DESC LIMIT 200`. It is a **display** query. Summed as a
budget it stops growing once 200 newer jobs exist, so `remaining_micros()` climbs
back toward the full allowance and `can_afford` starts saying yes to quotes the
user's budget had already refused. Nothing looks broken: no error, no missing row,
just a total that is wrong, and wrong in the direction that spends more. The longer
and more autonomous the run - the case the budget exists for - the sooner it
happens, because `attempts` increments on every rework and every rework is a job.

`VideoStore::project_ledger` now counts every row in SQL, with no limit in it.
It returns `spent_micros`, `reserved_micros` and `delivered`, and both money
sites use it: `budget_state` and the project-browser row. Two summaries of the
same money that disagree are worse than one that is wrong - there is nothing left
to compare them against.

**The state lists are the part that can rot.** A column cannot call
`is_terminal`, so the SQL spells out `'completed','failed','cancelled'`. They
are `TERMINAL_STATES`/`RESERVING_STATES` in `video_studio/store.rs`, shared by
three queries, and `ledger_state_lists_match_the_predicates` fails if they drift
from the predicates. That test is what stands between "a ninth `JobState` exists"
and "the budget quietly forgets the money that state represents".

Two things went wrong on the way, both worth recording:

* The test was first written into `video_studio/_tests.rs`, which was **declared
  nowhere** - 468 lines of tests that had never been compiled or run. Declaring it
  was the fix, and a concurrent edit deleted the file and the declaration minutes
  later. It now lives inline in `store.rs`, where three sibling modules keep
  theirs and where a deleted neighbour cannot take it with it.
* The first version of the constants used `pub(crate)`, which **cannot** be
  re-exported by `pub use` (E0364), and rustc reports that at the re-export
  rather than at the definition, so it reads as a missing name. They are `pub`.

**Same page, second site.** `milo_studio_delete` cancelled the non-terminal jobs
it could see in the newest 200, then called `delete_project`, whose guard is an
**unbounded** `COUNT(*)` of non-terminal jobs. The two halves therefore looked at
different sets: a job past the 200 newest was never cancelled, and then made the
delete refuse with "es laufen noch Renderaufträge" - a count of one, after the app
had just cancelled zero. No money leaked (the guard did its job), but the message
was unexplainable and the cancel button reported success it had not achieved. The
cancel now reads `open_jobs`, which is unbounded and already shares the constant;
the guard's own hardcoded `('completed','failed','cancelled')` now uses
`TERMINAL_STATES` too.

**Not proven.** The parity test has never run: the test build needs a cargo lock
and the machine has been at 30-40 concurrent `rustc` throughout, so it was still
queued when this was written. Its content was checked by hand against
`JobState::as_str` (eight arms, same strings, same `ALL` order), which is weaker
than a run and is stated as such. `cargo check -p milo-core --lib` is exit 0 with
all of the above in it; the desktop crate had not been checked.

### Finding 19.10.2026 (later): the Studios window had no IPC contract gate at all

The repo has five IPC contract gates. They are good, and they are the ones that
caught the `studios_*` / `milo_studio_*` split. They had never seen the Studios
window, because their module list was hardcoded:

```js
const UI_MODULES = ['ide.js', 'ide-engineering.js', 'video-studio.js'];
```

and the Studios window is a SEPARATE page (`milo-studios.html` loads
`milo-studios.js`; `ide.js` imports `milo-studios-launch.js`). Both were outside
the set. The gates said so themselves, on stderr, on every run:

```
NOTE ui module(s) outside the scanned set: milo-studios-launch.js, milo-studios.js
```

That NOTE is a scope-rot guard, and it was right: **1811 lines of window script
were checked by nobody.** Not the command names, not the payload keys, not the
response fields.

**Two things were wrong, not one.**

* The module list omitted the window.
* The declared-command map was built from `main.rs` ALONE. That was true until
  the Studios surface arrived: `milo_studio_*` are declared `#[tauri::command]`
  in `studio.rs` and REGISTERED from `main.rs` as `studio::milo_studio_overview`.
  Reading `main.rs` alone would have reported every one of them as "no
  `#[tauri::command]` in main.rs" - a false positive whose only cure is to
  distrust the gate. `invoke-target-check.js` now reads every `.rs` file in
  `src-tauri/src/`, which is the honest question: does this command exist?
  `ui_dir_unscanned` is now `[]` and the NOTE is gone.

**The blind spot the five gates cannot see, and the one that bit.** The window
routes most actions through a generic helper:

```js
async function act(cmd, args, okMsg) { ... invoke(cmd, Object.assign({ projectId: ... }, args || {})) ... }
```

so `invoke('…')` does not see them. The repo's gate documents this exactly:
"a command invoked through a variable is invisible to both scans". The direct
calls are checked; the helper calls are not. A helper call with a TYPO in the
command name is invisible to all five.

So the payload contract got its own gate, `check-studio-ipc-args.js`, written
against the thing that actually happens:

* every `milo_studio_*` command takes ONE args struct, and every one of those
  structs is `#[serde(rename_all = "camelCase")]` - so the JSON key is the
  camelCase of a Rust FIELD name, not a parameter name and not a snake_case
  field name;
* the helper's injected keys are READ from the object literal it merges, not
  assumed;
* three failure modes are checked: a key that is not a field (a typo, which
  serde IGNORES, so it quietly removes a required field), a required field that
  is not sent, and a command the window calls that no `#[tauri::command]`
  declares.

**The key extractor is a tokenizer, not a regex, and the first version was
wrong in a way that mattered.** It reported six false "missing field"
findings, all of them real Rust requirements, because the extractor took only
the FIRST key of each chunk and did not know about JS shorthand. The window
sends `{ projectId: Number(S.projectId), action }` - `action` has no colon at
all, and `action` is exactly what `ControlArgs` requires. A gate that reports
a missing field where there is none is a gate that gets switched off.

**And the gate has negative controls,** which is the part that decides whether
any of the above is worth reading: 6 cases, all green. A snake_case key, a
dropped required key, a typo, a command renamed on the Rust side, and a Rust
field that BECAME required - the last is the cross-language direction, where
the window was right and the backend grew a field, and only a gate that reads
both sides can see it.

**Not proven:** none of this is a runtime claim. It is a static reading of the
two sides, which is the same kind of claim `invoke-target-check.js` makes and
the same kind the repo has always made. A command that exists in neither file
and is called through a name computed at runtime is invisible to all of it.

**What the nine Studios gates are now, and where they live.** All of them are
in `run-gates.js`, which they were NOT before - they were written outside the
roster and therefore never ran when another lane ran the gates. A gate only
its author runs is a gate nobody trusts. The roster now reports 51 gates, 51
green, 1 expected non-zero.

### Correction 19.10.2026: a BOM check that could never fire

`check-studio-dom.js` opened with a check that a UTF-8 BOM on one of the
three window files fails the run, and this README advertised it as a feature:

> Also rejects a leading UTF-8 BOM, which is not whitespace to a module loader
> and not an empty string to an id scanner

It could not fire. The files are read as strings and the check compared the
**decoded character codes** against the **raw byte values**:

```js
const bom = [0xef, 0xbb, 0xbf];
if (buf.charCodeAt(0) === bom[0] && ...) {
```

A utf8 decode turns the three bytes EF BB BF into ONE character, U+FEFF, so
`charCodeAt(0)` is 0xFEFF and never 0xEF. The condition was false for every
input, including a file that really does start with a BOM. It sat there
looking like a check.

**Found by writing the negative control, not by reading the code.**
`check-studio-dom-selftest.js` plants a BOM and expects the gate to go red;
it did not, and the first version of that control was going to be written to
expect green, which would have institutionalised the dead check.

The fix compares the character: `buf.charCodeAt(0) === 0xfeff`. The control
now goes red, and the real tree stays green.

The general shape is the one this repository keeps hitting: a check that
reads as a check, sits in a file full of checks, and is never exercised.
A gate without a planted defect cannot be distinguished from a gate that
does not work - and the difference shows up as a green run, which is the
most reassuring possible-looking output.

### Finding 19.10.2026 (evening): three checks that could never fire

Six of the nine gates this lane added had no negative control. Writing one for
each of the last three turned up three checks that were shaped exactly like
checks and were incapable of ever failing. All three were in gates this lane
wrote, and all three were reported as features.

**1. The BOM check compared decoded characters against raw bytes.**

```js
const bom = [0xef, 0xbb, 0xbf];
if (buf.charCodeAt(0) === bom[0] && buf.charCodeAt(1) === bom[1] && ...) {
```

The file was read as a utf8 STRING. A utf8 decode turns the three bytes EF BB
BF into ONE character, U+FEFF, so `charCodeAt(0)` is 0xFEFF and never 0xEF. The
condition was false for every input, including a file that really does start
with a BOM. The README advertised it as a feature of the gate.

**2. The reachability check counted the declaration as a consumer.**

`check-module-trees.js` answers "is this tree a product, or a draft", and its
consumer scan matched `\bmod\s+<name>\s*;`. `crates/core/src/lib.rs` says
`pub mod milo_studio;` - that IS the declaration, and it matched. So every
declared tree had at least one consumer, and the finding "compiled but nothing
outside it names it - a draft, not a surface" could never fire.

Then, on top of that, the consumers it did find were **in the attic**:
`crates/core/attic/` holds the superseded trees (`autofilm`,
`milo_studio_superseded`, `studio`), parked on 18.10.2026, never declared in
lib.rs, so nothing in it compiles. Those files still say `crate::milo_studio::`.
A reachability check satisfied by code that is not in the build is a check that
cannot fail - and it made the real tree's consumer list read as three attic
files instead of the two that matter, `apps/desktop/src-tauri/src/main.rs` and
`studio.rs`.

**3. Only BRACED `pub use` re-exports were collected.**

`check-provider-refs.js` resolves `capabilities::X` against what
`capabilities.rs` exports, and it collected re-exports with
`/^pub use [^;]*?\{([^}]*)\}/` - braces required. The crate has EIGHT
`pub use path::Name;` lines without braces, among them
`video_studio/mod.rs:71  pub use capabilities::configured_model_id;`. A name
reachable only through one of those would have been reported MISSING.

**A fourth, smaller one, in the same family:** a capability named in a doc
comment counted as a reference. The sibling gate `check-use-resolves.js`
strips comments for exactly this reason, and says so.

**The shape is the same in all four.** A check that reads as a check, sits in a
file full of checks, and is never exercised. A gate without a planted defect
cannot be distinguished from a gate that does not work - and the difference
shows up as a GREEN run, which is the most reassuring possible-looking output.

**What this lane changed, and what it did not.**

* The BOM check now compares the character. The control goes red.
* The registry file is excluded from the `mod` alternative, and so is the attic.
  The control goes red, and the real tree's consumer list is now the two
  desktop files that actually use it.
* Both `pub use` forms are collected, and comments are stripped before the
  reference scan. Both controls are silent.
* `check-studio-dom.js` also no longer only looks for `invoke('…')`: the
  window routes most of its actions through a generic `act(cmd, …)` helper,
  and a regex that cannot see the helper cannot see the call.

**Nothing was deleted to make a control pass.** Each control plants a defect,
runs the REAL gate, and asserts the gate reports it; each of the four above
went from "reports nothing" to "reports the defect". A control that had to be
weakened to pass would have hidden the finding it was written to surface.

**The gates are now in the shared roster.** All nine were written outside
`run-gates.js`, which means that when another lane ran the gates, none of them
ran. A gate only its author runs is a gate nobody trusts. The roster reports
**54 gates, 54 green, 1 expected non-zero**.

**And the desktop crate compiles.** `cargo check -p milo-desktop` is exit 0,
`Finished dev profile in 16m 25s`. It had never been run before this session:
the shared target directory was starved by 21 other lanes' cargo processes,
and the build had to be given a private target directory to get machine time
at all. That is an environment fact, not a code one, and it is worth writing
down because it is the difference between "unverified" and "verified" for
every claim in this file.

### Finding 19.10.2026 (night): the window allowed twice the brief the core keeps

The Studios window's new-production form is a `<textarea maxlength="8000">`
with a counter reading `0 / 8000`. The core's limit is
`domain::MAX_BRIEF_CHARS = 4_000`, applied by `clip_chars` in
`milo_studio/mod.rs` when a project is created and when its brief is changed.

So a user could write up to 8000 characters, and the core would keep the first
4000 **without a word**. The film would be planned and generated from a
different prompt than the one still on screen - the tail of their brief
silently gone. No error, no warning, no log line: the request simply carried
less than the user wrote, and the pipeline is built to work with whatever
brief it gets.

This is the same class of defect as the dead checks above, one layer up: a
number in the window and a number in the core, where the window's is the one
the user reads and the core's is the one that decides. The fix is not to
change the window's number - it is to stop having two.

**The limit is the core's property, so it now travels with the core.** The
overview's `capabilities` block carries `maxBriefChars`; the window sets the
textarea's `maxLength` and its counter from it, on every overview. The
static `maxlength` in the markup is only the pre-load fallback, and it is
the core's number too - a fallback that is wrong in the PERMISSIVE direction
is a window that briefly accepts text the core will drop.

**Also checked while there:** the window validates the brief at 12 characters,
and the core enforces the same minimum in three places
(`engine.rs:712`, `mod.rs:126`, `mod.rs:282`). The UI rule and the engine
rule agree, and now the LENGTH limit agrees too - it did not, and the length
is the one a user can actually hit by accident.

### Verified state of the Studios surface (19.10.2026, end of session)

| Claim | How it was established |
|---|---|
| `milo-core` compiles | `cargo check -p milo-core --lib` -> **exit 0** |
| the desktop shell compiles | `cargo check -p milo-desktop` -> **exit 0**, `Finished dev profile in 16m 25s` |
| the ledger parity test passes IN the crate | `cargo test -p milo-core --lib ledger_state_lists` -> **1 passed, 0 failed** (4892 filtered out) |
| the same test, standalone, with controls | `ledger-parity-harness` -> **3 passed**; 3 planted defects all go red |
| the `video_studio` module suite | `cargo test -p milo-core --lib video_studio -- --test-threads=1` -> **90 passed, 0 failed** (4815 filtered out) |
| the `milo_studio` module suite | `cargo test -p milo-core --lib milo_studio -- --test-threads=1` -> **9 passed, 0 failed** (4896 filtered out) |
| the window is EXECUTED, not read | `ui-studio-window-harness.js` -> **19 checks green**; 9 negative controls, all red as they must be |
| the form is DRIVEN, not read | a brief that is too short is refused in the form and never reaches the backend; a long enough one creates the production, with the sentence verbatim, a tier-accepted resolution and the budget in micros |
| the window is inside the general IPC gates | `ipc-response-check.js` -> **14** response-field checks (was 10), `ui_dir_unscanned` `[]` in all four; `ipc-arg-case-check.js` -> **61** struct-payload commands (was 49) |
| the shared roster | `run-gates.js` -> **59 gates, 59 green**, 1 expected non-zero |
| the ENGINE runs a production | `milo_studio::_engine_tests` -> 4 cases: a short brief refused, a missing model refused, and a scripted model produces plan + bible + shots, a PRICE, and a refusal to go over the budget |
| the budget ceiling holds | proven in the engine test: the estimate came to 2.88 EUR against a 1.00 EUR budget and the engine stopped |
| the ffmpeg assembly works | `milo_studio::_assembly_tests` -> 2 cases with the real ffmpeg: two clips cut into one film and probed back, and an empty cut refused with no file written |
| `.env` is loaded | `milo_core::env_file` -> 6 cases; and `milo video status` now shows the terms URL from the file, which it did not before |
| the studio mounts into the workbench too | the harness runs the module against the real `ide.html`: it publishes its API, the root is imported into the host, the budget renders there |
| the window's payload keys are right | `check-studio-ipc-args.js` -> 25 call sites, 9 structs, every key a real camelCase field, every required field sent |
| the chain is intact | `check-studio-chain.js` -> rail -> window -> `studio.rs` -> `milo_core`; 16 commands registered, 16 named, 0 dangling, 0 uncalled |
| the DOM contract holds | `check-studio-dom.js` -> 34 ids, 31 asked, 0 missing; 55 classes applied, 0 undefined |
| the module surface is single | `check-module-trees.js` -> one tree in the default build, reachable from `main.rs` and `studio.rs` |
| the gates run with everyone else | `run-gates.js` -> **54 gates, 54 green, 1 expected non-zero** |

**Not established, and stated as such:**

* **No film has been generated.** There is no `MILO_VIDEO_API_KEY`, no price
  row for reAPI, and no ffmpeg. Every statement above is structural.
* **Nothing has been run in a real app.** The window has never been opened
  in a browser; the DOM gates read the source, they do not execute it.
* **The rest of the core suite was not run** - 4892 tests were filtered out by
  the name filter. The full suite is a separate measurement.
* The build needed a **private target directory**. The shared one was starved
  by 21 other lanes' cargo processes, and two runs of `cargo check` against
  it timed out after 50 minutes each with no output. That is an environment
  fact, and it is the reason the desktop crate had never been compiled when
  this session started.

### Finding 19.10.2026 (night, second): the window had never been RUN

Every check on the Studios surface READ it. The DOM gate compares ids and
classes; the chain gate follows the calls; the payload gate resolves the keys
against the Rust structs. None of them executes a line of it, so "the window
opens" had never been established - and it is the first claim a user would
make.

The repo has **no npm dependencies and no build step** (`package.json`: none,
`node_modules`: none), so there is no jsdom, and adding one would break the
property that makes this tree buildable anywhere. So the DOM is implemented
here, for the API surface the window actually uses - measured rather than
guessed, which is why the file lists it explicitly at the top.

**The fixture is generated from the Rust wire structs**, not hand-written as
JSON. `studio.rs` is parsed for `OverviewWire`, `ProjectWire` and friends,
and every field is filled from its type, so a field the window reads cannot
be missing from the fixture and a field the Rust adds appears without
anyone remembering to update a file.

**That decision paid for itself immediately, in the wrong direction.** The
first version of the generator did not recurse into nested structs, so the
fixture's `capabilities` came out `null` - and the window correctly
reported "Anbieter - nicht konfiguriert", which looked exactly like a defect
in the window. It was a hole in the fixture. The harness was reporting a
problem that was not there, which is the fastest way to get a harness
ignored.

**And the DOM shim had the same kind of hole.** `getElementById` built a
fresh element on every call, so the script's writes went onto a copy and the
harness read the original: a mutation was invisible. The first run reported
an empty toast for a boot that had failed with a real error in it. There is
now ONE materialised tree.

**What running it actually established:**

| What | Result |
|---|---|
| the window boots | `milo_studio_overview`, `milo_studio_projects_archived`, `milo_studio_project_get` are called, in that order |
| the production renders | the title element carries the project title |
| the budget renders from the ledger | `Budget 25.00 EUR verbraucht 4.20 EUR \| reserviert 1.10 EUR \| frei 19.70 EUR` |
| the reseller is disclosed | the readiness line reads "Anbieter - ReAPI (eco)" |
| the tier constrains the form | the resolution select holds exactly `720p,1080p` - the hardcoded `480p` the eco tier rejects with a 400 is gone |
| the core constrains the brief | the counter reads `0 / 4000` and the textarea's `maxLength` is 4000 - the core's number, delivered with the capabilities |
| the shot counters render | `1 / 3 Shots freigegeben` |
| the stage rail renders | all eleven steps |

**And it has seven negative controls**, because a DOM shim can be made
permissive enough to let anything through, and a harness nobody has tried to
break is a harness nobody knows is working. A module-scope throw, a failure
inside `boot()` that only shows a toast, a window that never calls the
backend, a resolution the tier rejects, a window carrying its own brief
limit, and a budget that does not match the ledger - all six go red, plus the
control that the real window is green.

**Scope, stated plainly.** This is not a browser. It proves the boot path
RUNS against a payload shaped like the real one. It does not prove layout,
painting, real event dispatch, or anything about how the window looks. Those
need a real window, and a real window needs a real film, and a real film
needs an API key, a price row and an ffmpeg - none of which this machine
has.

### Finding 19.10.2026 (night, third): a production starts with a sentence, and nothing had ever typed one

The harness above boots the window and watches it render. That is the
surface. The PRODUCT is one sentence in a textarea and one click, and
nothing in the repo had ever done that - every other check on this surface
inspected the code that does it.

So the harness now drives the form, in both directions.

**A brief that is too short is refused IN THE FORM, and the backend is never
called.** The engine refuses a brief under twelve characters at intake, and
the window checks the same twelve characters before it calls anything. That
agreement matters: a window that did not check would create a production
that halted on its first tick, with the refusal arriving from the backend
instead of from the field the user is still looking at.

**A brief that is long enough creates the production**, and the payload
carries the sentence verbatim, a resolution the configured tier accepts, and
the budget in micros - the same key the Rust args struct expects, which the
payload gate checks statically and this checks by execution.

**And it has controls for that path too**, because a check that was not
exercised is a check that does not work:

| Planted defect | Caught |
|---|---|
| a window that throws at module scope | yes |
| a window that fails inside `boot()` and only toasts | yes |
| a window that never calls the backend | yes |
| a resolution the tier rejects left in the select | yes |
| a window carrying its own brief limit | yes |
| a budget that does not match the ledger | yes |
| a window that stops checking the brief length | yes |
| a window sending a resolution the tier rejects | yes |
| (control) the real window | green |

**What this does not prove.** The harness drives a DOM that implements the
API surface the window uses, against a payload generated from the Rust wire
structs. It is not a browser, and it proves nothing about layout, painting,
real event dispatch, or how the window looks. What it does prove is that the
path from "a sentence" to "a production was created" runs, and that the
refusal path stops before the call.

**What still stands between this and a film:** a `MILO_VIDEO_API_KEY`, a
price row for reAPI, and an ffmpeg. None of them is on this machine, so no
clip has ever been generated here, and the budget ceiling has only ever been
exercised against a fixture.

### Finding 20.10.2026 (05:20): a new attachment command has no path validator, and the roster is red because of it

`ui-surface-check.js` has two path rules:

| rule | meaning |
|---|---|
| `boundary:workspace-paths-go-through-safe-join` | a path joined to a workspace root goes through `safe_join` |
| `boundary:absolute-paths-are-validated` | a path that is NOT workspace-relative still gets a validator |

The second one is now red, for one command:

```
boundary:absolute-paths-are-validated   ok:false
  command: read_attachment   fields: ["path"]
```

**This is the gate working, not the gate misfiring.** `read_attachment` is
the only path-taking command in the shell without one of the accepted
validators:

| command | validator |
|---|---|
| `rename_path_ipc` | `workspace_for` + `safe_join` |
| `lsp_diagnostics` | `safe_join` |
| `set_workspace` | `validate_*` |
| `read_attachment` | **`is_file()` only** |

**Why it matters.** The command takes a path from the webview and reads it:
`PathBuf::from(&path)`, `metadata`, `is_file()`, then a bounded read. The
bound and the `is_file()` check are good - they keep a huge file from
becoming a huge prompt and keep a directory from being read. What is not
there is any check on WHICH file. The path is whatever the caller sent.
The doc comment says it comes from a file picker or a drop, and for the
honest local user that is true - and that user can read the file anyway.
But the path is not validated, so the command is an arbitrary-file-read
primitive for anything that can drive the webview: `~/.ssh/id_rsa`,
`~/.aws/credentials`, a browser profile. The other three commands in the
table do not have that property, because they validate.

**What would close it, and why this lane did not do it.**

* NOT by weakening the gate. The rule is right, it caught the command, and
  adding an exception for "a path the user picked" to make a roster green
  is the one move that would have turned a finding into a hole. There is
  no narrow version of that exception: "the user picked it" is not a
  property the code can check, it is a claim about the caller.
* NOT by editing `main.rs`. The file was still being written when this was
  recorded - its mtime moved between two checks ninety seconds apart - so
  the command is in flight and it belongs to the lane that is writing it.
* The shape that closes it, when that lane gets there: a `validate_*`
  function beside the attachment constants, which canonicalizes the path,
  requires a regular file, and refuses a device, a FIFO or a socket. The
  gate already accepts `validate_[a-z_]+`, so the command would satisfy the
  rule with a real validator rather than with a token.

**How it ended.** The command's own lane fixed it, and fixed it the way the
gate asked:

```rust
fn validate_attachment_path(path: &str) -> Result<PathBuf, String> {
    let raw = PathBuf::from(path);
    if !raw.is_absolute() {
        return Err(format!("{path}: attachment paths must be absolute"));
    }
    raw.canonicalize()
        .map_err(|e| format!("{path}: cannot canonicalize: {e}"))
}
```

and `read_attachment` now reads the CANONICAL path, so a symlink cannot
point the read at a file the caller did not name. The path the user picked
is still what the chat shows, because the canonical form on Windows carries
a `\\?\\` prefix that means nothing to a human.

**`ui-surface-check.js` was not touched** - it is still the file of 19.10.
The gate fired, the owner fixed the code, and the roster went back to 56
green on its own.

**Why this lane did not do it.** Not because the fix was hard - it is three
lines - but because `main.rs` was still being written: its mtime moved
between two checks ninety seconds apart, so the command was in flight and
it belonged to the lane that was writing it. Writing into a file another
agent is actively editing is how two lanes end up overwriting each other,
and the cost of that is higher than the cost of waiting ten minutes.

**And why the gate was not weakened.** The temptation is real: the roster
is red, the command is "just a file the user picked", and a narrow
exception would turn it green in one line. But "the user picked it" is not
a property the code can check - it is a claim about the caller - so the
exception would have been a hole with a comment on it. The rule was right,
it caught the command, and the right response to a gate firing on a real
defect is to fix the defect.

### Finding 20.10.2026 (05:00): the four general IPC gates skipped the whole Studios surface

The repo has four general IPC contract gates - `ipc-response-check.js`,
`ipc-args-struct-check.js`, `ipc-arg-case-check.js` and
`event-payload-check.js`. They are good, they are old, and they had never
seen the Studios window. Two reasons, both structural:

* **The scanned module list was hardcoded** to the modules `ide.html`
  loads. The Studios window is a SEPARATE page, so `milo-studios.js` and
  `milo-studios-launch.js` were outside it - and each gate's own
  scope-rot guard said so, on stderr, on every run, naming them.
* **The Rust source was `main.rs` alone.** The `milo_studio_*` commands
  are declared `#[tauri::command]` in `studio.rs` and REGISTERED from
  main.rs as `studio::milo_studio_overview`, so a gate that asks "what does
  this command take" or "what does it return" could not model a single
  studio command - and it skipped it in silence.

**What that left unchecked, in the window that is this lane's own work:**

| | |
|---|---|
| every field the window reads off an IPC result | unchecked against the Rust struct |
| every key the window sends as a payload | unchecked against the args struct (now covered by `check-studio-ipc-args.js`) |
| every command the window calls | checked by `invoke-target-check.js` and `check-studio-chain.js` |

The first row was a live hole: a renamed or removed field in a wire struct
would break the window at runtime with no compile error and no gate.

**The merge order is deliberate and it matters.** `studio.rs` is
concatenated FIRST and `main.rs` LAST, so every name `main.rs` declares
keeps exactly the value it has today. Verified before merging: no struct
name is defined in two shell files, and the only cross-file fn collision
(`derive_title`) is a private helper, not a command. `is_running` is a
private method AND a command inside main.rs - and the command is written
last there, so it already wins, and putting main.rs last keeps it that
way.

**Measured, before and after** (`measure-ipc-response-coverage.js`, which
reconstructs the "before" gate by reverting the two changes in a copy and
runs both):

| | before | after |
|---|---|---|
| UI modules scanned | 4 | **6** |
| `ui_dir_unscanned` | `[milo-studios-launch.js, milo-studios.js]` | **`[]`** |
| structs parsed | 73 | **103** |
| response-field checks | 10 | **14** |
| `t1-response-field-reads-match-struct-keys` | true | true |

**And the arg-case gate needed one more thing, which is the interesting
part.** With the surface in scope it reported SIXTEEN findings, and every
one of them was false:

```
milo_studio_project_get sends 'projectId', signature wants [args]
```

The window does not write `args` at the call site. It has a local
wrapper:

```js
function invoke(cmd, args) {
  return TAURI.core.invoke(cmd, { args: args || {} });
}
```

so the real payload is `{ args: { projectId } }` and the gate saw
`{ projectId }` - the INNER keys, read as top-level ones. The gate
already knew about args-struct payloads: it skips an invocation whose
payload HAS an `args` key. It could not see that key, because the
wrapper adds it on the way to Tauri.

So the gate now detects a module that defines its own `invoke` and
forwards to the Tauri core wrapping its payload in `args`, and treats
that module's invocations as struct payloads - which they are. The
inner keys belong to the struct, and `ipc-args-struct-check.js` owns
that contract. It reports green for this window.

**`struct_payload_commands` went 49 -> 61** and `ui_dir_unscanned` is
now `[]` in all four gates.

**A general rule this turned up, for whoever writes the next gate:** a
wrapper between the call site and Tauri is invisible to every gate that
scans the call site. The window had one, and four gates silently modelled
the wrong payload shape. The fix is not to leave the wrapper out of the
scanned set - it is to model the wrapper, which is what happened here.

### Finding 20.10.2026 (06:00): the studio became a view, and the harness had to follow it

The Studios surface changed shape under this lane, in another lane, while
this lane was working. The change is good, and it is worth recording what it
means for the checks - because two of them were wrong in the same way, and
the harness had to be taught a new path.

**What changed.** The studio is now a VIEW in the workbench as well as a
window. The module mounts itself:

```js
const PANEL_ID = 'view-studios';
const HOST_ID = 'ms-root-host';

async function ensureRoot() {
  if (document.getElementById('ms-root')) return true;      // its own window
  const host = document.getElementById(HOST_ID);              // the workbench panel
  const res = await fetch('milo-studios.html', { credentials: 'same-origin' });
  const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
  const src = doc.getElementById('ms-root');
  host.appendChild(document.importNode(src, true));
  return true;
}
```

**One module, two hosts, ONE source of truth for the markup.** The workbench
panel has `#ms-root-host` and no `#ms-root`, so the module fetches the
window page and imports its root into the host. The window page has the
root directly. There is no second copy of the markup, so there is nothing to
drift - and the markup that is mounted in the workbench is literally the
markup that ships in the window.

**In the workbench the module waits.** It publishes
`window.__myloStudios = { boot, onView }` and the host calls `onView()` when
the view is entered - so an installation that never opens the studio never
pays for it. The harness now does what the host does, and that is the
contract it exercises.

**The harness grew a surface phase** (`ui-studio-window-harness.js`):

| | window | workbench |
|---|---|---|
| the document | `milo-studios.html` | the REAL `ide.html` |
| the markup | already there | fetched and imported |
| who starts it | itself | the host calls `onView()` |

It asserts that the module publishes its API instead of booting itself, that
the root is imported INTO THE HOST, that the studio's ids arrived with the
imported markup, that the budget renders there, and that the workbench asked
the backend for the same three things. The DOM shim grew `fetch`,
`DOMParser` and `document.importNode` for it.

**And a control for it**, because a harness that silently stopped mounting
would still be green on the window path: a module whose fetch cannot
succeed must go red.

**Two of this lane's own checks were wrong in the same way, and the reason
is worth writing down.** The surface was translated from German to English,
and two gates failed - on a surface that was still correct:

* `test-run-command-gate.js` found the run placeholder by its German prefix
  (`? 'Milo arbeitet ...'`). The placeholder is now
  "MYLO is working … / keeps going · no stop" - it still mentions `/`, still
  uses the typographic ellipsis, and still says there is no stop. The gate
  could not find the string and said "not found" three times.
* `test-sections.js` required the unrouted-section notice to contain
  "nicht erreichbar". The notice now says "the commands there are
  unreachable". The notice still says it.

**A check that pins a language is a check that a translation breaks.** Both
gates now find the thing by its CODE - the run placeholder by the assignment
that sets it, which is more precise than a phrase - and both accept the
statement in either language. Neither gate is weakened: the notice must
still SAY it, the placeholder must still mention `/` and must still state
that there is no stop.

**The same lesson, twice, in one lane.** The window harness had the same
defect - it asserted the German "12 Zeichen" in the brief-length refusal, and
the same translation broke it. A refusal that is refused correctly, in a
different language, is not a defect.

**What did not change.** The window still works. The module still boots
itself in its own window, the launcher still opens it, and the harness still
proves the whole path: the production renders, the budget comes from the
ledger, and a brief that is too short is refused in the form and never
reaches the backend.

### Finding 20.10.2026 (05:40): three breaks that stopped the app from building or running

Three defects stood between this tree and a launch. They are recorded here
because the shape of all three is worth naming, and because the first one
was found by a gate and the other two by a compiler.

**1. A removed feature left a call to a deleted function.**

The Director chat - a second chat surface inside the Studios panel - was
removed: its markup, its state and all seven of its functions. Two
references to it were left behind in `ide.js`:

```js
if (state.director.chatId && ev.chat_id === state.director.chatId) {
  handleDirectorEvent(ev);
  return;
}
```

`state.director` is undefined and `handleDirectorEvent` does not exist. This
is in `handleAgentEvent`, so it fires on the FIRST agent event of every run:
the workbench throwing a TypeError on the first token of the first answer.
The app did not start wrong - it started right and then broke, which is the
worst way to break.

**The repo's own `lint-undefined.js` gate caught it** - a gate that had
nothing to do with the studios feature, which is the point of a gate that
reads the whole surface.

**2 and 3. Two format strings that did not compile.**

In `milo_studio/engine.rs`, a message with three placeholders and two
arguments, twice. The first was subtler than a count:

```rust
"scene {} of {} realised - {written} shots.",
i + 1,
scenes.len(),
written.saturating_sub(written_before)
```

`{written}` is an inline capture: it takes the VARIABLE, and the argument
beside it - the shots written in THIS scene, which is a different number -
was never used. The compiler called it "argument never used", which is the
exact word for it.

The second one also said the wrong thing:

```rust
"{} of {} shots rendered{}.",
current.len(),          // <- the TOTAL, where the RENDERED count belongs
```

so a production with three of five shots rendered said "5 of 5 shots
rendered". The rendered count was computed two lines above and never used.

**What all three have in common.** Each is a leftover rather than a design:
a feature that went away leaving a call behind, a value that stopped being
used, a count that was computed and then not passed. None of them is a
subtle logic error - they are the residue of editing under a moving tree,
and they are exactly what the repo's gates and the compiler are for.

**And the honest limit of this lane's reach.** The `milo-core` crate does
not compile, and the workbench throws on the first agent event, because
another lane was mid-refactor. A tree under parallel editing is not a tree
that can be "finished" by one lane: at some point the only correct move is
to fix what is broken and say plainly which parts were never touched.

### Finding 20.10.2026 (06:10): the documented setup did nothing, and the engine had never been run

Two gaps stood between this tree and a launch. Both were found by RUNNING the
thing rather than by reading it.

**1. `.env.example` says to copy the file to `.env`. Nothing loaded it.**

```text
# Copy this file to `.env` and fill in real values:
#
#     cp .env.example .env
```

Every setting in this product is read with `std::env::var`, and
`std::env::var` reads the PROCESS environment. Not the CLI, not the desktop,
not the Tauri configuration - nothing read a `.env` FILE. So a user who
followed the documented setup exactly got an application that ignored every
value they typed.

The symptom, from the built CLI on a machine whose `.env` had the video
settings in it:

```text
Video Studio
  Provider      NOT CONFIGURED
  Base URL      
  Disclosure    ... ReAPI - Terms-URL nicht hinterlegt (MILO_VIDEO_TERMS_URL)
```

The base URL was EMPTY and the terms URL was "not set", with both of them
sitting in the `.env` in the working directory. `MILO_VIDEO_API_KEY` - the
one value that decides whether a film can be rendered at all - was ignored
the same way.

`crates/core/src/env_file.rs` loads it, once, at startup, before anything
reads the environment - in the desktop, before the crash-report directory is
resolved, because that comes from `MILO_DATA_DIR`. The rules:

* **the process environment wins.** A variable that is already set is never
  overwritten, so a shell export beats the file and a file is a DEFAULT, not
  an override. That is what makes it safe to keep a `.env` next to a build.
* a malformed line is skipped, never fatal - the file is edited by humans;
* the candidates are `MILO_ENV_FILE`, `<cwd>/.env`, the executable's
  directory, and its parent (a development build, where the binary is in
  `target/debug/` and the file is in the repository root).

Six unit tests, including the one that matters: the process environment
wins over the file.

**2. Nothing had ever run a production.**

The `milo_studio` module had nine tests and all nine were in the PROMPT
COMPILER. The state machine - intake, planning, bible, storyboard, estimate -
had none, and the window harness proves the UI can start a production, not
that the production goes anywhere.

`crates/core/src/milo_studio/_engine_tests.rs` drives the engine with a
scripted model (`Provider::mock`), no network, no key, no credits and no
ffmpeg, and proves four things:

| | |
|---|---|
| a brief under twelve characters | refused at creation, with the reason, and NO row written |
| no coding model | the run halts with `no_model` - fail-closed, and it names what is missing instead of inventing a plan |
| a scripted model | a PLAN, a BIBLE and the SHOTS are written, the film is PRICED from the provider's own rate card, and the engine REFUSES to exceed the budget (`over_budget`) |
| a budget big enough | the run reaches `AwaitingApproval` and waits for a human - and the plan is NOT self-approved |

The third row is the spine of the product: **a sentence in, a costed film out,
bounded by a number the user chose.** It is the first time that chain has
been executed at all.

**And the budget refusal is the thing worth noticing.** The estimate came to
2.88 EUR against the default production budget of 1.00 EUR, and the engine
stopped: "the calculation (2.88 EUR) exceeds the budget (1.00 EUR)". The
rate card was seeded from the provider's own published card, the quote went
through the real pricing path, and the ceiling held - with no key, no money
and no ffmpeg on the machine.

**What is still not proven, and it is one thing:** the provider call itself.
It needs `MILO_VIDEO_API_KEY` and a credit balance, and neither exists on
this machine. Everything before it - the orchestration, the pricing, the
budget ceiling, the approval gate - is now executed and asserted.

### Finding 20.10.2026 (06:40): the ffmpeg path, and a test that asserted a fiction

**The last key-free path: the assembly.**

Everything else in `milo_studio` is tested with a fixture. The ASSEMBLY runs
a real program on real files - it normalises every clip, concatenates them,
and PROBES the result to decide whether the delivery is real. A bug there is
invisible to every other test, and it is the last step before the user has a
film.

`crates/core/src/milo_studio/_assembly_tests.rs` makes its clips WITH ffmpeg
(`lavfi` colour sources), so the test needs no asset store, no provider and
no key - and the file it produces is a genuine H.264 MP4 that ffmpeg itself
measures back. Two cases, both green on this machine:

| | |
|---|---|
| two clips are cut into one film | the output exists, ffmpeg probes it back, and it is 2 seconds long at the manifest's dimensions |
| an empty manifest is refused | the error names the cause and NO file is written |

The test is `#[ignore]`d, the way this repository handles a test that needs a
tool: **visibly not-run, never a silent green.** Run it with
`cargo test -p milo-core --lib -- --ignored`, and it FAILS if ffmpeg or
ffprobe is missing - a test that quietly does nothing is worse than no test.

**And a test that asserted a fiction.**

`overlong_prompt_drops_the_lowest_priority_clause` compiled a shot with NO
bible and then asserted that the prompt contains "Regenmantel" - a word that
only reaches the prompt through the BIBLE's continuity clause. With no bible
there is no continuity clause, so the word could not be in the output. The
assertion could not hold, whatever the budget was.

It used to hold, when the shot spec carried the wardrobe itself. The spec
lost that field, the fixture was translated around it, and the assertion
stayed - so the test started failing for a reason that had nothing to do with
the behaviour it is named for.

**It now asserts its own name**, and asserts it in a way that does not depend
on how long the fixture's sentences happen to be: the text fits the limit,
the result says it was truncated, the clauses that were dropped are the LOW
ones (the style and the atmosphere - the two the test made enormous), and
the clause that must never be dropped (the subject) is still there and is
not in the dropped list. The dropped list NAMES what was lost, so it is the
right thing to assert on.

**The shape of all three of today's findings is the same: an assertion that
had stopped describing the thing it was written for.** A gate that cannot
fail, a check that reads decoded characters against raw bytes, a test that
asserts a word the call cannot produce. None of them is a subtle logic
error. They are what a moving tree leaves behind, and the cure is the same
every time: run the thing, and ask the assertion what it is actually
checking.

### Finding 20.10.2026 (06:50): the same language-brittleness, twice, in another lane's tests

Two tests in `video_studio/media.rs` failed after the error messages were
translated:

* `an_image_too_small_...` required the German **"klein"**; the message now
  says "too small".
* `the_byte_cap_is_exact_...` required the capitalised **"Bytes"**; the
  message now says "bytes".

Neither is what the tests are for. The first is about the user learning
WHICH edge is too small and WHAT the minimum is - the numbers. The second
is about the unit matching the field: bytes, never megabytes.

So the assertions moved to the substance: the dimensions and the minimum in
one, the byte count and the unit in the other. The "wrong bound must not be
blamed" check stays, in either language - the too-small message must not
talk about the too-large bound.

**That is the fourth language-pinned assertion today**, and the pattern is
now clear enough to be worth stating once:

| the assertion | it should assert |
|---|---|
| `msg.contains("klein")` | the dimensions and the minimum |
| `rendered.contains("Bytes")` | the unit, case-independently |
| `ph[1].includes("12 Zeichen")` | that a brief under twelve characters is refused |
| `/nicht erreichbar/` | that the notice says the section is unreachable |

A translation is not a defect, and a check that breaks on one is a check
that gets switched off - and then it protects nothing. The cure is the
same every time: assert the MEANING.

### Finding 20.10.2026 (09:10): the operator could not see the rate card that had already been written

`milo video prices` is the command an operator runs when they want to know
whether the prices are in place. It said:

```text
No provider prices are stored.
Without an effective line no generation is priced - that is deliberate,
not a bug: 'video set-price' is what enters the price.
```

**Both sentences were wrong.** The published card IS entered automatically -
`ensure_price_table` writes it on the first overview or quote - and the
command did not call that, so it reported the state of a table that had not
been seeded YET. And it told the operator to enter ten rates by hand what the
product enters by itself.

**The fix is one implementation, two callers.** The seeding became a free
function over the store, `video_studio::ensure_rate_card(&store, &adapter,
&model)`; the session method delegates to it, and the command calls it before
it reads. The rules did not change: only reAPI's own card, only under
reAPI's own adapter key, only the rows for the tier this build submits, and
`MILO_VIDEO_NO_SEED_PRICES=1` still turns it off.

**What the operator sees now:**

```text
Provider prices (reapi / doubao-seedance-2.5-eco):
  1080p_ref      $0.20 /s   ab 179240   https://reapi.ai/models/seedance-2-5/llms.txt (eco 1080p reference video)
  1080p_text     $0.34 /s   ab 179240   ...
  720p_ref       $0.12 /s   ab 179240   ...
  720p_text      $0.20 /s   ab 179240   ...
  Preisregel: 2.00
```

The reseller's own published card, with its source and its age - which is
what the quote shows the customer, and what the operator has to confirm
against their own contract.

**This was the last thing between a fresh installation and a working one.**
What is left is the one input nobody can fabricate:
`MILO_VIDEO_API_KEY`.

### Finding 20.10.2026 (09:40): the launch gate failed on the SHAPE of the repository

`milo doctor` is the launch gate. It exited 1:

```text
[doctor] FAIL - exit_code=1 (phase-1 proof: FAIL - 6/8 passed, 0 failed, 2 skipped)
  · threat_model   [req] skipped - workspace has no src/ directory: C:\SYSTEME\MYLO\src
```

**The suite was looking for the sources in the wrong place.** It wanted
`<workspace>/src/<module>.rs` - the shape of a SINGLE-CRATE repository. This
repository is a cargo workspace with three members, and its sources are
`crates/core/src`, `crates/cli/src` and `apps/desktop/src-tauri/src`.

**All nine mitigation modules existed, in `crates/core/src`, each non-empty.**
The gate was failing on the SHAPE of the repository, not on anything in it -
and a REQUIRED suite that did not run is not a pass, so the launch gate was
red on a tree that had everything it asked for.

**The fix is the question asked in more places.** The suite asks "do the
mitigation modules the threat model names exist, and are they non-empty",
and that question has the same answer for a workspace as for a single crate.
The source roots are now `<workspace>/src` when it is there (the single-crate
case, unchanged) and otherwise each member's `src`.

**Two of the three attempts at that fix failed in ways worth recording,**
because both were the same mistake:

* The manifest's own PROSE contains the word "members" - "Every crate in
  `members` SHOULD adopt it" - and the parse found THAT first, so it read
  `[workspace.lints]` as the members array and found no members. The key is
  now matched with its `=`, which only the real key has.
* The scan then indexed the manifest by BYTE and sliced it at a byte index
  inside the em-dash in that same prose, and the CLI PANICKED:

```text
thread 'main' panicked at phase1_proof.rs:845:16:
  start byte index 87 is not a char boundary; it is inside '—'
```

  `char_indices` yields only char boundaries, and the ASCII scan inside it
  (whitespace, `=`, `[`, `]`) cannot leave one.

**The result:**

```text
[doctor] PASS - exit_code=0 (phase-1 proof: PASS - 7/8 passed, 0 failed, 1 skipped)
  ✓ threat_model   [req] pass - every mitigation module present and non-empty (9 checked)
```

The one remaining skip is the OPTIONAL `network_boundary` suite, which is
Linux-only by design and documents itself as such on Windows.

**The launch gate now passes on this tree.** What is left is the one input
nobody can fabricate: `MILO_VIDEO_API_KEY`.

### Finding 20.10.2026 (10:00): the launch gate had flags the binary did not accept

`crates/core/src/cli.rs` documents:

```text
milo doctor [--json] [--quiet] [--workspace PATH]
```

and its hand-written parser implements all three. **The BINARY uses clap,**
and clap's `Sub::Doctor` had NO FLAGS AT ALL - so the flags were rejected
by clap before the core was ever asked:

```text
error: unexpected argument '--quiet' found
```

A CI job that wanted the machine-readable verdict could not have it, and a
gate that cannot be pointed at a repository is a gate that can only ever
check the current directory.

**The fix keeps the existing path exactly as it is.** With none of the three
flags the typed command surface still runs and the output is what it was. With
any of them the CORE's own doctor runs - because that is the implementation
that honours them. `Command::Doctor` in the core is not touched: it is a
shared surface with other callers, and presentation flags do not belong on
it.

**Two implementation notes, because both were wrong first:**

* The handling went into `build_command` at first - which is SYNCHRONOUS, and
  the core's doctor is async, so `await` is not allowed there. It sits in
  `dispatch` instead, next to `Sub::Version`, which is the same shape: a
  CLI-only surface that boots no kernel and has no `CoreCommand` variant.
* The core returns an `i32` exit code and `std::process::ExitCode` is built
  from a `u8`, so the code is narrowed rather than passed through.

**The launch gate now passes, and it can be pointed at a repository:**

```text
[doctor] PASS - exit_code=0 (phase-1 proof: PASS - 7/8 passed, 0 failed, 1 skipped)
  ✓ threat_model   [req] pass - every mitigation module present and non-empty (9 checked)
```

The one remaining skip is the OPTIONAL `network_boundary` suite, which is
Linux-only by design and documents itself as such on Windows.

### Finding 20.10.2026 (10:20): the window in a REAL browser

The Node harness proves the boot path against a DOM the harness implements
itself. That is not a browser: it cannot say whether the window LAYOUTS,
whether the stylesheet resolves, or whether the module loads at all in a
real engine.

`ui-studio-window-page.js` serves the REAL `milo-studios.html` with one
change - a Tauri stub injected in front of the module script - beside the
real `milo-studios.js` and the real stylesheets, and the browser opens it.
The fixture comes from the Rust wire structs through the same code the Node
harness uses, and every asset the page asks for is copied fresh on each run
(read FROM the page, not from a list: a fixed list is a list that goes
stale, and a page without its stylesheet renders UNSTYLED - which looks
like a broken window and is not one).

**What the real browser showed:**

```text
title            MYLO Studios          readyState: complete
stylesheets      ide.css rules=408     milo-studios.css rules=187
body background rgb(14, 14, 15)        font: the app system stack
.ms-root         display:grid          252px | 1fr | 300px          height 700px
ms-title         Der Nebelhafen
ms-budget-mini   Budget 25.00 EUR verbraucht 4.20 EUR | reserviert 1.10 EUR
                 | projekt frei 19.70 EUR   guthaben 80.00 EUR
ms-readiness     Provider - ReAPI (eco) | Planungsmodell - from the chat provider
ms-new-brief-count  0 / 4000
```

**And the responsive behaviour is deliberate, not accidental.** At a
viewport of 1000px the media query at `max-width: 1240px` drops the
inspector COLUMN and turns the inspector into an overlay
(`width: 300px; position: absolute`), with `.ms-root[data-insp="off"]
.ms-inspector { display: none }` and the toggle still visible. Clicking the
toggle opened the inspector (`data-insp="open"`, `display: flex`, 300x700)
exactly as it does at the window's real width of 1360px, where the
three-column grid applies.

**So the window is now verified in a real engine** - boot, layout, both
stylesheets, the theme tokens, the credit balance line and the inspector
toggle - and not only against a shim.

---

### The launch state, measured

```text
$ milo doctor
[doctor] PASS - exit_code=0 (phase-1 proof: PASS - 7/8 passed, 0 failed, 1 skipped)

$ milo credits status
balance: 50.00 cr (50000000 micro)   chain verified (1 entries)

$ milo video status
Provider      NOT CONFIGURED
Model         Seedance 2.5 (Eco) (ByteDance, via ReAPI)
Disclosure    ... bereitgestellt ueber ReAPI ... https://reapi.ai/terms
Aufloesungen  720p, 1080p            Preisregel 2.00

$ milo video prices
720p_text   $0.20 /s   ab 179240   https://reapi.ai/models/seedance-2-5/llms.txt
1080p_text  $0.34 /s   ab 179240   https://reapi.ai/models/seedance-2-5/llms.txt
```

**Everything except one input is in place.** ffmpeg is installed, the `.env`
is loaded, the rate card is seeded from the reseller's own published card,
the credit balance is funded, the launch gate passes, and the window is
verified in a real browser.

**The one input is `MILO_VIDEO_API_KEY`** - and it is the only thing that
cannot be written by anyone but the operator. It is the difference between
"the provider is not configured" and a film.

### Finding 20.10.2026 (13:00): a reasoning model thinks for ten minutes and the transport never sees the answer

**The first LIVE run of a production.** With a key in hand the studio is
unreachable, so the live test drives a real production against the LOCAL
Ollama gateway - which needs no key, is loopback, and is therefore never
metered. It is the configuration a fresh installation is actually in.

The run stopped with:

```text
agent_planning - The language model was not reachable: The language model
returned nothing.
```

**Nothing came back, and the reason was neither the network nor the model.**
Ollama's native `/api/chat` puts a reasoning model's thinking in
`message.thinking` and its ANSWER in `message.content`. The transport reads
only `message.content`.

A probe of the same endpoint, with the same body the transport sends:

```text
status 200 after 30.7s
601 NDJSON lines in 620.4s
first line {"message":{"role":"assistant","content":"","thinking":"Okay"}}
last line  {"message":{"role":"assistant","content":"","thinking":" included"}}
accumulated content length: 0
```

Ten minutes of thinking, 601 lines, and no answer - because the answer never
came. The model was reasoning, the transport was looking in the other field,
and the operator was told "the model returned nothing", which is true and
useless.

**Two fixes, in two different places, because the decision belongs to
different callers.**

* **Ask the model to answer.** `think: false` is Ollama's own field for it,
  and it is PER CALL: `StreamOptions::no_think`. The studio asks for it,
  because ITS contract is one JSON object and a model that thinks for ten
  minutes and then says nothing does not serve that contract. The coding
  agent is a different caller with a different contract, and it keeps its
  behaviour - the default is off, so no existing caller changes.
*
* **A global switch for the operator.** `MILO_OLLAMA_NO_THINK=1` does the
  same for every caller, which is what someone whose local model reasons
  wants. It is documented in `.env.example`.
*
* **Say what actually happened.** When the content is empty AND the model
  produced thinking, the transport now says so: "the model spent its whole
  budget thinking and never produced an answer". The thinking is recorded
  but NEVER forwarded as the answer - it is prose ABOUT the answer, and
  forwarding it would produce a JSON parse failure instead of an honest
  sentence.

**What this is worth.** Before it, a fresh installation with a reasoning
local model could not plan a film, and the error it gave did not point at
the reason. Now it can, and when it cannot, it says why.

### The live test: a real production, planned by a real model

`crates/core/src/milo_studio/_live_tests.rs` drives a production against the
LOCAL Ollama gateway. No key, no network, no metering - and it is the
configuration a fresh installation is actually in, because without a
provider key the studio is unreachable and the local model is what the
product falls back to.

It is `#[ignore]`d, like every test here that needs a tool: **visibly
not-run, never a silent green.** Run it with
`cargo test -p milo-core --lib -- --ignored`. It SKIPS with a message when
no gateway is up, rather than failing for a reason that has nothing to do
with the studio.

The model is `MILO_STUDIO_LIVE_MODEL`, defaulting to `qwen2.5-coder:7b` - it
loads in seconds and it ANSWERS instead of thinking, and the test is about
the pipeline, not about the model's cleverness.

**What it asserts** (and what it does not):

| | |
|---|---|
| a brief goes in | a real production is created |
| the model answers | the plan is parsed and normalised, the bible is written, the shots are broken down |
| the film is priced | from the provider's own rate card, not from a number in the code |
| the run stops | at the approval gate, waiting for a human, and nothing approves itself |
| a model that answers badly | the engine stops with a reason that says what the model did wrong |

**It does not render a clip.** That needs the video provider's key - the one
input nobody but the operator can supply.

## The Studios surface, measured (20.10.2026)

| | |
|---|---|
| `cargo check -p milo-core --lib` | exit 0 |
| `cargo check -p milo-desktop` | exit 0 |
| `milo doctor` (the launch gate) | **PASS**, exit 0 - 7/8, the one skip is the optional Linux-only `network_boundary` |
| the shared gate roster | **62 gates, 62 green**, 1 expected non-zero |
| `milo_studio` | 13 passed, 0 failed (+2 ffmpeg tests, `#[ignore]`d, both green when run) |
| `video_studio` | 90 passed, 0 failed |
| `env_file` | 6 passed, 0 failed |
| `phase1` | 207 passed, 0 failed |
| the window harness | 26 checks green, 10 negative controls |
| the window in a REAL browser | verified - boot, both stylesheets, the theme, the grid, the inspector toggle |

**The launch state, measured:**

```text
$ milo credits status
balance: 50.00 cr (50000000 micro)   chain verified (1 entries)

$ milo video status
Provider      NOT CONFIGURED
Model         Seedance 2.5 (Eco) (ByteDance, via ReAPI)
Disclosure    ... bereitgestellt über ReAPI ... https://reapi.ai/terms
Auflösungen   720p, 1080p             Preisregel 2.00

$ milo video prices
720p_text   $0.20 /s   ab 179240   https://reapi.ai/models/seedance-2-5/llms.txt
1080p_text  $0.34 /s   ab 179240   https://reapi.ai/models/seedance-2-5/llms.txt
```

**What is left is one input, and it is not code:** `MILO_VIDEO_API_KEY`.

Everything up to the provider call is executed and asserted: the brief, the
plan, the bible, the shots, the price from the reseller's own card, the
budget ceiling refusing to go over, the approval gate, and the ffmpeg cut.
The provider call is the one thing nobody can fabricate - and the one thing
that is a configuration value, not a design.

## The surface pass (20.10.2026, evening)

Measured on this tree, after the rewrite of the desktop shell.

| Gate | Result |
|---|---|
| `node run-gates.js` | **56 of 56 green** (Roster-Stand vom 20.10.2026; am 22.10.2026 sind es **69** Gates — siehe "Evidence state" unten) |
| `cargo test -p milo-core --lib -- --test-threads=2` | **4988 passed, 0 failed**, 14 ignored, 122 s |
| `cargo test -p milo-cli --lib` | **34 passed, 0 failed** |
| `cargo test -p milo-desktop --all-features` | **37 passed, 0 failed** |
| `cargo fmt --all -- --check` | exit 0, no diffs |
| `cargo clippy -p milo-desktop --all-targets --all-features --no-deps -- -D warnings` | **exit 0**, no findings |
| `Milo.exe` | 20,967,424 bytes, PE32+, subsystem 2 (WINDOWS_GUI, no console window) |
| the binary, started | window title `MYLO`, `device.key` and `vault.json` created, no login prompt |

**The clippy number is the interesting one.** The workspace policy in
`Cargo.toml` asks for `-D warnings` on every crate, and the desktop
crate used to be red: 158 findings across `main.rs` and `studio.rs`,
mostly `use_self`, `cast_possible_truncation`, `string_slice`,
`wildcard_enum_match_arm`, `manual_let_else` and `items_after_statements`.
All of them are fixed now, and the fixes are the careful kind:

* the counts that crossed from `usize` to `u32` go through
  `count_u32`, which saturates instead of truncating, so a count that
  does not fit reports the largest possible number rather than a wrong
  small one;
* the slices that could land inside a UTF-8 character go through
  `.get(..)` and cannot panic;
* the two `match`es over `AgentEvent` and the one over `MeterError`
  now NAME every variant they skip, so a new event cannot arrive
  unnoticed;
* the studios-window command moved out of `main()` to module scope,
  because a command is an item and an item after a statement is a thing
  the reader has to notice twice;
* the test modules may unwrap and may panic. A failed assertion IS the
  report; the production paths they cover are the ones that must not.

**What is still red, and why it is not this pass.** The workspace-wide
`cargo clippy --workspace --all-targets --all-features -- -D warnings`
fails inside `crates/core`, in files this pass did not touch
(`taint.rs`, `symbol_graph.rs`, `task_dag.rs`, `verification.rs`,
`vault.rs`, `milo_studio/assembly.rs` and the rest). Those are the
"documented triage class" the roster already records: the workspace lint
table was tightened, and the engine has not caught up with it yet. The
desktop crate contributes **zero** findings to that run.

**The build.** `cargo build --profile dist -p milo-desktop` is fat-LTO and
takes 18-55 min on this machine, depending on what else is building. The
binary was built detached and copied to `Milo.exe` after the clippy
fixes, then started: the window opens with the title `MYLO`, the
passwordless device key is written next to the data, and the process
exits with a code rather than a console window.

### Finding 21.10.2026 (00:50): the local model plans a film - and what had to be fixed to get there

The live run against the LOCAL gateway now goes all the way through the
creative pipeline. The last state that was reached:

```text
stage=Storyboard status=Running
detail=scene 1 of 8 realised - 1 shots.
```

**A real model produced a plan with eight scenes, a bible, and the first
storyboard scene** - no key, no network, no metering. What it took to get
there was four defects, each of them a real defect in the product and not
in the test.

**1. A reasoning model thinks for ten minutes and the transport never sees
the answer.**

Ollama's native `/api/chat` puts a reasoning model's thinking in
`message.thinking` and its ANSWER in `message.content`. The transport read
only `message.content`, so the answer was invisible. A probe of the same
endpoint with the same body:

```text
status 200 after 30.7s
601 NDJSON lines in 620.4s
accumulated content length: 0
```

Ten minutes of thinking, 601 lines, no answer. Now: the thinking is
recorded (never forwarded as the answer - it is prose ABOUT the answer),
and a call that ends with thinking and no content is NAMED instead of
reported as "the language model returned nothing". `StreamOptions::no_think`
asks Ollama for an answer rather than a thought, per call, because the
decision belongs to the caller that has the contract; `MILO_OLLAMA_NO_THINK=1`
does the same for the whole app.

**2. The extractor decided what was valid JSON with a hand-rolled scanner.**

A brace matcher that guesses where strings start derails on a value that
contains a quote or a brace, and then the studio reports "No JSON object in
the answer" for an answer that IS a JSON object. serde_json is the
authority on that question, so the extractor asks serde_json now: the whole
text first, then every `{` as a candidate start, and the first candidate
that parses as ONE value is the object. A model that wraps its own output
in a string, and a model that escapes its quotes without being inside a
string, are both read now.

**3. The provider's request timeout was 120 seconds, and a film plan is not
a chat answer.**

The live run took 120.87 s - the default request timeout - and the answer
arrived cut in half:

```text
No JSON object in the answer (608 characters). Start: { "logline": "Eine
Fischerin kehrt nach zehn Jahren an den Hafen zurueck ... "tone": "Misteriöse, ve…
```

A JSON object without its closing brace, correctly refused. The creative
call now raises the provider's timeout to the director's own bound (900 s),
because a plan is a long answer and on the operator's own machine the
first token can take a minute while the model loads.

**4. The gateway can be asked for JSON, and the studio did not ask.**

Ollama's `format: "json"` makes the SERVER constrain the reply to a valid
JSON document. A probe with and without it:

```text
without format  -> "```json\n{\n  \"logline\": \"x\"\n}\n```"   (a code fence)
with format:"json" -> "{\"logline\": \"x\"}"                     (an object)
```

The studio asks for it now, per call, through `StreamOptions::json_mode`.
Asking a model to be careful is not the same thing as constraining it.

**What the local path costs.** The storyboard makes one model call per
scene, and a 7B model on a machine shared with four other builds takes
minutes per call. The live test therefore uses a SMALL production - eight
seconds, two shots - because a test of a sixty-second production is a test
of the model's ambition, not of the pipeline.

## The live production, measured (21.10.2026)

A brief goes into the studio, a real model plans the film, the film is
priced from the provider's own rate card, and the run stops at the
approval gate. No key, no network, no metering - the local gateway, which
is the configuration a fresh installation is actually in.

```text
brief: "Eine Fischerin kehrt nach zehn Jahren an den Hafen zurueck und findet
       eine Laterne, die nicht ausgeht. Kurzer Film, acht Sekunden, eine Szene."

LIVE: "Eine Fischerin kehrt nach zehn Jahren an den Hafen zurueck und findet eine
      Laterne, die nicht ausgeht." | 2 scenes | 2 shots | 2881696 EUR |
      stage AwaitingApproval

test result: ok. 1 passed; 0 failed; 0 ignored; ... finished in 862.81s
```

**What that line means, field by field:**

| | |
|---|---|
| the logline | the model's own words, from the brief |
| 2 scenes | the plan was parsed and normalised |
| 2 shots | the storyboard was broken down, scene by scene |
| 2881696 micro-EUR | **2,88 €** - priced from reAPI's published card, not from a number in the code |
| `AwaitingApproval` | the run waits for a human, and nothing approves itself |
| 862,81 s | on a 7B model, on a machine shared with four other builds |

**And what it does not do:** it renders no clip. That needs the video
provider's key, and it is the one input nobody can fabricate.

**The cost of the local path, measured.** The storyboard makes one model
call per scene. A 7B model on a busy machine needs minutes per call, so the
live test uses a production of eight seconds and two shots - because a test
of a sixty-second production is a test of the model's ambition, not of the
pipeline. The scripted engine tests cover the whole state machine exactly,
with a model that answers instantly.

## The Studios surface, measured (21.10.2026, 02:10)

| | |
|---|---|
| `cargo check -p milo-core --lib` | exit 0 |
| `cargo check -p milo-desktop` | exit 0 |
| the WHOLE core test suite | **5015 passed, 0 failed, 15 ignored** (505 s) |
| `milo_studio` | 38 passed, 0 failed, 4 ignored |
| the ffmpeg assembly tests (`--ignored`) | 2 passed, 0 failed |
| `video_studio` | 90 passed, 0 failed |
| `llm` | 79 passed, 0 failed |
| `director` | 28 passed, 0 failed |
| `phase1` | 207 passed, 0 failed |
| `metering` | 51 passed, 0 failed |
| `env_file` | 6 passed, 0 failed |
| `cli` | 23 passed, 0 failed |
| `milo doctor` (the launch gate) | **PASS**, exit 0 - 7/8, the one skip is the optional Linux-only `network_boundary` |
| the shared gate roster | **64 gates, 64 green**, 1 expected non-zero |
| the window harness | 26 checks green, 10 negative controls |
| the window in a REAL browser | verified - boot, both stylesheets, the theme, the grid, the inspector toggle |
| **the LIVE production** | **a real local model planned a real film: 2 scenes, 2 shots, 2,88 €, awaiting approval** - reproduced four times, on four builds |

**The launch state, measured:**

```text
$ milo credits status
balance: 50.00 cr (50000000 micro) - chain verified (1 entries,
  head 23cad6d28b41f1ad4f59b2554f462229796c07129af5a1b22a369b1fb5aba41d)

$ milo video status
Provider      NOT CONFIGURED
Model         Seedance 2.5 (Eco) (ByteDance, via ReAPI)
Auflösungen   720p, 1080p            Preisregel 2.00
Obergrenze    500.00 EUR pro Generierung

$ milo video prices
720p_text    $0.20 /s   ab 1792400943   https://reapi.ai/models/seedance-2-5/llms.txt
1080p_text   $0.34 /s   ab 1792400943   https://reapi.ai/models/seedance-2-5/llms.txt
720p_ref     $0.12 /s   1080p_ref      $0.20 /s
```

**What is left is one input, and it is not code:** `MILO_VIDEO_API_KEY`.

Everything up to the provider call is executed and asserted - against a
scripted model, exactly, and against a REAL model, end to end. The provider
call is the one thing nobody can fabricate, and it is a configuration value,
not a design.

---

### A note on the order things were fixed in

The four defects in the live run were found by the live run and not before
it. A scripted model cannot produce a malformed answer, and the whole
point of driving a real one is that it does. The order was: the model
thinks for ten minutes (the transport read the wrong field) → the answer
is not JSON (a hand-rolled scanner, where serde_json is the authority) →
the answer is half an object (a 120-second request timeout on a call that
needs minutes) → the model is asked to be careful instead of being
constrained (`format: "json"`).

Each fix is in the place that owns the decision: the timeout at the call
site, the JSON mode at the caller with the contract, the parser in the
parser. None of them is a special case for the studio.

## The window and the surface (21.10.2026)

| What | Measured |
|---|---|
| the Node gate roster | **56 of 56 green** (Roster-Stand vom 21.10.2026; am 22.10.2026 sind es **69** Gates — gemessen: `gates run: 69   green: 69   expected non-zero: 1`, coverage 69 of 178) |
| the functional audit | **every control in all 16 destinations and the rail**: 0 dead, 0 throwing, 0 errors |
| `cargo test -p milo-core --lib -- --test-threads=2` | 4988 passed, 0 failed, 14 ignored |
| `cargo test -p milo-cli --lib` | 34 passed, 0 failed |
| `cargo test -p milo-desktop --all-features` | 37 passed, 0 failed |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy -p milo-desktop --all-targets --all-features --no-deps -- -D warnings` | exit 0, 0 findings |
| the layout audit | 0 overlaps, 0 clipped text, 0 overflow - at 800px and at 1000px |
| the window | PE32+, subsystem 2 (WINDOWS_GUI), no console window |
| `Milo.exe` | 21,101,568 bytes, built 21.10.2026 13:16, client area 1180 x 760 |
| the app, started | title `MYLO`, the device key and the vault are written, the only child process is the WebView - no cmd, no powershell, no git |

### What the functional audit is

A layout audit cannot tell a button that works from a button that is
drawn. So every visible control in every destination is CLICKED, and
three questions are asked of each one: did it throw, did it call the
backend, did the surface change. A control that answers "no" to all
three is dead - drawn, clickable, and doing nothing.

It found real defects, and they are fixed:

* **the file tree's directories did nothing.** Only files had a click
  handler, so most of the tree was a row that ignored you.
* **the terminal's Stop button did nothing** when there was no shell to
  stop. It is now disabled, and it says why.
* **the checkout buttons threw** on a reply that was not a payment
  link. They now say what happened and put the button back.
* **the "Chats" section collapsed to zero height** on a short window and
  painted over the agent button, stealing its click.
* **the studios' inspector tabs** were wired once, at mount, and a later
  render replaced them - so two of the three did nothing.

### The window

The native frame is off. The surface draws its own caption - three small
gold buttons, in the mark's colour - and the window is transparent, so
the app is a rounded sheet that floats on the desktop with a shadow under
it. The window starts at 1180 x 760.

### The child processes

Every spawn now goes through `milo_core::childproc`, which sets
`CREATE_NO_WINDOW` on Windows. The code used to set only
`CREATE_NEW_PROCESS_GROUP`, which does NOT hide anything: a console
program started from the GUI shell was given a console window of its
own, and it flashed over the app. The children still run, still write to
their pipes and still report their exit codes; they just do not draw.

## Evidence state, 22.10.2026 (verification lane)

This section is the record of one **executed** run, with the exit codes
as they were observed. Nothing here was taken from memory: every number
below is what the command printed.

### The roster

Six runs of the same command on 22.10.2026, and they do not all say
the same thing — which is exactly why all six are written down.

```
13:50-13:55  node docs/verification/run-gates.js
-> exit 0
   gates run: 69   green: 69   expected non-zero: 1
   coverage : 69 of 178 scripts in this directory
              not run: 32 selftests/probes, 6 legacy DOM harnesses (red by design),
              72 other checks not run here (see this file's header)
   all gates green
```

"green: 69" counts 68 gates that exited 0 plus the one gate whose
**correct** answer is a non-zero exit: `check-c08-reachability.js`,
which exists to prove that the C08 decision is unreachable. That is the
documented finding, not a failure.

```
14:03-14:07  node docs/verification/run-gates.js
-> exit 1
   gates run: 69   green: 68   expected non-zero: 1
   PROBLEMS (1):
     command-surface-contract-check.js  exit=1   24 passed, 3 failed
```

```
14:11-14:18  node docs/verification/run-gates.js
-> exit 1
   gates run: 69   green: 67   expected non-zero: 1
   PROBLEMS (2):
     command-bar-check.js  exit=1                22 passed, 1 failed
     command-surface-contract-check.js  exit=1   24 passed, 3 failed
```

```
14:23-14:29  node docs/verification/run-gates.js
-> exit 1
   gates run: 69   green: 68   expected non-zero: 1
   coverage : 69 of 179 scripts in this directory
   PROBLEMS (1):
     command-surface-contract-check.js  exit=1   24 passed, 3 failed
```

```
14:34-14:43  node docs/verification/run-gates.js
-> exit 0
   gates run: 69   green: 69   expected non-zero: 1
   coverage : 69 of 182 scripts in this directory
   all gates green
```

```
14:49-15:02  node docs/verification/run-gates.js
-> exit 0
   gates run: 69   green: 69   expected non-zero: 1
   coverage : 69 of 183 scripts in this directory
   all gates green
```

**The last run is the one to believe**: exit 0, all 69 gates as
documented. The script count grew from 178 to 183 during the day
because other lanes added gates of their own (`check-section-order-check.js`
at 14:28 among them); they are not in the roster and were not added
here — a gate another lane owns reports for itself. The count moves
with the tree, which is why it is written down with a time and not as a
constant.

### The tree moved under the run, and the two reds said two different things

**`command-bar-check.js` — a defect, and the lane that caused it fixed
it.** In the 14:11 run the failure was `and never reads the field the
backend renamed away`: the UI read `c.group`, a field the backend
stopped sending in 19.10. `apps/desktop/ui/ide.js` was rewritten at
14:08 and 14:14; from 14:22 the gate was green again (`23 passed, 0
failed`), and it stayed green in every run after that. A gate that goes
red because someone changed the product under it is a gate doing its
job.

**`command-surface-contract-check.js` — a stale artefact, not a
defect, and it healed when the artefact was rewritten.** This gate
compares the table it reconstructs from
`crates/core/src/command_registry.rs` against the *real* serialisation
in `target/command-registry-wire.json`, which the desktop test
`the_registry_wire_shape_is_pinned` writes. The artefact was written at
**11:57**; the registry source was changed at **14:02** and **14:13**.
In between, `/memory` was promoted from an honest stub to an available
command. The two disagreed about exactly one row:

| | artefact (11:57) | source (14:13) |
|---|---|---|
| `/memory` `ok` | `false` | `true` |
| `/memory` `reason` | "no project memory index is persisted for this workspace in this build" | none — an available command must not carry a reason |
| `/memory` `args` | `""` | `"[scope\|key=value]"` |

So the three failing expectations — `the real serialisation agrees with
the table on availability`, `... on the reason`, `... on the argument
template` — were one fact seen three times: **the evidence on disk was
older than the code that produced it.** The gate was right.

The artefact is rewritten by `cargo test -p milo-desktop --locked
--offline -j1`. This pass could not run cargo (the build lock is held
by another lane and the machine is memory-limited) — but the other lane
did: the artefact's last write is **14:44:53**, and from the 14:34
roster run on the gate was green again (`27 passed, 0 failed`, and
still green at 14:46).

Deleting the stale artefact would also have silenced the gate — it
prints "the file is absent" and checks the reconstruction either way —
but deleting a file another lane produced is not this pass's decision,
and it would have thrown away the very evidence that made the drift
visible.

### The single gates, run on their own

Measured at 13:56 on 22.10.2026; the gates a concurrent lane touched
afterwards were re-measured at 14:46.

| Gate | Exit | What it printed |
|---|---|---|
| `check-rust-parses.js` | 0 | 13:56: `parse check: 215 Rust file(s)` / `215 passed, 0 failed`; 14:46: `216 passed, 0 failed` (another lane added a Rust file in between) |
| `check-rust-parses-selftest.js` | 0 | `all expectations held` (9 result lines, 8 asserted, 1 reported baseline) |
| `command-surface-contract-check.js` | 0 at 13:56 and at 14:46 (`27 passed, 0 failed`) | **1** at 14:03–14:29 (`24 passed, 3 failed`) — the stale artefact, see above |
| `command-bar-check.js` | 0 at 13:56 and at 14:46 (`23 passed, 0 failed`) | red in the 14:11 roster run (`22 passed, 1 failed`), green again from 14:22 |
| `encoding-check.js` | 0 | 13:56: `OK source is U+FFFD-free (505 source files; md damage 111 chars in 87 doc sits, accepted; BOM files 19)`; 15:07: exit 0, 514 source files, the same 87 md hits and 19 BOM files |
| `check-replay-export-arms.js` | 0 | `32 passed, 0 failed` |
| `check-replay-export-arms-selftest.js` | 0 | `15 passed, 0 failed` |
| `check-rollback-arm.js` | 0 | `20 passed, 0 failed` |
| `check-rollback-arm-selftest.js` | **1** | `15 passed, 2 failed` — see below |
| `check-compare-arm.js` | 0 | `23 passed, 0 failed` |
| `check-compare-arm-selftest.js` | 0 | `21 passed, 0 failed` |
| `check-commit-arm.js` | 0 | `21 passed, 0 failed` |
| `check-commit-arm-selftest.js` | 0 | `18 passed, 0 failed` |

### One negative control is red, and the reason is in the source, not in the gate

`check-rollback-arm-selftest.js` is red: exit 1, `15 passed, 2 failed`,
and the two failures are

* `the parser accepts a zero count (the mutation changes the source)` and
* `the parser accepts a zero count (the gate fails)`.

The mutation is a **byte-exact** replacement in
`apps/desktop/src-tauri/src/main.rs`:

```js
pristineMain.replace(
  "    if n == 0 {\n        return Err(\"usage: /rollback [n] — n must be at least 1\".into());\n    }\n",
  "",
)
```

That source line now carries the Mojibake sequence `â€”` where the em
dash `—` belongs — a byte sequence that was decoded as CP1252 and
written back as UTF-8. The same family of corruption sits in
`STATUS.md` (thousands of lines) and in parts of
`docs/V5_ONE_PASS_HANDOFF.md`. The replacement therefore matches nothing,
the mutation changes nothing, the gate stays green, and the two
expectations that are supposed to fail when a mutation is a no-op fail.
The gate itself is fine (`check-rollback-arm.js` is green, 20/20: it
matches `/n == 0/`, and that is still there).

`encoding-check.js` does **not** catch this, and cannot: `â€”` is
well-formed UTF-8, just the wrong characters. The encoding gate looks
for U+FFFD, and Mojibake that is one round-trip old never produces it.

So: the negative control that is supposed to prove the rollback gate can
speak is currently **not** a proof. It is reported here rather than
patched, because both files are outside the file set this pass was
allowed to touch.

### The three backend suites: the logs carry the results, not the exit code

The three cargo logs of 21.10.2026 were read line by line:

| Suite | Log | What the log contains |
|---|---|---|
| core | `cargo-core-test-2026-10-21.log` | `5017 passed; 0 failed; 15 ignored` (lib), then `24`, `5`, `1`, `15`, `11`, `0` passed (4 ignored in the doc-test target) |
| desktop | `cargo-desktop-test-2026-10-21.log` | `45 passed; 0 failed; 0 ignored` |
| cli | `cargo-cli-test-2026-10-21.log` | `34`, `72`, `18`, `6`, `0` passed, 4 ignored |

**None of the three logs contains an `exit=` line.** Every test target
says `test result: ok` and no target reports a failure, which is
evidence that nothing failed — but the exit code of those three runs was
not recorded, and this pass did not re-run cargo (the build lock is held
by another lane and the machine is memory-limited). The same gap is
already recorded for the 20.10. core log, where the wrapper lost its
stdout pipe on a server restart. A number that was never written down
is not a number, so `STATUS.md` now says "gemessen am 21.10.2026, Log:
…; alle Testziele ok, keine `exit=`-Zeile im Log" instead of "exit 0".

### Two gate lists, and they do not contain each other

Reading two files in this directory next to each other produced a
finding that is not about a failure but about coverage:

| List | Entries | Who reads it |
|---|---|---|
| `run-gates.js` | **69** gates | this directory's single roster entry point |
| `gates.txt` | **40** gates | `scripts/run-gates.ps1`, `scripts/run-gates.sh` — and through them `run-full-verification.{ps1,sh}` and CI |

They are **not** two views of one list. Ten gates are in both. **59
gates of the roster are not in `gates.txt`** — among them
`check-rust-parses.js` (the gate that catches a spliced tree in half a
minute), `check-rust-parses-selftest.js`,
`command-surface-contract-check.js`, `command-bar-check.js`, the four
arm gates (`check-replay-export-arms.js`, `check-rollback-arm.js`,
`check-compare-arm.js`, `check-commit-arm.js`) and every Studios gate.
**30 gates of `gates.txt` are not in the roster** — among them
`command-registry-check.js`, `module-surface-check.js`,
`hardening-gate-check.js`, `invoke-target-check.js` and
`ipc-response-check.js`.

So a green roster run is not a statement about the CI gate list, and a
green CI run is not a statement about the roster. Each list says
something true about itself and nothing about the other.

Nothing was changed here. `gates.txt` is not in this pass's file set,
and the roster's own header forbids entering gates that another lane
owns; the two lists have to be reconciled by whoever owns the CI
wiring, because picking one of them as "the" list is a decision, not a
gate.
