# Competitive evaluation — methodology and cold gap analysis

> Status: METHODOLOGY ONLY. This file contains NO comparison results,
> NO superiority claims, and NO benchmark numbers. A result appears
> here only after a recorded run exists under `docs/verification/`.
> Anything short of that is not a comparison (STATUS.md §7).

Last updated: 14 October 2026 (§1–§7); additions through 17 October 2026 (§Nachtrag and the correction below). The bare date this line previously carried ("14 October 2026") was contradicted by its own §Nachtrag; corrected 17.10.2026.

> **Evidence-line corrections, verified 17.10.2026.** The conclusions
> above were re-checked against source. One evidence line is now stale
> and is corrected here rather than left to mislead. The doc's overall
> posture - methodology only, no results, no superiority claims - is
> unchanged and still correct.
>
> **Finding #3 - the conclusion holds, its evidence line does not.**
> The table says *"`ModelFabric::canonical` has no production call site
> (only tests)"*. That was true when written and is **false now**:
>
> ```
> apps/desktop/src-tauri/src/main.rs:1174
>     if let Ok(fabric) = milo_core::model_fabric::ModelFabric::canonical(&keys) {
> crates/cli/src/lib.rs:410
>     let fabric = match milo_core::model_fabric::ModelFabric::canonical(&keys) {
> ```
>
> **Both are observation-only, so the finding's substance still stands.**
> The desktop's own comment says it: *"Pure observation - the `Provider`
> below is built identically either way."* The CLI call sits in a
> function named `observe_deepseek_fabric_provenance`, documented as
> *"same `Provider` and the transport is untouched"*. Both call the
> fabric to log a descriptor fingerprint, then build an `llm::Provider`
> independently and send through it.
>
> So the accurate statement is: **the fabric is now constructed on both
> production paths for provenance logging, and still serves no request.**
> "Not integrated" overstates it; "not on the request path" is what the
> code shows. A grep for `ModelFabric::canonical` now returns 13 hits of
> which **3 are production** - two observation sites and one doc comment
> - and the remaining 10 are inside `mod tests`.
>
> **Finding #2's update re-verified and holds.** `deepseek-flash` appears
> **nowhere** in the workspace. `llm::DEFAULT_DEEPSEEK_MODEL` is
> `"deepseek-chat"` (`llm.rs:129`) and is referenced 11 times, including
> `main.rs` (desktop, 3) and `lib.rs` (CLI, 2), matching the update note.
>
> **Still true and still unfalsified:** finding #1 (the `74.2` / `90.6`
> figures in `milo-masterplan.html` are external and unsourced), and
> finding #7 (no desktop launch, no real MicroVM run, no load test, no
> external audit, no signing keys). None of those can be fixed by
> writing code, which is what the finding says.
> **Second correction, 17.10.2026 ~07:05 — two findings are now stale
> in opposite directions, and eight line citations drifted.** Both are
> recorded here rather than edited into the tables below, so the original
> text stays readable next to the correction.
>
> **1. The updater finding is SUPERSEDED — the decision it recommends was
> carried out.** It lists `check_for_update`, `install_update` (citing
> `main.rs:2229/2245` and the plugin builder at `:3452`) and recommends
> *"explicit disable (B) — remove `UpdaterExt` import, both commands, the
> plugin builder"*. Measured across every `.rs`, `.toml`, `.json`, `.js`,
> `.html` and `.md` file in the workspace:
>
> | symbol | code hits | where the hits are |
> | --- | --- | --- |
> | `check_for_update` | **0** | only this document |
> | `install_update` | **0** | only this document |
> | `UpdaterExt` | **0** | only this document |
> | `tauri_plugin_updater` | **0** | nowhere |
>
> The desktop's plugin builders (`main.rs`) register only
> `tauri_plugin_opener`, `tauri_plugin_dialog` and `tauri_plugin_process`.
> What survives is `deployment::UPDATER_PRODUCTION_READY = false`
> (`deployment.rs:106`) and a test, `updater_and_csp_stay_fail_closed`
> (`main.rs:7902`), which asserts that constant is `false`.
>
> So the recommendation reads as pending when it has in fact been done, and
> the three line numbers it cites now point at unrelated code
> (`main.rs:2229` is a vault-lock guard, `:2245` closes a block).
>
> **2. The `BenchRealArgs` finding is FALSIFIED.** It states that
> `BenchRealArgs` / `cmd_bench_real` *"expose NONE of them"* — i.e. none of
> `task_timeout_secs`, `task_retries`, `capture_transcripts`, or `clamped()`
> are reachable from the CLI. In fact **every one of them is exposed and
> wired straight through to `BenchConfig`**:
>
> | CLI flag (`BenchRealArgs`) | wired to | line |
> | --- | --- | --- |
> | `--task-timeout-secs` (default 180) | `BenchConfig.task_timeout_secs` | `cli/lib.rs:1489` |
> | `--suite-timeout-secs` (default 1800) | `BenchConfig.suite_timeout_secs` | `cli/lib.rs:1490` |
> | `--retries` (default 0) | `BenchConfig.task_retries` | `cli/lib.rs:1491` |
> | `--transcripts` | `BenchConfig.capture_transcripts` | `cli/lib.rs:1495` |
> | — | `.clamped()` applied to the config | `cli/lib.rs:1497` |
>
> The gap this finding describes **no longer exists**. This is the one
> place in the repo where re-checking a "cold" finding overturned its
> direction rather than just its line numbers.
>
> **3. Citation drift.** Of the pre-existing `file.rs:LINE` citations in
> this file, the ones still worth keeping were re-measured:
>
> | citation | then | now | substance |
> | --- | --- | --- | --- |
> | `agent.rs:1118` (`Agent::new` takes `llm::Provider`) | 1118 | `agent.rs:1267` | **holds** — signature is `pub fn new(provider: Provider, tools: ToolContext)` |
> | `production_sre.rs:1672` (`SreEngine::tick`) | 1672 | `production_sre.rs:1726` | **holds** |
> | `bench_real_world.rs:801-854` (`BenchConfig` caps) | 801-854 | unchanged | **holds** — `task_timeout_secs` 826, `task_retries` 828, `capture_transcripts` 832 all fall inside the range |
> | `cli/lib.rs:1198-1224` (`cmd_bench_real`) | 1198-1224 | `lib.rs:1408-1497` | **falsified**, see item 2 |
> | `worktree.rs:842` | 842 | in the `remove` path | **holds** |
> | `main.rs:2229/2245`, `:3452` | updater | symbols gone | **superseded**, see item 1 |
>
> The first three and the last are kept above as-is because their
> substance re-verified; the line numbers are still worth updating if this
> file is maintained further, but no claim is wrong because of them.

## 1. Methodology (binding for every future comparison)

Borrowed from `MILO_MASTER_ROADMAP_V4.md` §7, made checkable:

1. **Same task, same repo, same constraints, same budget, same
   grading** — for Milo AND for each competitor. One side with
   more context or more retries invalidates the run.
2. **Objective acceptance tests** — a task counts as solved only
   when its pre-registered acceptance gate passes (build, tests,
   security scan, evidence bundle). Model self-grading never counts.
3. **Recorded failures and repairs** — every failure, diagnosis,
   repair attempt, and retest is logged with timestamps. A run
   that hides its failures is not evidence.
4. **Hidden test sets** — the grading set is sealed and salted
   (`bench_corpus.rs` contract: content-free reports). Grading
   against a set the system was tuned on is benchmark gaming.
5. **Published raw data + method** — task corpus, starting repos,
   budgets, tool versions, model ids, prompt hashes, and full logs
   ship with the claim. A claim without reproducible artifacts is
   marketing, not measurement.
6. **Adversarial sets** — injection/escape suites run against every
   contender; a fast system that falls for prompt injection loses
   to a slower one that does not. Order: correctness → security →
   reliability → latency → cost.

## 2. Cold findings (14 Oct 2026 — verified in-tree, no exceptions)

| # | Finding | Evidence (run it yourself) |
|---|---|---|
| 1 | The benchmark numbers in `milo-masterplan.html` (DeepSWE 74.2, Terminal-Bench 90.6, prices) are **external, unsourced claims**. No corpus, no run log, no grading script exists in this repo. They must NOT be cited as Milo results. | `grep -r "74,2" crates/ apps/ scripts/` → only the HTML |
| 2 | The real API model id is **unverified**. Code sends `deepseek-v4-flash`, the desktop sends `deepseek-flash`, `.env.example` used to set `deepseek-flash`. At most one matches the provider API; possibly none (the well-known id is `deepseek-chat`). No live-key call has ever been recorded here. | `crates/core/src/model_fabric/mod.rs`, `apps/desktop/src-tauri/src/main.rs:667` |
| 3 | The model fabric is **implemented but not integrated**: `ModelFabric::canonical` has no production call site (only tests). CLI and desktop use their own provider paths. `README.md`'s "one implementation so the two cannot drift" does not hold for the model path — drift was found and is documented, not hidden. | grep `ModelFabric::canonical` → only `model_fabric/mod.rs` |
| 4 | `cargo fmt --all -- --check` is **red** in this checkout (pre-existing diffs in ~15 files, e.g. `agent_loop.rs`, `bench_corpus.rs`, `context_compiler.rs`). Cause: toolchain pin is `stable`, so rustfmt drifts with releases. Touched files in the 14.10 session are fmt-clean. | `cargo fmt --all -- --check` |
| 5 | Warning count is **44** in the `milo-core` lib (down from 174 the same day after a systematic triage; CI denies warnings under clippy, so this number is the cheapest honest quality metric). Remaining warnings are API-shape decisions, each recorded. | `cargo check -p milo-core --locked` |
| 6 | No full-workspace green run exists in this checkout (`docs/verification/` was missing entirely until today; now scaffolded with a README, still no stage logs). | `ls docs/verification/` |
| 7 | No desktop launch, no real MicroVM run, no load test, no external audit, no signing keys — unchanged from STATUS.md §5. None of these can be fixed by writing more code alone; each needs an environment (WebView/KVM/runner) or a third party. | STATUS.md §5 |

> Update 16.10.2026 (no build/test run — static consolidation only):
> finding #2's desktop leg is closed at the source level. The desktop
> no longer sends `deepseek-flash`; `build_provider` plus both
> `ProviderInfo` model labels use `milo_core::llm::DEFAULT_DEEPSEEK_MODEL`
> (`deepseek-chat`), the same default the CLI twins already used
> (STATUS.md Langlauf-Block AO). Remaining open part of #2: the fabric
> registry (`deepseek-v4-flash`) vs the provider default
> (`deepseek-chat`) still coexist, and no live-key call has been
> recorded — the API-id proof of R1 is still pending.

## 3. Next roadmap (realistic, ordered by risk × value / effort)

**R1 — Fabric integration (correctness).** Wire ONE production path
(CLI first, it is the thinnest) through `ModelFabric::canonical`
with `BootEnvironment.deepseek_model` as the id source; keep the
old path behind no flag — replace it, no v1/v2 pair. Desktop drift
(`MILO_DEEPSEEK_MODEL` direct-send) migrates second. Proof: the
existing hermetic suites plus a recorded live-key smoke call
(key never committed). Until then: no model claim beyond
"configurable, fail-closed".

> **R1 IMPLEMENTED 18.10.2026 — the production path now exists.**
> What was built, and what it changed:
>
> * `llm::Provider` gained a `Fabric { handle: ModelHandle,
>   request_timeout }` variant. A provider built through it performs
>   its requests with the fabric's own adapter, resolved from the
>   canonical registry — so the registry's context windows,
>   capability flags and `CostProfile`s now govern a live run instead
>   of describing models nothing called.
> * `stream_chat_json_opts` gained the matching arm. It BUILDS the
>   request in the canonical protocol, runs `validate_request` against
>   the descriptor before a socket opens, delegates the wire format
>   entirely to the adapter, and maps only the RESULT back onto
>   `ChatChunk`. Neither side is reimplemented.
> * `ModelAdapter::endpoint()` was added so metering locality is
>   decided from the adapter's actual base URL — the same rule the
>   hand-written compat transport already used — instead of guessed
>   from a provider id. `None` reads as remote, deliberately.
> * **Cold finding #2 is closed at the source.** The registry now
>   carries `deepseek-chat` and `deepseek-reasoner`, DeepSeek's
>   documented API ids, and `model_fabric::DEFAULT_MODEL_ID` and
>   `llm::DEFAULT_DEEPSEEK_MODEL` are the SAME string. They were
>   `deepseek-v4-flash` and `deepseek-chat` respectively, and nothing
>   noticed because no production path bound a descriptor to a
>   request. With binding in place the divergence would be a
>   hard failure, so the registry was given the real ids rather than
>   the default being bent to fit it. `KNOWN_DEEPSEEK_MODELS` grew to
>   match.
> * **The twin builders are gone.** `crates/core/src/provider_build.rs`
>   is now the single env → fabric → `Provider` path, called by both
>   `milo_cli::build_provider` and the desktop's `build_provider`.
>   The desktop's ~200-line copy — which had already drifted from the
>   CLI's on timeout handling and on
>   `MILO_DEEPSEEK_BASE_URL`/`MILO_DEEPSEEK_URL` resolution — is
>   deleted. `MILO_SPARK_MODEL` is now honoured, which no surface
>   could do before.
> * `observe_deepseek_fabric_provenance` is **removed**. It logged a
>   registry the transport then ignored; provenance is now emitted for
>   the model that is actually about to be called, from inside
>   `provider_build`.
> * The drift warnings changed meaning accordingly: they used to say
>   "sending it anyway", which is no longer what happens. An id
>   outside the registry is now **refused at build time**, with the
>   ids that do resolve listed in the error.
>
> **What is NOT claimed.** No live keyed call has been made, so the
> wire behaviour of DeepSeek's real API is still unproven — the
> registry entries are built from DeepSeek's published contract, not
> from an observed response. Ollama still uses the hand-written
> native `/api/chat` transport: that protocol is not a
> `/chat/completions` wire, so the fabric has no adapter for it, and
> writing one needs its own proof. The four legacy `llm::Provider`
> transports remain reachable for surfaces that have not migrated;
> they are typed and tested, not deleted. **Compile and test status:
> see STATUS.md 18.10.2026 R1 — the box's cargo lock was contended
> throughout this pass, so nothing here is PROVEN yet.**

Specified 15.10.2026 (execution deferred to a quiet box — box
busy, no compiler proof possible; all APIs below verified present
by grep this session): minimal R1 slice WITHOUT `Agent` refactor
(`agent.rs:1118 Agent::new` takes `llm::Provider`, not a fabric
`ModelHandle` — replacing the transport means a
Provider-from-ModelHandle bridge or an `Agent` seam change, both
blast-radius decisions with proof). In the Turbo branch of BOTH
builder paths (`cli/lib.rs::build_provider`,
`cli/main.rs::build_llm_provider`), after key+model resolve:
build `CanonicalKeys::new().with_deepseek_key(key).with_deepseek_model(model)`
(+ `with_deepseek_base_url` when set), call
`ModelFabric::canonical(&keys)`, then
`fabric.descriptor(&ModelId::new(model))` — on `Ok` emit
`tracing::info!` with descriptor id + provider (observed
provenance, read-only); on `Err` nothing new (the existing
outside-registry warn already fired). Zero behavior change: same
`Provider` returned, same transport. Full R1 (transport through
the fabric + recorded keyed call) stays open.

**R2 — Eval lab (honesty).** Run `bench_corpus` builtin tasks
through `bench_real_world::BenchRunner` hermetically, store the
report under `docs/verification/`, then freeze a hidden subset
(sealed + salted per `bench_corpus` contract). Competitor runs
follow §1. First publishable artifact: Milo's OWN baseline —
even that does not exist yet.

Concrete wiring (verified against the tree 14.10.2026, no code
written yet — implementation is mechanical once the box allows
proof): `BenchCorpus::builtin().to_suite()` yields the
`bench_real_world::BenchSuite`; `bench_real_world::BenchRunner::
new(agent, BenchConfig::default())` runs it (`run(&suite,
event_tx)` → `BenchReport`). A new CLI subcommand (e.g. `milo
bench-real`, mirroring `cmd_bench` in `crates/cli/src/lib.rs`)
builds the real `Agent` from the existing `build_provider`
choice, runs with tight config (`max_parallel = 1`, short
timeouts), and writes the JSON report to `docs/verification/`.
The mock-based `benchmarks::BenchRunner` behind `milo bench`
stays untouched — the two stacks measure different levels
(component vs real agent) and are not duplicates.

COLD FINDING 14.10: `cmd_bench`/`BenchArgs` (`crates/cli/src/lib.rs`)
are ORPHANED — the `Sub` command enum (`crates/cli/src/main.rs`:
Version/Doctor/Status/Run/Vm/Deploy/…) has no Bench variant, so
`milo bench` does not exist and NEITHER eval stack is reachable
from the CLI. Wire `Sub::Bench` → existing `cmd_bench` (mock
stack) plus `Sub::BenchReal` (recipe below), each with a
`build_command` mapping test (established pattern in
main.rs tests).

Update 14.10.2026 (autonomous cycle, WIRING DONE — runs
env-blocked): `Sub::Bench` → `cmd_bench` + `Sub::BenchReal` → new
`cmd_bench_real` (tight config, deterministic `--limit`,
`docs/verification/bench-real-<stamp>.json`) are implemented,
unit-tested (3 new CLI tests), fmt-clean, and `--help`-proven
(STATUS.md Paket 1). The recipe above is therefore executed, not
aspirational. What remains is RUNNING: no `MILO_*_KEY` and no
Ollama endpoint exist in this environment (both probed), so
neither stack has produced a baseline yet. First artifact stays:
Milo's OWN baseline — still missing, now unblocked on the code
side and blocked only on the environment side.

Implementation recipe (all APIs verified present 14.10.2026):
`build_provider(choice)` (cli) + `ToolContext::new(workspace)`
+ `Agent::new(provider, tools)` + `BenchConfig::default()`
clamped to `max_parallel = 1` and short timeouts (struct def
near bench_real_world.rs tests using
`BenchRunner::new(agent, BenchConfig::default())`; exact field
names at impl time) + `BenchCorpus::builtin().to_suite()` +
`runner.run(&suite, None).await` + save `BenchReport` JSON to
`docs/verification/bench-real-<stamp>.json`. Mirror
`cmd_bench` arg/error shape (`EXIT_OK` vs `EXIT_TASK_FAILED`).
Estimated: one focused session with a quiet box.

**R3 — Gate hygiene (cheap wins).** Pin the toolchain channel
(`rust-toolchain.toml`: `stable` → dated stable) to stop fmt
drift; fix the ~15 pre-existing fmt diffs in one mechanical pass;
drive warnings 174 → down, file by file, with the bounded
`--test-threads=4` loop. Each step is a small, provable diff.

Specified 14.10.2026 (execution deferred to a quiet box —
repinning forces a full rebuild + retest): pin
`channel = "1.99.0"` (the toolchain this tree is proven green
on) in `rust-toolchain.toml` AND pin CI (`ci.yml` fmt/clippy
jobs + `milo-ci.yml`: `dtolnay/rust-toolchain@stable` →
`@1.99.0`) so local and CI can never drift apart again; then
one mechanical `cargo fmt --all` pass (touched files in the
14.10 session are already fmt-clean; only the ~15 pre-existing
files change); MSRV 1.75 job untouched — all session code uses
pre-1.75 features only (verified by review, proof via the
existing MSRV job). Warning triage continues per the same
hardened rules; test-target warnings inventoried in STATUS.md.

Update 14.10.2026 (autonomous cycle, PARTIALLY DONE — this
paragraph supersedes the "deferred" note above for the toolchain
half): `rust-toolchain.toml` is pinned to `1.99.0` with a comment
recording why (STATUS.md Paket 1). The CI action-ref half was
attempted and REVERTED in the same cycle: `@1.99.0` is not a tag
on the `dtolnay/rust-toolchain` action repo and would break CI
checkout — the action reads `rust-toolchain.toml`, so the file pin
already governs local + CI. Lib warnings 174 → 30 via systematic
triage (dead imports/quals/muts/casts/scaffolding; remainder are
API-shape product decisions, STATUS.md §6). The mechanical
`cargo fmt --all` pass over the ~15 pre-existing files is still
open (deliberately deferred: it rewrites untouched files and needs
a full re-verify).

**R4 — Full verification (proof).** Fill `docs/verification/`
with one complete `run-full-verification` pass (bounded threads),
fix what fails (max 3 iterations per defect per AGENTS.md, then
document-and-route-around), and only then promote
IMPLEMENTED → PROVEN in STATUS.md.

**R5 — Release posture (decision).** Either provision updater
signing keys + endpoints + staged rollout, or explicitly disable
the updater. The current state (wired but keyless, fail-closed)
is honest but not shippable — and "not shippable" must stay
written down until it changes.

Specified 15.10.2026 (execution deferred — target lock held;
state verified by grep+read this session): current posture is a
SCHWEBEZUSTAND, not just "keyless": `tauri.conf.json` has NO
`plugins.updater` section (no endpoints, no pubkey) and
`createUpdaterArtifacts: false`, so `check()` always errors —
BUT the frontend holds the FULL updater permission set
(`capabilities/default.json`: `updater:default` = allow-check +
allow-download + allow-install + allow-download-and-install)
and both commands are registered (`check_for_update`,
`install_update`, `main.rs:2229/2245`, plugin builder `:3452`).
If endpoints land one day without signing, the pipe is already
open. DECISION (recommended): explicit disable (B) — remove
`UpdaterExt` import (`:37`), both commands, the plugin builder,
the invoke-handler entries (`:3511`), narrow the capability
(no `updater:*`), drop `tauri-plugin-updater` from
`src-tauri/Cargo.toml` (`:16`), and document "no auto-update —
download releases manually" in README/STATUS. Re-enabling (A)
then requires keys + endpoints + staged rollout + rollback
proof, not a config accident. Proof for (B): desktop check
green + repo-wide grep for `updater` returns only docs/STATUS
mentions + explicit user note that auto-update does not exist.

> Update 16.10.2026 (verified by repo-wide grep, no build/test):
> option (B) is DONE in the tree — `tauri-plugin-updater` is absent
> from `src-tauri/Cargo.toml`, zero `updater|UpdaterExt|
> check_for_update|install_update` matches in `main.rs`, and
> `capabilities/default.json` carries no `updater:*` permission
> (only core/window/opener/dialog/process). The 15.10 description
> above (full permission set + registered commands) no longer
> applies; no code change was needed in this pass. Remaining R5
> posture: updater visibly disabled + fail-closed (banner
> force-hidden, install button states manual-update truth) —
> shippable only after keys + endpoints + staged rollout + rollback
> proof, which do not exist.

**R6 — Beyond.** Cloud subagents, persistent memory, enterprise
controls (Masterplan phases 2–11) — only after R1–R5 are green.
Building cloud scale on an unverified, drifting model path would
be the most expensive way to go backwards.

## 4. What "market leader" means here

Not "better at everything". The defensible, checkable target:

> Milo is the only coding agent in the comparison that runs the
> full loop hermetically, fail-closed, with a sealed evidence
> chain — and its comparison numbers are reproducible by a third
> party from artifacts in this repo.

That claim is earned by R1–R4. Everything else is future work,
listed above, not promised.

## 5. Iteration-2 input (market inventory 14.10.2026 — facts only, zero results)

Sources: public comparisons (StackSpend 02/2026, Omniscient 03/2026,
PulseMark 03/2026, HouseofMVPs 04/2026, AIToolsRecap 06/2026,
NexusAI 06/2026, SkyHoora 09/2026). All numbers below are THEIR
claims, not ours, not verified here. Nothing in this section is a
Milo result.

| Dimension (2026) | What leaders ship | Milo state (in-tree proof) |
|---|---|---|
| Surfaces, one engine | Codex/Claude Code: CLI + IDE ext + desktop + web + mobile share one engine, one config | CLI + Tauri desktop share `milo-core` (README); no web/mobile surface; CI-composable stdout/stderr discipline exists |
| Long autonomous runs | Claude Code: 12h+ sessions; Codex: headless queue-and-go | Supervisor + budgets + parallel agents exist; no long-horizon proof run |
| Review queue | Codex: parallel agents → inline diffs → accept/modify/discard | Completion gate + evidence + approvals exist; no review-queue UX |
| Codified workflows | Codex Skills, CLAUDE.md, Cursor hooks/skills | `hooks.rs`, `agent_md` exist; no skills library, no persistent project-memory story proven |
| Scheduled automation | Cursor Automations, Codex Automations (slack/linear/github triggers) | None |
| Background/cloud agents | All four: cloud + worktree-parallel runs | Local only; MicroVM paths exist, no KVM proof |
| Model flexibility | Cursor routes multi-provider per task | Fabric multi-provider implemented, live-key proof missing (R1) |
| Cost control | Usage billing per task everywhere | Cost-per-accepted-patch ledger implemented, no spend-vs-leader data |
| Sandboxing | Codex: project-folder sandbox + approval-gated network | 3-level isolation + fail-closed tickets (strongest ON PAPER, unaudited — §7 cold finding stands) |
| Evaluation | Marketing benchmarks; open harnesses (Terminal-Bench 2.0, SWE-bench) are MODEL benchmarks, not agent-system duels | Own harness wired (`milo bench`/`bench-real`), no baseline run (env-blocked) |

Implications for Iteration 2 (ordered, each needs its own proof):

1. **I1 — Own baselines first.** Run the in-tree corpus
   (`bench-real --limit N` once Ollama/keys exist) AND a pinned
   public harness version (Terminal-Bench, version-pinned,
   disclosed). Leaderboard numbers may be cited ONLY with pinned
   harness version + methodology caveats — never as a duel won.
2. **I2 — Skills + scheduled runs.** Codified workflow bundles
   (Codex-Skills-shaped, local-first) before cloud scale.
3. **I3 — Review queue.** Evidence-backed accept/modify/discard
   over multi-workstream runs (needs worktrees — exists).
4. **I4 — External audit.** The sandbox story stays a claim until
   a third party attacks it. No code change earns this.
5. **Never:** model-superiority language, invented integrations,
   benchmark-gaming (hidden sets stay sealed), "production ready"
   before §8 gates (v4 roadmap).

## 6. Iteration-3 input (market inventory 15.10.2026 — facts only, zero results)

Sources: Omniscient 03/2026, ClaudeCodeGuides 04/2026, Tembo
04/2026, Nimbalyst 04/2026 (upd. 05/2026), AIToolsRecap 06/2026,
SkyHoora 09/2026. All numbers below are THEIR claims, not ours,
not verified here. Nothing in this section is a Milo result.

Deltas since Iteration-2 (14.10.2026):

* **Windsurf → Devin Desktop** (Cognition, 02.06.2026, OTA-update):
  same IDE, new primary surface is an Agent Command Center
  (Spaces, Kanban-task-view, local+cloud agents). The
  Iteration-2 table row naming "Windsurf" now means Devin Desktop.
* **Review queue is the consensus ceiling.** Codex (command
  center: worktree agents → inline diffs → accept/modify/discard),
  Cursor 3 Agents Window, Devin Desktop Kanban, Vibe Kanban,
  Conductor, Nimbalyst all converge on: parallel worktree sessions
  + batched review. Nimbalyst 04/2026: practical sweet spot is
  2–4 parallel agents; more only helps with a good review and
  coordination layer. Milo delta: I3 queue core is now wired
  (15.10.2026: `review.rs` + `milo review` + `/reviews`) as
  DECISION records — Codex/Cursor EXECUTE accept (merge) inside
  the queue; Milo deliberately does not yet (tickets + operator).
  That execution gap is now the named next I3 slice, not the
  queue itself.
* **Codified workflows row is half-closed.** Codex Skills +
  Automations (results land in the review queue, OpenAI-internal
  usage stated), Claude Code skills/subagents/hooks, Cursor
  skills/hooks + Automations (Slack/Linear/GitHub/PagerDuty
  triggers, 03/2026), Bugbot autofix (35%-merged claim, 02/2026).
  Milo delta: `skills.rs` registry + 3 shipped packs + CLI exist
  (14.10.2026); scheduled/triggered runs do NOT (no scheduler,
  no Automations-equivalent). Next I2 slice is the scheduler,
  not the format.
* **Long-horizon proof bar raised.** Claude Code: 12h+ sessions,
  Agent Teams experimental (16 sub-agents/100k-line-C demo
  claimed), Auto Mode default for new sessions (08/2026);
  adoption claims (Black Duck 06/2026: 63% enterprise). Milo has
  supervisor + budgets + parallel agents and NO long-horizon
  proof run — unchanged, still the I1 companion (a timed,
  evidence-sealed long run belongs in the baseline, not in prose).
* **Throughput claims sharpened.** SWE-1.6 at 950 tok/s (fast
  tier), Spark variant 1000+ tok/s claimed (SafeClaw 02/2026).
  Milo has zero latency numbers — R2 baseline must record
  p50/p95/p99 + cost/accepted-patch from day one, or the first
  comparison ships without the dimension leaders compete on.
* **MCP breadth is a moat claim.** Claude Code 3.000+ MCP servers
  claimed; Cursor MCP marketplace (Atlassian/Datadog/GitLab…).
  Milo (per Read 15.10., `mcp.rs`): generic MCP CLIENT
  (child-process + JSON-RPC over stdio, `tools/list` +
  `tools/call`, qualified names `mcp__server__tool`,
  operator-configured `{"servers":{…}}` config with
  `MAX_SERVERS` cap) — speaks the protocol generically, ships
  ZERO bundled servers (the only `npx` reference is a test
  fixture). Honest statement: protocol support yes, ecosystem
  breadth no; connected count is deployment-side and unmeasured
  here. Do not cite MCP as parity.

Implications for Iteration 3 (ordered, each needs its own proof):

1. **I3-execution slice.** Ticket-backed accept/modify/discard
   execution behind the existing queue (merge = authorized git
   flow, discard = worktree removal, both ticketed + evidenced).
   The queue records; this slice acts — without becoming a
   fiction button.

   Specified 15.10.2026 (execution deferred — target lock held
   by user suites; all APIs below verified present by grep this
   session, resolution rule + merge path at impl time with
   proof): new `milo_core::review_exec` (or `review.rs` section):
   `execute_decision(queue_path, id, ticket_ctx) -> Result<()>` —
   loads queue (fail-closed), requires item Pending ELSE decide
   first (never execute an undecided stream), then: Accept =
   merge review branch into the repo's current branch via the
   ticketed git path (`GitRepo::checkout_branch` +
   `GitRepo::commit` exist in `git.rs`; a fast-forward/merge
   itself has NO `GitRepo::merge` today — either add one with
   tests or route through ticketed `run_command git merge
   --no-ff`, decided at impl, no silent shell-outs); Discard =
   `WorktreeManager::remove(id, force=false)` (exists,
   `worktree.rs:842`) after resolving review→worktree (rule
   open: store manager id at `submit` vs branch lookup — decided
   at impl); Modify = requeue (new Pending item linked to the
   old id, old item stays terminal — history preserved, never
   rewritten). Every execution appends an evidence ref
   (merge commit hash / removal record) to the item and re-saves
   atomically. CLI: `milo review --execute <id>` (requires
   consent flag, honors `--dry-run`); desktop stays read-only
   until the ticketed path has suite proof. Tests: accept merges
   fixture branch (hash evidenced), discard removes worktree,
   double-execute fails, undecided-execute fails.

   IMPLEMENTED + PROVEN 15.10.2026 (STATUS.md I3-Slice):
   `GitRepo::merge_no_ff` (in-process, --no-ff) +
   `milo_core::review_exec::execute_decision` + CLI-Arm mit
   `--yes`-Pflicht; 6 + 8 + 14 Modultests grün, CLI 5+57+18
   grün, Live-Smoke auf Temp-Repo (Merge + Double-Refusal +
   Consent-Refusal). Desktop-`/execute` ist damit entblockt,
   aber bewusst noch read-only (eigener Slice mit Consent-UI).
2. **I2-scheduler slice.** Local-first scheduled/triggered runs
   (cron + webhook intake) feeding the review queue, mirroring
   the Automations shape minus the cloud.

   Specified 15.10.2026 (execution deferred — target lock held;
   verified by grep: NO scheduler/cron/interval code exists in
   `milo-core`, NO cron crate in `Cargo.lock`; periodic pattern
   exists as `SreEngine::tick`, `production_sre.rs:1672`): new
   `milo_core::scheduler` module — `Schedule { id, cron_5field,
   task_ref, workspace, enabled }` with validated 5-field
   matcher (minimal, no new dep: ~60 lines + boundary table —
   `cron`-crate alternative only via `deny.toml` audit at impl,
   not silently), `Scheduler::load/save` reusing the atomic-JSON
   pattern proven by `review.rs` (1 MiB cap, fail-closed).
   MVP scope = TIME triggers only; webhook/slack intake is an
   explicit follow-up (needs network surface + auth — no
   fiction). Due schedules submit run-records into
   `ReviewQueue::submit` (branch = schedule id, evidence =
   schedule fingerprint); task execution itself reuses the
   existing agent paths behind consent (exact wiring at impl).
   CLI: `milo sched list/add/remove/run-once` (`run-once` =
   immediate evaluation, offline-testable, no waiting).
   Tests: matcher boundaries, round-trip, disabled-never-due,
   run-once-feeds-queue.

   IMPLEMENTED + PROVEN 15.10.2026 (STATUS.md I2-Slice):
   `milo_core::scheduler` (eigener 5-Feld-Matcher, keine neue
   Dep) + `milo sched list/add/remove/run-once`; 12 Modultests
   grün, CLI 5+58+18 grün, Live-Smoke auf Temp-Dir. Webhook-
   Intake bleibt eigene Folgearbeit.
3. **I1-long-run slice.** A bounded, evidence-sealed long-horizon
   run (hours, recorded, with failures) as part of the baseline —
   the only honest answer to the 12h bar.

   Specified 15.10.2026 (execution deferred — target lock held;
   verified by read: `BenchConfig` HAS `task_timeout_secs`,
   `task_retries`, `capture_transcripts`, `clamped()` with hard
   caps (`bench_real_world.rs:801-854`), and `BenchReport` HAS
   cost + time-to-result + regression — but `BenchRealArgs`/
   `cmd_bench_real` (`cli/lib.rs:1198-1224`) expose NONE of them:
   tight defaults hardcoded, 180 s/task, 0 retries). Slice: add
   `--task-timeout-secs`, `--retries`, `--transcripts` flags to
   `BenchRealArgs` + `cmd_bench_real` (all routed through
   `.clamped()`, cost warning kept + extended: a long cloud run
   costs real money, stated on the function), plus
   `--suite-timeout-secs`. No new runner, no new report. The
   long run itself is OPERATIONAL (env-blocked: needs Ollama or
   one key, then `milo bench-real --limit 0 --task-timeout-secs
   3600 --transcripts` → report to `docs/verification/`), not a
   code marathon. Tests: flag parsing + clamp respected
   (retries > HARD refused), transcripts flag reaches the
   runner.

   IMPLEMENTED + PROVEN 15.10.2026 (STATUS.md I1-Slice):
   alle 4 Flags in `BenchRealArgs` + CLI + Mapping + Dry-Run,
   Defaults = alte enge Werte; geroutet durch `.clamped()`
   (Abweichung zum Rezept-Testsatz: clamp statt refusal —
   `.clamped()` kann per Design nicht fehlschlagen; Over-Limit
   wird begrenzt, nicht abgelehnt). CLI 5+59+18 grün.
4. **Unchanged:** I4 audit, R1-transport, R2-baseline, R5-updater
   decision. **Never (repeated):** superiority language without
   artifacts, invented integrations, benchmark-gaming,
   "production ready" before §8 gates.

## 7. Cold dimension matrix (v2 §35 — presence, not scores)

No numbers exist on either side that this repo verified, so
there are no scores here — only capability presence. Leader
cells = their public claims/docs (15.10.2026 inventory).
Milo cells = in-tree proof or OPEN. A dimension is Milo-green
only with a recorded baseline; until then every Milo cell
below reads "mechanism present, unmeasured" or OPEN.

| # | Dimension (v2 §35) | Leaders (public) | Milo (in-tree) |
|---|---|---|---|
| 1 | Verified tasks/hour | Cloud agents, parallel runs (all four) | Harness wired, NO baseline → OPEN |
| 2 | Regressions/accepted patch | Bugbot autofix-rate claim (Cursor) | Ledger + regression suite present, NO rate → OPEN |
| 3 | Human interventions @ safety | Approval systems, Auto Mode (Claude) | Tickets + approvals + ledger-gate (C15) present, NO rate → OPEN |
| 4 | Token/cost per result | Token-efficiency claims (Codex CLI 2–3x) | Cost ledger + BenchReport cost present, NO number → OPEN |
| 5 | Recovery speed | Durable agents, crash recovery (Cursor/Codex) | Checkpoints + replan + warm pool present, NO measurement → OPEN |
| 6 | Injection/sandbox resistance | Sandboxes + permission systems (all) | Escape + injection suites GREEN (proven); real-VM proof OPEN |
| 7 | Long tasks (hours) | 12h+ sessions (Claude), headless (Codex) | Budgets + long-horizon category present, NO run → OPEN |
| 8 | Browser/UI verification | Computer use, visual loops (Cursor/Codex) | Primitives PARTIAL, no acceptance loop → OPEN |
| 9 | Reproducibility | Durable runs, replay (several) | Lockfile + fingerprints + trajectory replay present, full-run proof OPEN |
| 10 | Enterprise control | RBAC/SSO/audit (all, enterprise tiers) | RBAC types + audit + kill-switch PARTIAL, SSO/residency OPEN |

Reading: 1/10 dimensions has a green Milo mechanism
(security suites); 0/10 has a Milo measurement. The entire
delta to "über Major-Level" is measurement + the Epic gaps
behind it. This table updates only from `docs/verification/`
artifacts.

## 8. Investor readiness (V5, 15.10.2026 — no hype, truth hierarchy)

> IMPLEMENTED = code exists. INTEGRATED = wired into the canonical path.
> VERIFIED = recorded proof in `docs/verification/`. UNVERIFIED = changed
> without fresh proof. FAILED = concrete failed proof exists. INCOMPLETE =
> necessary step or evidence missing. No 20 Mio. € claim follows from code.

| Area | State | Evidence / gap |
|---|---|---|
| Canonical mission → gate → tickets → executor | IMPLEMENTED + INTEGRATED | `mission/mission_gate/execution_ticket/authorized_executor`; V5 `review_api_contract`, `GateStage`, CLI provider-delegation |
| State machine + rollback edges | IMPLEMENTED + INTEGRATED | `task_state::is_valid_transition`; V5 `is_rollback_allowed`; runtime proof external |
| DeepSeek Flash v4 primary, no silent fallback | IMPLEMENTED + INTEGRATED | `model_fabric::DEFAULT_MODEL_ID`, `single_candidate`, drift warns; live-key call OPEN |
| Patch/worktree/checkpoint/rollback | IMPLEMENTED + INTEGRATED | `edit/safe_join`, `checkpoint::RollbackPlan`, `worktree`; external side-effect compensation documented |
| Tool-forge (DB/IaC/evidence-docs) | IMPLEMENTED + INTEGRATED | `MigrationPlanReport` + `milo migration` (isolated temp-DB, CHECK green), `IacReport::provenance` + `milo iac`, `render_markdown` + `milo docs --evidence`; cloud validation OPEN |
| Security gates (policy/budget/network/secret/sandbox/audit) | IMPLEMENTED + INTEGRATED | Gate order + `GateStage`, trust levels, redaction, strict CSP, updater disabled; external audit OPEN |
| Desktop workbench (Mission Control) | IMPLEMENTED + INTEGRATED | Sidebar IA, tokens dark/light, palette from registry, honest STALE/UNVERIFIED, bounded lists; WebView click-proof OPEN |
| Deployment/SRE/recovery | IMPLEMENTED (partial) | `PreflightReport`, environments distinct, INTERRUPTED/RECOVERY_REQUIRED; staged rollout/monitoring INCOMPLETE |
| Eval lab + baselines | IMPLEMENTED (harness only) | `EvalManifest`, `EVAL_HARNESS_VERSION=1`, sealed hidden sets; zero runs → zero scores, zero leaderboards |
| Demos | PLAN | `docs/DEMO_PLAN.md` (reproducible, offline); no run recorded |

Product position: autonomous engineering lifecycle with evidence and
controlled execution — not a better chat. Financing is a goal, never a
valuation derived from this tree.

> Update 16.10.2026 (no builds/tests run — static pass only, all
> UNVERIFIED): provider defaults single-sourced (desktop/CLI share
> core/fabric consts; bench baselines spanning the change are
> incomparable until re-recorded); desktop isolation claim
> de-fictioned (no OS sandbox applied there); `deny.toml`
> duplicate `[graph]` merged (was unparsable); new INCOMPLETE
> items — in-workspace symlinks on direct file IO (patch path
> covered), pre-send secret screening unwired, dormant top-level
> `model_*` governance cluster beside wired fabric transport
> (R1 scope larger than stated), desktop without OS sandbox,
> desktop master password not zeroized, no desktop tests.
> Nothing above changes a matrix cell except by adding these
> gaps to the "gap" column on next edit.

> Update 16.10.2026 (16-10 slices; proofs in STATUS.md):
> Tool-forge row evidence extended (`milo migration`, `milo docs
> --evidence` — both CHECK+TEST green, reports on disk).
> Symlink gap narrowed: desktop direct-IO half now guarded
> (exported `ensure_no_symlink_ancestor` + 9 IPC/walker/PTY sites,
> CHECK green; checkpoint module tests re-running after LNK1120
> cache-clean). Patch path was already covered. Remaining from
> that line: pre-send secret screening, `model_*` cluster, OS
> sandbox / password zeroization / desktop tests — untouched,
> still OPEN. No score, no leaderboard, no valuation claim.

---

## Nachtrag 17.10.2026 — woher die Zahlen im Benchmark-Tab kommen

Der Benchmark-Tab der Desktop-Oberflaeche erfindet nichts. Er liest
ausschliesslich Belege, die auf der Platte liegen. Damit das im Code
nachpruefbar bleibt, ist der Weg hier festgeschrieben.

### Was der Tab anzeigt

| Anzeige | Quelle | Aussage |
|---|---|---|
| Aufgabensatz | `benchmarks::standard_suite()` | Was geprueft wird |
| Coding / Reasoning / Security | Registry-Deskriptor | **Prior**, also Annahme, ausdruecklich keine Messung |
| Aufgabenquote | `BenchReport::load(...)` | Gemessen, mit Zeitstempel |
| Wettbewerber | `BENCH_COMPETITORS` | `competitors_measured: false` — nie eine Zahl |

Ein Modell ohne Bericht erscheint als **„nicht gemessen“**. Es wird
nie `0` gerendert und nie aus dem Prior eine Messung gemacht. Der
Unterschied zwischen Prior und Messung steht in jedem Detail-Block
ausgeschrieben.

### Wo Berichte liegen muessen

```
<workspace>/.milo/bench/<model-id>.json   eigener Bericht je Modell
<workspace>/.milo/bench_last.json         letzter Lauf (milo bench)
```

Beide werden ueber `BenchReport::load` gelesen, also ueber denselben
Parser, der sie geschrieben hat. Ein kaputter Bericht wird uebersprungen
und nicht geraten.

### Wie man einen Bericht erzeugt

```
milo bench --provider local  --workspace <repo>
milo bench --provider turbo  --workspace <repo>
cp <repo>/.milo/bench_last.json <repo>/.milo/bench/<modell>.json
```

Ohne diesen Lauf bleibt die Spalte „nicht gemessen“. Das ist Absicht:
die P9-Regel lautet, dass Ergebnisse erst nach echter Durchfuehrung
kommuniziert werden. Ein Leaderboard aus Marketingzahlen waere keine
Due Diligence, sondern eine Behauptung.

### Was weiterhin fehlt

Ein *fairer Wettbewerbsvergleich* ist weiterhin offen, weil er
Werkzeuge braucht, die es im Repo nicht gibt: ein identischer
Prompt-Harness pro Konkurrent, ein gebuchtes Kostenbudget je Seite und
ein Grading, das keinen der Beteiligten kennt. Solange das fehlt, zeigt
der Tab Wettbewerber-Spalten ohne Zahl — das ist die ehrliche Form des
Vergleichs, nicht die bequemere.
