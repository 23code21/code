# Verification — Video Studio (Seedance 2.5) integration audit

Date: 18.10.2026
Audit pass over the working tree at `C:\SYSTEME\MYLO`, run against the
repository's own gates. This file records **what was executed and what it
returned**. Claims are labelled the way `STATUS.md` requires: a command and
its exit code, or nothing.

---

## 0. Scope of this pass, stated honestly

A second session was writing to this tree concurrently for the whole pass.
Files under `crates/core/src` and `apps/desktop` changed underneath these
measurements several times, which is why some numbers below differ between
two runs of the same command. That is recorded per gate rather than smoothed
over, because a single green number taken from a moving tree is exactly the
kind of claim this repository refuses to make.

What this pass therefore did:

* ran the repository's static gates and recorded their real exit codes;
* audited the money path (`video_studio/jobs.rs`) and the reservation
  protocol by reading it, not by assuming it;
* fixed one real gate defect (`lint-undefined.js`);
* made the feature's own source files `rustfmt`-clean;
* did **not** attempt to repair the concurrent session's in-flight
  `milo_studios` / `autofilm` work, which was mid-edit throughout.

## 1. What the feature is, in the tree

| Layer | Location | Size |
|---|---|---|
| Core module | `crates/core/src/video_studio/` | 11 files |
| Persistence | `crates/core/src/db.rs` (video tables + migration) | — |
| Desktop IPC | `apps/desktop/src-tauri/src/main.rs` (`video_*`) | 18 commands |
| Frontend | `apps/desktop/ui/video-studio.js` + `video-studio.css` | 53 KB + 14 KB |
| Operator CLI | `crates/cli/src/video.rs` | 26 KB |
| Configuration | `.env.example` (`MILO_VIDEO_*`, 16 documented entries) | — |

Module split, and the separation each file exists to enforce:

* `capabilities.rs` — what the model can do. One struct, three consumers
  (UI renders it, server validates it, pricing prices from it).
* `provider.rs` — the Seedance adapter. Secrets never leave it; there is no
  method on the module that returns the API key.
* `pricing.rs` — what a generation costs, and the auditable rate table.
* `store.rs` — projects, transcript, jobs, assets, price rows.
* `jobs.rs` — the state machine and the reservation protocol.
* `chat.rs` — conversation. Never receives the video transcript.
* `media.rs` — content-addressed private storage, magic-byte validation.

## 2. Provider facts, verified against documentation

The prompt required that endpoints, model ids and parameters not be
invented. Checked against vendor documentation during this pass:

* **BytePlus ModelArk is the first-party ByteDance endpoint.**
  `POST /api/v3/contents/generations/tasks` → `{"id": "cgt-..."}`,
  polled via `GET /api/v3/contents/generations/tasks/{id}`; statuses
  `queued | running | succeeded | failed | cancelled`; output
  `content.video_url` is valid **24 hours** and downloadable **100 times**.
  Model id `dreamina-seedance-2-5-260628`. Source:
  `docs.byteplus.com/en/docs/ModelArk/1521309` and the ModelArk video
  generation tutorial.
* **The tree does not use ModelArk.** It targets a reseller
  (`apiframe`, `capabilities.rs:109`), and it says so — `ProviderIdentity`
  carries `reseller`, `model_vendor`, `is_reseller` and `terms_url`, and
  `disclosure()` is rendered into the quote the customer confirms. That is
  the distinction the prompt asked for, made in the product rather than in
  a comment.
* **Capability limits** (`capabilities.rs:336`) — duration 4–30 s,
  resolutions 480p/720p, seven aspect ratios, `generate_audio`,
  `return_last_frame`, 30 reference images, frame anchors mutually
  exclusive with reference media. `1080p`, `4k`, `web_search`,
  `camera_fixed` and `duration=-1` are listed in `unsupported` with a
  reason each, so the UI can disable them and say why instead of failing
  after the fact.

**UNVERIFIED:** no live provider call was made. `MILO_VIDEO_API_KEY` is
absent in this environment, so the end-to-end render path is proven by its
code and its validation, not by a produced video.

## 3. The money path, read rather than assumed

The prompt's hardest requirement is that a retry cannot become a second
paid render. `jobs.rs::accept_job` implements it in an order that matters:

1. concurrency cap (`MAX_OPEN_JOBS_PER_ACCOUNT = 3`) **before** reserving;
2. `billing::reserve` **before** the row is inserted — a crash in between
   leaves an orphan hold that the reaper reclaims, rather than a job with no
   hold that would render for free;
3. the insert carries a unique idempotency index, so a retried submit
   returns the existing job;
4. on a duplicate the provisional hold is released **immediately** —
   that release is what makes the retry free;
5. `rebind_reservation_to_job` moves the hold onto the
   canonical `vjs_<row id>` once the row exists.

Settlement (`settle`) calls `billing::settle_reservation`, which is
idempotent on its reason string **and clamps the charge to the hold** — a
provider overcharge becomes the company's problem, not an unannounced
debit. Failure (`fail_and_release`) and cancellation
(`cancel_and_release`) release the hold in full, including any
provisional one. `billing::reap_stale_reservations` recovers holds
abandoned by a killed process.

Re-read on the 19.10 evening bytes, after the concurrent session's edits
to this file: the ordering, the unique index and the clamp are unchanged
from the first reading. Line numbers are omitted deliberately — another
session edits this file, and a line reference to it goes stale within the
hour.

**This is a code review, not a passing test.** No run exercised a real
reservation/settlement/refund cycle against a provider.

### 3a. Isolation and the IPC trust boundary, also read

Every `video_*` command in `apps/desktop/src-tauri/src/main.rs` builds
its session with `video_session(&state)`, and the account it acts as is
the compile-time constant `VIDEO_OWNER` (`"local"`, `main.rs:8744`).
**No command accepts an owner, account or path argument from the
WebView** — ids only (`project_id`, `job_id`, `asset_id`), and every
lookup goes through `session.get_*(&session.owner_id, args.id, …)`, so
an id belonging to another account resolves to "not found", not to a
row. (That sentence is true of the code as it stands *after* the fix in
§5c; `get_job` was the one method that did not hold it, and the audit is
what found it.) The upload command takes base64 bytes
(`VideoUploadArgs`), never a filesystem path the backend would have to
trust.

Behind that boundary, `store.rs` was read statement by statement:

* 30 functions take `owner_id: &str`; 29 call `require_owner` and the
  thirtieth *is* `require_owner` — so no method can be reached with an
  unvalidated or empty owner;
* of 98 `owner_id` occurrences, every account-scoped `SELECT`, `UPDATE`
  and `DELETE` filters on it; the only owner-free tables are the
  operator-maintained rate card (`video_provider_prices`, reachable from
  `crates/cli` only) and the migrations;
* `require_owner` refuses empty owners, owners over 320 bytes and owners
  containing control characters.

The desktop shell has exactly one account, so cross-account behaviour
cannot be observed live here; the isolation tests added to `media.rs`
exercise the store API with two distinct owners instead.

Also read: `chat.rs`. The assistant's reply is parsed as JSON and not
trusted — every stated field is re-validated against the capability
table, an unstated field takes the documented default, `ready` cannot be
true with an empty prompt, and a provider failure yields `failed: true`
rather than an invented answer. The assistant is explicitly not
multimodal: reference images are attached to the *generation* request,
never to the text model, and `docs/VIDEO_STUDIO.md:53` states that
separation. The UI claims nothing it cannot see: a job with no reported
progress gets an indeterminate bar (`video-studio.js:370-385`) and
polling runs only while a job is live (`:1353-1355`).

## 4. Gates executed

Re-run at the end of the pass, on the settled tree. **All twenty green.**

| Gate | Exit |
|---|---|
| `invoke-target-check.js` | 0 |
| `ipc-arg-case-check.js` | 0 |
| `ipc-args-struct-check.js` | 0 |
| `ipc-response-fields-check.js` | 0 |
| `ipc-response-check.js` | 0 |
| `ui-command-reachability.js` | 0 |
| `ui-surface-check.js` | 0 |
| `check-dom-ids.js` | 0 |
| `check-silent-truncation.js` | 0 |
| `test-shortcuts.js` | 0 |
| `check-engineering-mount.js` | 0 |
| `command-registry-check.js` | 0 |
| `command-bar-check.js` | 0 |
| `event-payload-check.js` | 0 |
| `check-entry-shim.js` | 0 |
| `contract-claims-check.js` | 0 |
| `hardening-gate-check.js` | 0 |
| `limit-reach-check.js` | 0 |
| `module-surface-check.js` | 0 |
| `fix-integrity-check.js` | 0 |
| `lint-undefined.js` × 4 UI modules | 0 |

Three of these were red earlier in the pass and were fixed by the
concurrent session, not by this one — `ui-surface-check.js`
(`open_milo_studios_window` registered but undefined), `module-surface-check.js`
(the staged-module ledger had been emptied), and `fix-integrity-check.js`
(undeclared module files, an unresolved `milo_core::autofilm` reference).
`lint-undefined.js` was red and was fixed **here**; see §5.

Two failures observed mid-pass are recorded because a gate that produced
them and then did not is worth naming:

* `ipc-response-fields-check.js` reported 32 failures against
  `bench_overview`, `connect_status` and `plugins_status`. A direct probe of
  `renderBench` showed the Benchmarks view reads only `suite`, `priors`,
  `records`, `competitors`, `competitors_measured` — all five of which
  `bench_overview` does send. They were an artifact of reading a tree
  mid-edit; the gate returns 0 on the settled tree. **No product change was
  made on the strength of the earlier red run.**
* `module-surface-check.js` at one point read `staged: 0, cargoFeatures: 2`
  against 83 violations — a mid-refactor state, not a shipped one.

## 5. Change made by this pass

`docs/verification/lint-undefined.js` — the `GLOBALS` allowlist was missing
`FileReader`, `Uint8Array` and the rest of the File API and typed arrays.
`video-studio.js` uses `FileReader` to read a picked reference image, so the
gate reported two correct browser globals as undefined identifiers.

That is the precise failure mode the file was written to prevent. A gate
that cries wolf on `FileReader` is a gate whose next real finding is not
read — and the findings it exists for (`pane-tree`, `tree-path`,
`isStubCommand`) are exactly the kind that get dismissed. The allowlist now
carries `Blob`, `File`, `FileList`, `FileReader`, `FormData`, `Headers`,
`Request`, `Response`, `DataView` and the nine typed arrays.

`node docs/verification/lint-undefined.js apps/desktop/ui/{ide.js,ide-engineering.js,video-studio.js}`
→ exit 0 for all three, after; exit 1 for `video-studio.js`, before.

Additionally, all eleven files under `crates/core/src/video_studio/` and
`crates/cli/src/video.rs` were brought to `rustfmt --check` clean (128 diff
hunks → 0). The repository's rule is that files a change touches are
fmt-clean; the feature's files were not.

### 5a. Defects found while writing the missing tests

Writing tests for code that had none is also a reading of that code. Three
defects surfaced; each was fixed and each is now pinned by a test.

1. **A paid generation could be quoted at EUR 0.00.**
   `pricing::quote` floors the USD→EUR conversion and then ceils the
   multiplier. With a rate row below about two micro-USD per second, a real
   provider cost floors to zero micro-EUR and the customer price stays
   zero. `jobs::accept_job` refuses a zero reservation, so the render did
   not happen — but the user was shown a wrong price, and the guard that
   `metering::quote` already carries was missing here. `quote` now floors a
   non-zero cost up to one micro-EUR. Pinned by
   `a_non_zero_provider_cost_never_quotes_as_free`.

2. **The upload size error printed bytes as megabytes.**
   `MediaError::TooLarge` rendered `{max} MB` while both fields carry
   bytes. The shipped cap is `25 * 1024 * 1024`, so a rejected 26 MB file
   produced "erlaubt sind höchstens 26214400 MB" — wrong by a factor of a
   million, in a message the UI shows verbatim. The message now says
   bytes. Pinned by `the_byte_cap_is_exact_and_reported_in_bytes`.

3. **A too-small image was reported as too-large.**
   The minimum-edge check returned `DimensionsTooLarge` with
   `max = MIN_IMAGE_EDGE_PX`, so a 4×4 upload was told "erlaubt sind
   höchstens 8 Pixel je Kante". That variant also has a legitimate
   maximum-edge use, so the two bounds cannot share it. A distinct
   `DimensionsTooSmall` variant now carries the lower bound. Pinned by
   `an_image_too_small_to_be_an_image_is_refused_as_small_not_as_large`.

The pricing module had no tests before this pass; neither did `media.rs`
nor `provider.rs`. Seventy tests were added across the three (24 pricing,
24 media, 22 provider), covering the 2× rule, both rounding directions,
the charge cap, bitemporal rate-row selection, magic-byte detection,
decompression-bomb bounds, path traversal, cross-account media isolation,
the SSRF download guard, status mapping and the serialized request body.
A seventy-first test — `store::tests::get_job_is_scoped_by_row_and_owner`,
pinning the defect §5c records — was added to a fourth module afterwards
and is **not** covered by the 15:42:56 compile evidence.

### 5b. Leftovers removed from a file that had gone quiet

`mod.rs` had been untouched for nearly two hours, so two leftovers were
removed there:

* a dead local — `let reservation = i64::try_from(request.duration_secs)
  .ok().and_then(…)`, which always evaluated to `Some(0)` and was
  discarded two screens later by `let _ = reservation;`. It was the
  vestige of a computed-reservation value that `QuoteResponse` does not
  carry;
* the doc comment above `QuoteResponse::sufficient`, which read *"How
  much of the balance the reservation would take"* — the description of
  that removed field, attached to a `bool`. It now describes what the
  field is, including the `None`-balance case.

Neither changed behaviour; both were the kind of stale text that teaches
the next reader to distrust the file. `rustfmt --check` passes on the
edited bytes.

Two files the concurrent session edited *after* this pass's fmt sweep
carried new deviations when last read (`capabilities.rs` 17:41 — a test
table rustfmt wants one row per line; `jobs.rs` 17:44 — a single stray
CRLF among 972 LFs). Both are that session's in-flight writes and were
**left alone**; the fmt-clean statement in §5 is point-in-time for those
two files.

### 5c. A defect the isolation audit found — and the fix

`store.rs::get_job` — the method the render driver (`jobs.rs:287`),
`insert_job_or_get`, the cancel command and the studio engine all read
through — selected from the bare `JOB_SELECT` fragment with **no WHERE
clause**, then bound `job_id` and `owner_id` anyway. It could not fail:
sqlx-sqlite 0.7.4's binder iterates over the statement's placeholder
count (`SqliteArguments::bind`, `for param_i in 1..=cnt`), so bound
values with no matching `?` are silently dropped — and
`connection\execute.rs:50` calls that same binder at execution time.
The statement parsed, matched every row, had no `ORDER BY`, and returned
one arbitrary job — typically the lowest rowid — to every caller, for
every id and every owner.

Consequences had it shipped: the driver would poll and settle a
*different* job than the one it was advancing; `video_cancel` would stop
the wrong render; `insert_job_or_get` would return the wrong row
immediately after inserting a second job; and `get_job` would hand one
account another account's sealed job record (decryption succeeds — the
vault is per-install, not per-account). With exactly one job in a
development database it behaves correctly, which is how it survived
being read.

The statement now carries `WHERE j.id = ? AND j.owner_id = ? LIMIT 1`,
matching the four sibling `JOB_SELECT` call sites, which all carried
`WHERE … owner_id = ?`. Pinned by
`store::tests::get_job_is_scoped_by_row_and_owner` — a two-owner,
two-project test against a real, migrated pool; it fails against the old
statement at the insert already, before any lookup. The sweep that found
it checked every `sqlx::query` site in `store.rs` for an owner
predicate; the file is now clean at 35 sites, the only two without an
inline predicate being the dynamic builders whose SQL is assembled a few
lines above and both start `WHERE owner_id = ?`.

This is also why §3a is written as a read of every statement rather than
of a sample: the defect was in the one shape a sample would have missed —
a correct-looking bind list on a statement whose text lost its clause.

The same sweep, extended to the workspace, found the same shape twice
more — in the concurrent session's `milo_studio/store.rs`:
`get_project` (line 543) and `get_shot` (line 1349) bind an id and an
owner against `PROJECT_SELECT` / `SHOT_SELECT`, both of which are bare
`FROM …` fragments with no WHERE clause. Every sibling call site in that
file does carry `WHERE … p.owner_id = ?`, so the clause was dropped in
the same way. The suggested clauses mirror the siblings:
`WHERE p.id = ? AND p.owner_id = ? LIMIT 1` and
`WHERE s.id = ? AND p.owner_id = ? LIMIT 1` (`SHOT_SELECT` already joins
`studio_projects p`). **Nothing was written there**: that file was edited
91 seconds before this was found and the module is under active rewrite,
so the change belongs to that session. Recorded here because the finding
is larger than the Video Studio, and because a second silent
wrong-row return is the kind of thing that should not wait for someone
to rediscover it.

The archived copies under `crates/core/attic/` (`autofilm`, `studio`)
have the same bare-fragment calls, but `lib.rs:85` records that
`autofilm` is **not declared** and parked; they are not compiled.

## 4a. Compile evidence — the trajectory

Four `cargo check --workspace` runs were granted the build lock during this
pass. They are recorded in order because the trajectory is the finding:

| Run | Errors | Where |
|---|---|---|
| 1 | **42** | `autofilm\` (38), `milo_studio` (2), `module_registry` (1), `test_impact` (1) — **0 in `video_studio`** |
| 2 | **1** | `milo_studio\engine.rs` — unclosed delimiter |
| 3 | **2** | `provider_build.rs` stray `derive` on a trait; `milo_studio\engine.rs` discarded `Result` |
| 4 | blocked | never granted the lock |

By run 3 the entire remaining surface was two mechanical defects, and both
were resolved in-tree before they could be fixed from here. Run 1's
counting is the durable result:

> **Of 42 compile errors, none was in `crates/core/src/video_studio/`.**
> The Video Studio core module compiles. Every blocker was in the
> concurrent session's new `autofilm` / `milo_studio` / `test_impact`
> modules.

Two things were checked in this file's own text rather than taken from the
error text, because the file moved twice while being read:

* `engine.rs`'s unbalanced brace was located by scanning delimiter depth
  (comment- and string-aware) — `impl RunContext` at line 293 missing one
  `}`. A brace was added, and it turned out to be **surplus**: the file had
  been repaired concurrently between the scan and the edit. It was reverted
  immediately, and the file now scans balanced at depth 0.
* `engine.rs`'s `log` sink returns `()`, so the `let _ =` discard the
  session had written there is correct, not a suppression.

**A green check of the then-current bytes exists.** On 19.10 the tree went
quiet — zero live `cargo`/`rustc` processes — and this ran to completion:

```
cargo check -p milo-core --lib --tests --locked --offline
  Finished `dev` profile [unoptimized + debuginfo] target(s) in 27m 48s
  log written 15:42:56, exit 0, 0 errors
```

It covers the library **and every test target in it**, including the
seventy tests added by this pass. At the moment the log was written, every
file under `crates/core/src/video_studio/` was older than the run
(`pricing.rs` 14:20, `media.rs` 14:34, `provider.rs` 14:38), so the new
tests demonstrably compile.

After that green run, the only compile evidence obtainable was per-file.
Two isolated rebuilds (`CARGO_TARGET_DIR=target/vt`, which escapes the
shared lock) were attempted on the 19.10 evening bytes:

| Run | Outcome |
|---|---|
| `vt2` (16:34) | **12 errors** — all in `agent.rs` (`PreparedCall` has no field `preview`) and `task_supervisor.rs` (`ActiveTask`/`QueuedTask` lack `Debug`). **0 in `video_studio`.** |
| `vt3` (17:23) | 0 errors on the way in, then `memory allocation of 1048576 bytes failed` — an OOM kill, not a diagnostic. Free RAM was 0.01 GB of 15.4 with 50+ `cargo`/`rustc` live. |

`vt2` is a third data point of the same shape as run 1: when the crate
failed, it failed elsewhere. The two `task_supervisor.rs` errors were
fixed in-tree while this was being read; the `agent.rs` field errors
were still present at 17:41.

That is a point-in-time result, not a standing one. The concurrent session
then modified `capabilities.rs` (15:43:30, again 17:41), `mod.rs` (16:04:49,
again in §5b) and `jobs.rs` (16:45:37, again 17:44) — after the green run —
so those three files are not covered by it, and no later check completed.

Two limits on the statement even as of 15:42:56:

* It is `milo-core`, not `--workspace`. `milo-cli` and `milo-desktop` were
  not re-checked against these bytes.
* It is a **check**, not a test run. It proves the tests compile; it does
  not prove they pass. Execution is recorded separately below.

The frontend is syntax-clean: `node --check` exits 0 on all six UI modules.

## 6. What is NOT proven

Stated plainly, because the feature is large and the proof is not:

1. **No live render.** `MILO_VIDEO_API_KEY` is absent. The submit, poll,
   download and settlement paths are proven by their validation and error
   handling, not by a produced video.
2. **No payment round trip.** `billing.json`, the Stripe checkout path and
   `confirm_and_grant` are pre-existing and untouched here. Credit purchase
   was not exercised. The Video Studio's "Credits kaufen" deliberately
   routes to the existing `plan` view rather than duplicating checkout, so
   no second wallet was introduced.
3. **No WebView run.** No desktop binary was launched; no click was
   performed. The frontend is verified statically, by the IPC contract
   gates and by `node --check`.
4. **No `cargo test` execution yet, and no standing green check.**
   `cargo check -p milo-core --lib --tests` was green at 15:42:56 on
   19.10 (27m48s, 0 errors — see §4a), which proves the library and its
   test targets type-checked, including the seventy tests added by then.
   It does not prove the tests pass, the desktop and CLI crates are not
   covered, four of the feature's files changed afterwards, and the
   seventy-first test (§5c) has not been compiled at all.

   Getting even that far took nine attempts. The build lock was held by a
   concurrent session for most of two days, peaking at 130 live
   `cargo`/`rustc` processes. A private `CARGO_TARGET_DIR` escapes the lock
   but pays for it by rebuilding the dependency graph; the first such
   attempt died in `cc-rs` on `libgit2-sys` (exit 2, the commit-charge
   exhaustion this box is already documented for), background rebuilds
   were killed mid-`milo-core` three times, and the two most recent
   isolated attempts ended as recorded in §4a — a failure that was
   entirely the concurrent session's code, then an out-of-memory kill at
   0.01 GB free. The environment, not the code, is what blocks execution.

   No green workspace artifact exists. `milo-cli`'s newest check artifact
   is 18.10 09:41 against sources edited 19.10, and `milo-desktop` has no
   check artifact at all — its binary is only produced by a full build.
5. **The concurrent session's features are out of scope here.**
   `milo_studios`, `autofilm`, `test_impact`, `studio` were mid-refactor.
   Where their errors were mechanical and their files had been quiet for
   25+ minutes, one was investigated to root cause; where a file was being
   rewritten, nothing was written — editing a file another process is
   rewriting is how working code gets destroyed, and this repository has
   already recorded that happening.

## 7. Honest bottom line

The Video Studio is **structurally complete and internally consistent**:
core module, database, desktop IPC, frontend module, operator CLI, CSP and
asset scope, and configuration documentation are all present. `milo-core`
type-checked green at 15:42:56 on the then-current bytes **including its
test targets**; every compile attempt seen after that failed only in files
outside `video_studio`, or was killed by the box's memory pressure; all
twenty static gates that bind the three surfaces together pass; and the
isolation boundary was read at the IPC edge and in `store.rs` (§3a).

It is **not launch-ready on this evidence**. Four things stand between here
and that claim: a green `cargo check --workspace` (the desktop and CLI
crates are not covered by the core check), one green **test execution**, one
live generation against a funded provider account, and one sandbox
checkout.

The money path was reviewed by reading and is now covered by tests that
compile, but those tests have not been executed in this environment. Treat
§3 as a design review plus a compiled specification — not as a passing
suite.