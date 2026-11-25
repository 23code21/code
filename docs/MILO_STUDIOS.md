# Milo Studios

The autonomous film-production workspace. One creative intent in, a coordinated
and reviewable film out.

This document is the architecture map and the integration record. It is the
companion to `docs/VIDEO_STUDIO.md`, which describes the Seedance surface Milo
Studios calls rather than reimplements.

---

## 1. What it is, and what it is not

Milo Studios is **orchestration between two capabilities that already exist**:

| Capability | Module | Role |
|---|---|---|
| Chat / reasoning LLM | `milo_core::llm` | producer, director, cinematography, continuity, quality |
| Video generation | `milo_core::video_studio` | Seedance 2.5 via reAPI: capability validation, pricing, billing, assets, job driver |
| Production state | `milo_core::milo_studio` | the production graph, the stage machine, the budget, the decision log |

It is **not** a second video generator. Every render goes through
`video_studio::jobs::accept_job` + `spawn_driver` — the identical path the
standalone Video Studio uses. `studio_shots.video_job_id` is the only link
between the two.

That single rule is the one that makes the feature affordable and auditable:
there is exactly one place in Milo where money is reserved, exactly one place
where a provider request is built, and exactly one ledger.

---

## 2. Module layout

```
crates/core/src/milo_studio/
  mod.rs        session, view models, the workspace payload
  domain.rs     Stage, RunState, Autonomy, Bounds, ShotSpec, SceneSpec, QA types
  director.rs   story development; planning, scenes and shots
  promptc.rs    shot-count / duration decomposition + the prompt compiler
  engine.rs     the bounded production state machine
  store.rs      persistence; owns the studio schema
  assembly.rs   reproducible edit manifest + verified render
```

Four files that older diagrams listed here (`agents.rs`, `prompt.rs`,
`bible.rs`, `state.rs`) were superseded when the module was rewritten and now
sit in `crates/core/attic/milo_studio_superseded/` with a README. They are not
part of the build.

Desktop:

```
apps/desktop/src-tauri/src/
  main.rs       open_studio_window + registration
  studio.rs     the fourteen `milo_studio_*` IPC commands

apps/desktop/ui/
  milo-studios-launch.js  the rail button (lives in the workbench)
  milo-studios.html/.js/.css  the studios window
  ide.html/.js             the workbench, unchanged except the launcher hook
```

---

## 3. The autonomy boundary

Autonomy chooses **who presses the button**. It never removes a limit.

Every level passes the same four walls:

1. **Project ceiling** — `budget_micros_eur`. Checked before a quote is
   authorized. A ceiling of `0` means "the account balance is the only limit",
   which is finite because the balance is.
2. **Account balance** — enforced inside `video_studio::jobs::accept_job`,
   which reserves credits *before* the job row exists, so a crash between the
   two strands a hold the reaper reclaims rather than a free render.
3. **Per-shot retry bound** — `max_attempts_per_shot`. A shot that has used it
   is reported as exhausted, never retried again.
4. **Revision rounds** — `max_revision_rounds` for the whole production.

Autonomy also derives the approval policy (`Autonomy::approval`): `Guided` and
`Supervised` stop at the two paid checkpoints, `Autonomous` runs to the end.
The stored `approval` field is not trusted, because the window only exposes
autonomy and a stale row could otherwise keep an "autonomous" production
waiting at a gate it promised to skip.

A fifth wall is structural: the run loop has an idle-step limit. It counts
steps where nothing is being waited on — a provider render is *another process
doing the work*, so a shot in `Rendering` waits without incrementing it. A
production that is genuinely stuck stops and says why.

### Approval is a permission, not an instruction

`approve` opens a gate and lets the driver advance on its next tick. It does
not run work itself. This is why pausing mid-flight is safe and why resuming
does not double-charge anything.

---

## 4. The stage machine

```
Intake → Planning → Bible → Storyboard → Estimating → AwaitingApproval
   → Rendering → Reviewing → Assembling → Delivering → Complete
```

The stage is checkpointed on every transition, so a production resumes from
where it stopped rather than from the beginning. A failed shot never requires
regenerating a completed one.

Two consequences of checkpointing that needed code, not just a column:

- **`Paused` and `Halted` overwrite the stage**, so the point to continue from
  is *inferred* from the documents that already exist — plan, bible, shots,
  manifest, verified render (`engine::resume_point`). The inference re-applies
  the approval gate: a run resumed with shots but without plan approval parks at
  `AwaitingApproval` instead of dropping into paid rendering.
- **A resumed run is not a blocked run.** `StudioStore::set_progress` clears the
  stored error whenever the new status is not `Blocked`; without that, resuming
  left `error_message` on the row, so the window kept reporting "Blockiert"
  while the driver was rendering, and `can_run` stayed false for the rest of
  the run.

The stage is written by the driver through `set_progress`; `set_plan` and
`set_bible` write the stage they hand over.

---

## 5. The production bible

Append-only, versioned, and the single source of creative continuity.

```
studio_projects.bible_version  →  the version currently in force
studio_shots.bible_version     →  the version that shot was compiled against
```

A user editing a character description appends a new version; it never mutates
the old one. That is what lets a finished render keep saying "this was
compiled against v3" and have it remain true.

The prompt compiler pulls the continuity digest for the characters a shot
actually names out of the bible. An agent never invents a wardrobe description
the bible does not have.

---

## 6. Honesty rules the module enforces

These are the properties that make the output reviewable. Each one is a code
path, not a convention.

- **No mock provider.** An unconfigured reAPI key halts the production with the
  variable to set. It never yields a demo clip.
- **No fabricated progress.** `ProductionView::progress_percent` counts only
  shots that reached `Approved` or `Rejected` against the planned total; a
  production with no shots yet reports `0` with the stage text saying why.
  Per-shot provider percentages are `null` whenever the provider sent none, and
  the UI draws that as indeterminate — never as zero percent of a known total.
- **No invented prices.** Every figure comes from `video_studio::pricing`.
  A lookup that finds no price row is an error, not a zero and not a guess.
  A shot whose price cannot be looked up is marked failed with that exact
  reason; it is never treated as "budget exhausted", which would send the user
  to the wrong field.
- **No fabricated QA.** Technical findings are computed from the actual
  bytes, in the review step of `milo_studio::engine`: the file is
  probed, its length and its audio track are compared with what was
  ordered, and a probe that could not run is a FAILED check, not a pass.
  The model's opinion is advisory and labelled as such; an unreachable QA
  is recorded as such, and it is **not** a pass.
- **No fake export.** A render reaches `Delivered` only after the written
  file was read back and checked for existence, size, container signature
  and duration. `assembly::render` returns failure if any of those is
  wrong, and a file that failed is not published.
- **Budget honesty.** A film that does not fit the budget is never started.
  The estimate is computed per shot, and a plan whose total exceeds the
  ceiling stops the run with `over_budget` — before a single euro is
  spent, and naming the three ways out: raise the budget, shorten the
  film, or lower the number of settings. The run is not silently
  shortened instead: a film with fewer shots than the one the user
  approved is a different film, and a budget that quietly buys one is
  not a budget the user agreed to. The shots that could not be priced
  stay listed, each with the reason, so they can be ordered
  individually.

---

## 7. Integration record

Defects found and fixed during integration, kept here because each one is a
class rather than a typo.

### 7.1 Two authorities for one schema (silent, launch-blocking)

`crates/core/src/db.rs` and `milo_studio::store` both issued
`CREATE TABLE IF NOT EXISTS studio_*`, with **different column sets for the
same table names**.

This fails silently. `IF NOT EXISTS` succeeds against a table that already
exists, so whichever definition ran first won, and the other module's queries
then failed on a missing column *at runtime*. The studios window would have
opened and every command in it would have returned an error, against a schema
that looked correct in both files.

**Fix:** `milo_studio::store` is the single authority. `db.rs` no longer
declares any `studio_*` table; migration 6 still exists and still bumps
`SCHEMA_VERSION`, because the version states that this schema level includes
the studios capability. The DDL lives next to the code that reads it, so the
two cannot drift again.

`StudioStore::ensure_schema` additionally runs `converge`, which compares each
table against `REQUIRED_COLUMNS` — every column the module actually reads or
writes — and adds the missing ones with `ALTER TABLE ... ADD COLUMN`. That is
additive: an older install's productions are kept, not dropped.

### 7.2 A rail button that invoked a command nobody registered

`ide.js` called `open_milo_studios_window`; `generate_handler!` registers
`open_studio_window`. The button would have reported a fault and opened
nothing.

There were also *two* openers for one destination — one in `ide.js`, one in
`milo-studios-launch.js` — which is how they drift apart in the first place.
There is now one, passed into the launcher as `ctx.open`.

It also read `r.created` off a struct that carries `opened`. The two opener
paths now branch on the fields the Rust side actually returns.

### 7.3 A window stylesheet loaded into the workbench

`ide.html` linked `milo-studios.css` — 23 KB of `.ms-*` rules for a window
that is not open — under a comment claiming the selectors were namespaced
`.fs-*`, a prefix that appears nowhere in the file.

The workbench only needs the rail button, which `milo-studios-rail.css`
provides. The window links its own stylesheet.

### 7.4 Four studio modules, one binary

Four sibling implementations (`autofilm/`, `film_studio/`, `milo_studios/`,
`studio/`) were built concurrently with `milo_studio/`. Each was individually
plausible; together they were four copies of the same feature, three of them
unreachable and one of them taking the product's build down.

A second studio in one binary is not a feature. They have been reconciled into
`milo_studio`, and the duplicates are out of the build and off disk.

Related: `mod-milo_studios` was removed as a Cargo feature. A studio is wired
into a real execution path, so module-registry rule R5 is satisfied by that
wiring and it belongs in the default build. Gating it would have put a shipped
feature into the "not in the default build" ledger — the one thing the ledger
exists to prevent.

### 7.5 Derived `Debug` on structs holding the vault

`VideoSession` and `JobContext` carry an `Arc<Vault>`, and `Vault` has no
`Debug` by design so key material cannot be printed by an accidental `{:?}`.
Removing the derive broke every wrapper that derived `Debug` in turn.

Both now have a **hand-written, redacted** `Debug` that reports the vault's
non-secret `key_id` and whether a provider is configured. Deriving was never an
option: it either fails to compile, or starts printing keys the day someone
adds `Debug` to `Vault`.

### 7.6 One plan, two charges (silent, and the plan could change)

`milo_studio_plan` generated a plan with the metered model and returned it
*without persisting it*. The driver's Planning stage then generated the plan
again from scratch. The user paid twice for one decision, and — worse — the
film that got made was not necessarily the film that was reviewed and priced.
The same surface also had a preview card promising "erst Übernehmen schreibt
die Bible fest" while the Produzieren button started the run in the same click.

**Fix:** the plan is persisted on the clean path of `milo_studio_plan`; the
driver and `milo_studio_plan_apply` reuse `project.plan` when it `is_usable()`;
"Neu planen" sends `regenerate: true` to ask for a new one explicitly. The
window now has one flow: preview → Übernehmen → the driver starts from the
persisted document.

### 7.7 Pause and halt could never be resumed

`drive` treats `Stage::Paused` and `Stage::Halted` as terminal, and `start`
spawned a new driver without touching the stored stage. "Fortsetzen" therefore
started a driver that read `Paused`, returned immediately, and released the
slot — the production appeared to be running and did nothing.

**Fix:** `engine::resume_point` infers the continue-from stage from the
documents that exist and writes it back before the driver looks at the row. It
re-applies the approval gate on the way in, so resuming cannot slip past the
paid-generation checkpoint.

### 7.8 Autonomy changed nothing

`ProductionConfig` carries both `autonomy` and `approval`, but nothing derived
the second from the first, and the default policy is `KeyStages`. Choosing
"Autonom" still stopped for plan approval and for delivery approval — the one
promise the level makes was the one it did not keep. The window's
`needs_approval` flag made it worse by recomputing the policy from `KeyStages`
rather than from the project's config.

**Fix:** `Autonomy::approval` is the single mapping, `clamped` applies it, and
`needs_approval` reads `RunStatus::WaitingApproval` — the state the driver
actually writes when it waits.

### 7.9 A silent clip could not be assembled

Every normalisation pass mapped `-af aresample=...,apad` and `-c:a aac`. On a
clip with no audio stream that filter graph has nothing to attach to and ffmpeg
fails — which would have made assembly impossible for any production rendered
with `generate_audio: false`, and for providers that return silent video. The
concat list also wrote raw Windows paths (`C:\...`) into a text format with its
own backslash escaping.

**Fix:** a clip measured without audio gets an `anullsrc` input instead of a
filter, and the concat list is written with forward slashes on every platform.
The `has_audio` flag was already measured by the probe; it now reaches the
encoder.

### 7.10 The budget could be authorised twice in one tick

Both the submission loop in `stage_rendering` and the revision loop took a
budget snapshot before the loop and checked each quote against it. Three shots
submitted in the same tick could each pass the same "enough remaining" test,
authorising more spending than the production had left.

**Fix:** the amounts authorised inside the loop are accumulated and added to
each check; a quote that cannot be produced fails the shot with the pricing
error instead of being reported as a budget problem.

### 7.11 SQL scoped by a column that does not exist

`studio_shots` inherits ownership from its project: it has no `owner_id`
column. Several of its mutations were written as `WHERE id = ? AND owner_id = ?`.
SQLx does not check SQL against the schema at compile time, so this compiled
cleanly and failed at runtime, on every call, with "no such column".

**Fix:** all shot mutations scope through
`project_id IN (SELECT id FROM studio_projects WHERE owner_id = ?)`. The
verification was an in-memory SQLite that executes the module's own schema and
prepares every SQL literal in the file — `cargo check` cannot see this class of
defect, and this repo has no `sqlite3` CLI.

### 7.12 Smaller correctness fixes in the same pass

- `lock_shot` did not check that the shot belonged to the project it was logged
  under; it now does, like `regenerate_shot`. It also refuses to lock a shot
  that has no clip, because the render loop skips locked shots and the
  production would wait on it forever.
- The engine's automatic `Pass` verdict now LOCKS the shot. Without it,
  "approved" and "replaceable" were the same state in the window, and the tooltip
  that promised an approved shot would not be replaced was false.
- Approving a shot without a clip is refused (backend and window): the cut would
  reference a file that does not exist.
- `Verdict::Pass` and the rework loop previously accepted a cut built from a
  stale shot list. `finish_review` now returns to `Rendering` while any shot is
  still `Planned`, `Rendering` or `Rework`.
- A manual rework on a production past rendering (`Reviewing`, `Assembling`,
  `Delivering`, `Complete`) rewinds it to `Rendering` and detaches the
  superseded render. Before, the shot was marked for rework and the driver read
  `Complete` and returned — a paid decision that never rendered.
- `assembly::render` no longer reports a path for a file it deleted after a
  failed verification, and the size ceiling is checked before the film is
  published rather than after.
- A job that reported `Completed` without an asset was sent to review, where
  the only possible finding was that there was nothing to review. It is now
  treated as a failed attempt, with the provider's own inconsistency as the
  message.
- `-map`/`-shortest` inputs are explicit for both the audio and silent paths,
  so a clip whose track is shorter than its picture no longer shifts every
  later clip's audio.
- The window's clip cache is bounded to six clips; it was unbounded data URLs.
- A cached "file is gone" now draws the dashed placeholder instead of a black
  `<video>` that reads as an unrendered frame.
- A prompt that hit the model's character limit could come out one character
  over it: the text was clipped to the budget first and the terminating period
  appended after. The clip now reserves the last character for the
  terminator, and `clip_chars(x, 0)` returns nothing instead of one
  character. Both paths are covered by a unit test.

### 7.13 Lifecycle: a row is not a process

The database survives the app; the driver registry does not. `status =
'Running'` was treated as "a run is in progress" everywhere, so a production
interrupted by an app restart stayed "Läuft" forever and `can_run` refused to
start it: the only button that could recover it was disabled by the crash
itself.

**Fix:** `StudioSession::is_running` asks the registry, `project_wire` reports
an unbacked `Running` row as `Paused` (the state the engine itself writes at a
checkpoint), and `can_run` is derived from the live flag. Engine-side guards
(`regenerate_shot`, shot decisions) check the registry too, not just the row.

Three smaller lifecycle corrections belong to the same class:

- **A human verdict must not race the review.** `regenerate_shot` and
  `shot_decide` refuse while a driver is live, because the review holds its own
  shot list and would overwrite the decision with a stale verdict. The window
  disables the same buttons for the same reason.
- **Changing autonomy no longer wipes the production.** The settings patch
  treated `autonomy` as a change of intent and ran `rebrief`, deleting the
  plan, the bible, the shots and the approvals. Autonomy is a run policy; it is
  re-derived into `approval` on every read and changes nothing about the film.
- **"Neu planen" is honest about what it destroys.** It invalidates the
  downstream documents only after the new plan was produced (a model failure
  leaves the previous film intact), the window asks for confirmation once shots
  exist, and the preview no longer reports a bible version that was just
  deleted.

### 7.13 The window showed a reason the backend never gave it

Three defects of the same shape: the window composed an explanation where the
backend already knew the truth, and a wrong explanation sends the user to the
wrong field.

- **"Regenerate" carried one reason for six causes.** The window wrote its own
  tooltip — "the budget or the retry limit" — whatever actually blocked the
  shot. A LOCKED shot claimed to be about the budget, a running production
  claimed it too, and the revision-round limit was not known to the window at
  all, so it offered a button the backend refused.
- **The export button carried the PRODUCTION's blocked reason.** A cut with no
  approved clip said whatever had stopped the production — a different problem,
  in a different field.
- **The run button carried a generic sentence** where the backend had both a
  reason and the raw failure behind it.

**Fix:** one predicate, `milo_studio::regeneration_refusal`, now decides
whether a shot may be regenerated and says why not. The command
(`regenerate_shot`) and the window's button are the two callers of that ONE
function, so they cannot drift again; the wire carries the reason
(`can_regenerate_reason`) and the window shows that text verbatim. The export
carries its own reason (`export_blocked_reason`), and the run button falls
back to the backend's sentence, then to the raw failure, before a generic
one.

### 7.14 The studio threw away the provider's own progress

The job driver writes the provider's percentage on every poll, and the video
studio's own window shows it. The STUDIO's shot wire hardcoded `progress:
None`, so a shot the provider was 40 % through showed an indeterminate bar
for the whole render. The number was in the database the entire time.

**Fix:** the shot view carries the percentage the job row holds, the wire
sends it, and `None` still means "the provider sent none" — never a zero.

### 7.15 Two contracts that described code that is not there

The honesty rules named two functions that do not exist — `technical_checks`
in the `domain` module and `verify_output` in the `assembly` module. The
rules also promised that "a plan trimmed to fit the budget says so" — the
engine does not trim, it REFUSES, which is the stronger behaviour and what
the engine's own test pins. The document was describing one thing and the
code did another.

**Fix:** the document now names what the code does, and
`docs/verification/check-doc-code-claims.js` keeps the two in step: every
`module::item` a document names must exist in the module it names.

### 7.16 A comment that promised a safeguard the code did not have

`normalise_storyboard` carried the note "Carry the scene's own continuity
obligations forward when the model did not restate them" above a `dedup()`
call. Nothing carried anything forward, and the `dedup()` was a no-op —
`clean_list` had already removed the repeats. The safeguard the comment
described would have DEFEATED the `no_continuity` finding, which exists
precisely to report a shot that named no continuity requirement.

**Fix:** the comment says what the code does, the no-op is gone, and the
behaviour is pinned: a shot that named nothing is REPORTED, and nothing is
invented for it.


---

## 8. What is not claimed

- **Not verified against the live provider.** No reAPI credential was
  available in the integration environment, so no real Seedance 2.5 render was
  exercised end to end. The provider path is the existing, separately tested
  `video_studio` code; Milo Studios calls it and adds nothing to it.
- **Assembly needs `ffmpeg`.** `assembly::probe` reports honestly when the
  binary is absent. In that case the cut list is still produced, stored and
  shown; the render is reported `Blocked` with the reason. A machine without
  ffmpeg gets a reviewable EDL, never a fabricated film.
- **QA is advisory for anything visual.** A text model does not see rendered
  pixels. Technical checks are measured; creative observations are labelled
  advisory; a human still approves.
- **Cost efficiency is not measured.** No run completed, so no claim about
  what a finished production actually costs is made anywhere.

---

## 9. Operating it

| Variable | Meaning |
|---|---|
| `MILO_VIDEO_API_KEY` or `REAPI_API_KEY` | reAPI credential. Absent ⇒ the studio plans, prices and reviews, but renders are refused with the variable named. |
| `MILO_VIDEO_BASE_URL` | reAPI endpoint override |
| `MILO_VIDEO_PRICE_MULTIPLIER_BPS` | markup over provider cost. Out of range is an error, never a silent default. |

A production is created from a brief in plain language. "Produzieren" has the
planner turn it into a priced plan and persists it; "Übernehmen" writes the
bible and starts the driver, which plans nothing twice. The driver then
develops scenes and shots, quotes them from the real price list, and — once the
approval gate is open — renders, inspects and revises within the bounds until
it is done or it cannot continue. When it cannot continue, it says exactly why,
and "Fortsetzen" resumes from the stage it inferred rather than from the
beginning.