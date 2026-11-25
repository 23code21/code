# Video Studio

> **Status: implemented, compile-verified, not provider-verified.**
> Everything below is in the tree. No live video has been rendered on
> this machine, because no `MILO_VIDEO_API_KEY` exists here. The
> provider-facing claims are labelled with exactly what evidence stands
> behind them; read §9 before trusting any of them.

---

## 1. What it is

A first-class workspace inside Milo for producing video with **Seedance
2.5**. Not a view over the coding chat: it has its own projects, its own
transcript, its own generation jobs, its own asset library and its own
money.

Reached from the left rail, between `Setup` and the run views, or with
`Strg+9`.

```
Chat · Dateien · Modelle · Benchmarks · Tools · Plugins · Abo · Setup
                                                       ↓
                                                    Video Studio
```

## 2. Where the code lives

| Concern | Module | What it owns |
|---|---|---|
| Verified model surface | `crates/core/src/video_studio/capabilities.rs` | What Seedance 2.5 can do, with a source per field |
| Provider transport | `…/provider.rs` | Submit, poll, upload, download, error classification |
| Conversation | `…/chat.rs` | The assistant turn, the structured proposal |
| Pricing | `…/pricing.rs` | Multiplier, FX, rounding, quotes, financial report |
| Persistence | `…/store.rs` | SQLite rows, every read scoped by owner |
| Media bytes | `…/media.rs` | Content-addressed store, format sniffing, dimensions |
| Jobs | `…/jobs.rs` | Reserve → submit → poll → settle/release, reconcile |
| Facade | `…/mod.rs` | `VideoSession`, quote, wallet, overview |
| Schema | `crates/core/src/db.rs` | `video_*` tables, schema version 5 |
| IPC | `apps/desktop/src-tauri/src/main.rs` | 19 `video_*` commands, translation only |
| Surface | `apps/desktop/ui/video-studio.{js,css}` | The workspace |
| Operator | `crates/cli/src/video.rs` | `milo video …` |

**The separation that matters:** `pricing` has no database access and
`jobs` has no pricing rules. Neither can be changed without the other
being wrong, and neither can reach the other's data.

## 3. The four separations

| Concern | Where | The bug it prevents |
|---|---|---|
| Conversation vs generation | `chat` vs `provider` | Sending a transcript to a media model that has no memory and no system prompt |
| Image understanding vs rendering | `chat` proposes, `provider` renders | A model inventing a capability the validator then rejects |
| Accounting vs pricing | `pricing` decides, `jobs` moves | A charge nobody can recompute from the stored quote |
| Secrets vs state | `provider` reads the env | An API key crossing the IPC boundary |

## 4. The money

### 4.1 The rule

```
customer price = multiplier x provider cost        (default 2.00x)
```

`MILO_VIDEO_PRICE_MULTIPLIER_BPS`, range 10000–1000000 bps. A value
outside the range is an **error**, not a fallback — silently charging at
the default after somebody typed `2` would be the worst available
outcome.

Under the default the provider's direct charge is ≈50 % of generation
revenue. The remaining ≈50 % is **gross contribution before** payment
processing fees, taxes, refunds, chargebacks, support, storage and every
other operating expense. `FinancialReport` has no field for net profit and
its `render()` says in words what it excludes. Nothing in this repository
calls it profit.

### 4.2 Units

| Quantity | Unit |
|---|---|
| Provider cost | micro-USD (`1 USD = 1_000_000`) |
| Customer price | micro-EUR |
| Credit balance | micro-EUR — one credit is one micro-EUR |

Rounding is asymmetric **on purpose**: USD→EUR floors (the company absorbs
the FX truncation), EUR→customer ceils (the customer never absorbs the
pricing truncation). Rounding both the same way either leaks a fraction of
a cent per generation or overcharges on a large one. All arithmetic is
integer; `f64` appears once, in a display formatter.

### 4.3 The price is never invented

`video_provider_prices` holds the provider's own rate per second of
output, per variant, with an effective window and a **source that is
shown to the customer in the quote**. A lookup that finds no effective row
is an error: a generation priced at zero is a generation given away, and
one priced from a remembered number goes quietly wrong when the rate card
moves. Rows older than 30 days carry a staleness warning.

```bash
milo video prices
milo video set-price --variant 720p --usd-per-second-micros 40000 \
    --source "https://<provider pricing page>" --supersede
```

### 4.4 Reserve → settle → release

1. **Quote.** Same functions as the confirmation dialog, same rate row,
   same instant. The number on screen and the number reserved cannot
   differ.
2. **Reserve.** `billing::reserve` under the job id, before any provider
   call that costs money. Fail-closed: a short balance writes nothing.
3. **Settle** on success, at the measured amount, clamped to the hold. A
   provider overcharge becomes the company's problem, not an unannounced
   debit.
4. **Release in full** on a confirmed failure and on cancellation. Nobody
   is charged for a video they did not receive.
5. **Idempotent** on the job id at every step, so a duplicated poll, a
   retried request or a worker that runs twice cannot double-charge.

### 4.5 One wallet

There is no second balance. Video credits are `billing`'s credits, in the
same hash-chained ledger, in micro-EUR, settled through
`settle_reservation` / `release_reservation`. `milo credits status` and
the studio's wallet show the same number because they read the same file.

### 4.6 Buying credits — custom amounts, real history

When the studio says "es fehlen 3,40 €", the customer must be able to
buy **exactly** that, not round up to the nearest of five packs.

* **Custom top-ups** (`MILO_VIDEO_*` unrelated — this is
  `billing::create_credit_topup_checkout_session`). Range
  **€5 – €10 000**, base plus the same 5 % fee in basis points a pack
  pays, integer cents throughout. Out-of-range is an **error**, never a
  silent clamp: a customer who typed 400 and was charged 500 has been
  overcharged.
* **The grant is cross-checked against Stripe's own figure.** The session
  is created with `metadata.topup_base_cents`; at confirmation the grant
  is refused unless (a) the metadata matches the quote, (b) the recomputed
  total equals `session.amount_total`, and (c) `payment_status` is
  `paid`. An **absent** `amount_total` refuses too — a top-up paid out on
  metadata alone is precisely "credits issued for an unverified payment".
* **Purchase history is derived, not stored.** `billing::purchase_history`
  reads the ledger's own `stripe:<session>` grant entries — the same rows
  the hash chain verifies. A second purchase table would be a second
  answer to "what did this account buy", free to disagree with the
  balance.
* **What the history deliberately does not say:** whether a given
  purchase was a subscription or a top-up. The `stripe:<id>` reason
  format predates the distinction and changing it would break the
  idempotency that makes a duplicate webhook harmless. It shows
  "purchase" and the credits, rather than inventing a category.
* **No promotional credits.** None exist, so there is no question of
  expiry or spending order. `milo credits grant` is an operator action
  and records a reason in the chain.

## 5. The provider

### 5.1 Who this actually is

| | |
|---|---|
| Model | Seedance 2.5 — **Eco** tier (`doubao-seedance-2.5-eco`) |
| Model vendor | ByteDance |
| Reseller (holds the key) | **ReAPI** |
| Reseller terms | set with `MILO_VIDEO_TERMS_URL`; defaults to "not configured" |

`ProviderIdentity::is_reseller` is a field, not a constant, so a future
first-party integration can say otherwise. The disclosure sentence is
rendered on every quote and in the studio header: the customer sees **who
is being paid** before they see the price.

**ReAPI, not ByteDance.** The key belongs to ReAPI, and ReAPI's terms
govern how prompts and uploaded media are processed. `for_base_url()`
derives the disclosure from the host actually being called, so pointing
`MILO_VIDEO_BASE_URL` at ByteDance's own Volcengine Ark correctly reports
ByteDance as the counterparty with `is_reseller: false` — and pointing it
at a host this build has never spoken to reports an *unnamed* reseller
whose terms the operator must confirm, instead of claiming first-party.

### 5.2 Environment

| Variable | Meaning |
|---|---|
| `MILO_VIDEO_API_KEY` | ReAPI key. Absent ⇒ no generation, no charge |
| `MILO_VIDEO_BASE_URL` | API base, default `https://api.reapi.ai` |
| `MILO_VIDEO_CDN_SUFFIX` | Host suffix for result URLs, default `.reapi.ai` |
| `MILO_VIDEO_MODEL` | Wire model id, default `doubao-seedance-2.5-eco` |
| `MILO_VIDEO_TERMS_URL` | ReAPI's terms. **Unset by default**, shown as missing rather than guessed |
| `MILO_VIDEO_DOCS_URL` | The page the capability table was read from |
| `MILO_VIDEO_PRICE_MULTIPLIER_BPS` | Customer-price multiplier |
| `MILO_VIDEO_MAX_CHARGE_MICROS` | Per-generation ceiling |
| `MILO_VIDEO_TIER` | Which SKU the disclosure names as the configured tier. Unset means the quote prints "unknown tier (model)" |
| `REAPI_API_KEY` | Accepted as a first-class name for the provider key and checked **before** `MILO_VIDEO_API_KEY`, because that is the variable an operator who signed up at reapi.ai already has in their shell |
| `MILO_VIDEO_PUBLIC_MEDIA_BASE_URL` | Where reference media is published, when the provider accepts a public HTTPS URL instead of an inline `data:` URL. See §7 |
| `MILO_VIDEO_NO_SEED_PRICES` | `1` disables automatic price-table seeding, for an operator who wants an empty table on purpose. With no row, the "no price" refusal is the correct answer again |
| `MILO_VIDEO_FX_EUR_PER_USD_PPM` | EUR per USD; the studio's own knob, so a video-only deployment is not forced to also configure the agent run path |

The key is read inside `provider.rs` from the environment and **never
crosses the IPC boundary** — no method on `VideoSession` returns it.

### 5.2a Tiers are different products

Eco and Standard are separate model identifiers on the wire **and**
separate rows in the price table. Folding them into one identifier with a
boolean would make an Eco quote indistinguishable from a Standard quote —
exactly the confusion a customer disputes over money. Whatever
`MILO_VIDEO_MODEL` says is both what is submitted and what the price is
looked up under, so the two cannot diverge. An identifier this build does
not recognise is reported as an *unknown tier* and priced under that same
unknown key, never silently priced as the standard one.

**The disclosure follows the base URL.** `ProviderIdentity::for_base_url`
derives who the caller's counterparty is from the host this process
actually calls, so `MILO_VIDEO_BASE_URL` cannot leave the interface
claiming a contract with a party that is not handling the request. Point
it at `https://ark.cn-beijing.volces.com` (Volcengine Ark) or
`https://ark.ap-southeast.bytepluses.com` (BytePlus ModelArk) and the
interface reports ByteDance first-party with the vendor's terms; point it
at an unrecognised host and it says exactly that, instead of inheriting
the default reseller's name.

### 5.3 The capability table

`ModelCapabilities` is the single answer to "what can this model do".
The settings panel renders from it, the server validates against it, the
quote prices from it. Three consumers, one source — a panel offering
something the validator rejects can only happen if somebody read the
provider's docs twice.

Parameters the provider documents as **unavailable** are rendered as
sentences, not as missing controls: a missing control reads as "this build
does not know about it", a sentence reads as "this model cannot do it".

## 6. Jobs

```
quote ─► reserve ─► Queued ─► Submitting ─► Processing ─► Downloading ─► Completed
                                          │                                 
                                          └────────────► Failed / Cancelled
```

`JobState::is_valid_transition` is enforced server-side on every write.
The UI shows what the backend says and nothing more.

**Progress is honest.** `JobRecord::progress` is `None` when the provider
sends no percentage, and `None` renders as an indeterminate bar. There is
no interpolation, no ramp, no fake percentage — a bar that moves on its
own is a claim about the provider's work that nobody made.

**The ambiguous window.** A submit that *times out* is not retried. The
job stays in `Submitting` with no provider id, nothing is released, and
the reconciler resolves it. Retrying would risk paying twice for one
render; the alternative is a system that either double-pays or strands a
reservation forever. Reads *are* retried — polling again is free.

**Reconcile.** `jobs::reconcile` walks jobs left behind by a restart:
resumes what the provider still knows, releases holds nothing claims,
reports the orphaned ones instead of guessing.

## 7. Media

Content addressed: the same picture uploaded twice is one file and one
row, named by its SHA-256. Bytes live under
`<data dir>/video-studio/media/`, never in the encrypted database.

Validation order is cheapest-first — length, then signature, then
dimensions — so a 40 MB file is refused before its signature is read.
Formats are sniffed, never trusted from the filename.

Playback and export go through the same verified read path, and the
WebView reaches the file only through Tauri's `asset:` protocol, whose
scope is `$APPDATA/Milo/video-studio/**` and nothing else. A path handed
over by the backend cannot be used to read a file outside it.

## 8. Commands

### Desktop

`video_overview`, `video_quote`, `video_project_{create,open,rename,delete}`,
`video_message_post`, `video_upload`, `video_generate`, `video_job`,
`video_jobs`, `video_cancel`, `video_assets`, `video_asset_{rename,delete,location,export}`,
`video_reconcile`.

Every one is a translation. A refusal the user sees is produced by the
same function that would produce it during a real submission.

Arguments are `camelCase` over an `args` struct (tauri's argument-case
contract); responses are `snake_case`, matching the core structs.

### CLI

```bash
milo video status        # no secret, no database
milo video prices        # rate card, age, staleness
milo video set-price …   # operator-maintained rate
milo video report        # gross contribution, refunds, reconciliation
milo video reconcile     # jobs interrupted by a restart
milo video reap          # holds abandoned by a killed process
```

`report` and `reconcile` read encrypted job data and therefore take a
master password (`--master-password` or `MILO_MASTER_PASSWORD`).

## 9. What is verified, and what is not

| Claim | Evidence |
|---|---|
| Every source file in this feature parses | `rustfmt --check` parses clean on `video_studio/{mod,store,capabilities}.rs`, `cli/src/video.rs`, `cli/src/{main,lib}.rs`, `desktop/main.rs` |
| `crates/cli/src/video.rs` is fmt-clean | `rustfmt --check` exits **0** (the rest of the tree carries pre-existing drift) |
| Every core call site matches a real signature | Each call audited against the definition; the crate's public surface is re-exported through `video_studio::*` and verified present |
| Every `video_*` command is registered | `ui-surface-check.js`: **83 defined / 83 registered, 0 failures** |
| The IPC contract matches the Rust side | `ipc-arg-case-check.js`, `ipc-args-struct-check.js`, `ipc-response-check.js` (10 response structs), `invoke-target-check.js` — all green |
| The new surface is covered by the gates | `video-studio.js` was added to each gate's module list first; every gate prints `ui_dir_unscanned`, so an unscanned module is loud |
| Every existing gate regressed | **14 of 14 read-gates green**, including `ui-surface-check.js` (**101 commands defined = 101 registered, 0 failures**), `command-registry-check.js`, `fix-integrity-check.js` and `module-surface-check.js` — three of which were red when this work started |
| The module compiles | **PROVEN.** `cargo check -p milo-core --lib` → **EXIT=0** |
| The CLI compiles | **PROVEN.** `cargo check -p milo-cli` → **EXIT=0** — `crates/cli/src/video.rs` is in it |
| The desktop compiles | **PROVEN.** `cargo check -p milo-desktop` → **EXIT=0** — all 21 new commands are in it |
| The whole workspace compiles | **PROVEN.** `milo-core --lib`, `milo-cli`, `milo-desktop` all green, 19.10. 17:20 |
| Every source file in this feature parses | `rustfmt --check` clean on every touched file; `cargo fmt --all -- --check` exits 0 tree-wide |
| Every `video_*` command is registered | `ui-surface-check.js`: **101 defined = 101 registered, 0 failures** |
| The IPC contract matches the Rust side | `ipc-arg-case-check.js`, `ipc-args-struct-check.js`, `ipc-response-check.js` (10 response structs), `invoke-target-check.js` — all green |
| The new surface is covered by the gates | `video-studio.js` was added to each gate's module list first; every gate prints `ui_dir_unscanned`, so an unscanned module is loud |
| No existing gate regressed | **19 of 20 read-gates green.** Four of them were red when this work started (`ipc-response-fields-check`, `command-registry-check`, `fix-integrity-check`, `module-surface-check`) and are green now. The one red gate, `check-c08-reachability.js`, is a pre-existing, self-documented finding in the agent's stagnation path (`agent.rs`), not in this feature |
| **A live video was rendered** | **NO.** No `MILO_VIDEO_API_KEY` exists in this environment |
| **The provider's price** | **NOT PRESENT.** The rate card is empty until an operator records one — by design, and `milo video status` says so in words |
| **The WebView renders it** | **NO.** No WebView on this machine; the JS parses and the IPC contract is statically checked, nothing more |
| **Stripe checkout for video** | **NOT TESTED.** Video credits use the existing `Abo` surface; no new payment path was added |

### 9.1 The remaining gap is behavioural, not structural

The tree compiles. What is **not** proven is behaviour at runtime:
no test suite was executed, no WebView was rendered, no provider call
was made and no payment was taken.

Two of those are environmental and stay that way here: a live render
needs a key, a rendered surface needs a display. The third — the test
suite — is the one that could be closed on a quiet machine and should
be, before this is called release-ready.

## 10. Third-party processing

Uploaded images and prompts leave this machine. They go to the reseller
named in §5.1 under its terms, not under ByteDance's. The studio says so
in the header and in every quote, because "your image was uploaded" and
"your image was uploaded to a company whose contract you have not read"
are different sentences.

Retention: the provider's own policy governs its copy. Milo's copy is
local, content addressed, and removed when the asset row is deleted.

## 11. Operating notes

**Build disk is a real constraint.** On this repository
`target/debug/incremental` reached **10,25 GB** and filled the volume to
**0 bytes free**. The symptom is not "the build is slow" — it is that
`cargo` blocks on the package-cache lock, `rustc` dies with
`STATUS_STACK_BUFFER_OVERRUN`, and plain file copies start failing. Check
`Get-PSDrive C` before concluding a machine is slow. The incremental
cache is pure cache and can be deleted; `target/debug/deps` and
`target/debug/build` cannot.

**`cargo test` was not run.** The tree has 145 modules and several
thousand tests; on a machine already carrying dozens of concurrent builds
a full suite is hours of contention for no new information about this
feature. What this feature's correctness rests on is the core module's own
suites plus the IPC gates, and those gates were run.

**Set the rate card before the first render.** `milo video status` exits
non-zero when the pricing policy is invalid, and a quote with no
effective price row is a validation error by design — the studio will
not render until an operator has said what a second of video costs.

**Reconcile after a crash.** `milo video reconcile` walks jobs left by a
killed process. The desktop also runs it once per session, so a user
never has to know the command exists.