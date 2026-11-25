# CREDIT METERING — design and contracts

> Roadmap item 4: *Credit- / Cost-Metering verdrahten*.
> Status labels follow the repository rule in `STATUS.md` §0:
> **IMPLEMENTED** = the code exists. **PROVEN** = a passing, reproducible
> check in this repository demonstrates it. Nothing here claims PROVEN
> without naming the command that proves it.

---

## 1. The defect this removes

Before this work:

* `billing::consume` — the function that would meter a run — had **zero
  call sites** in the workspace.
* `counters.cost_micros` *was* measured: the CLI and the desktop both
  install `model_cost::descriptor_cost_fn()`, so a run's model spend was a
  real number derived from the fabric's `CostProfile`, and it was printed
  into the run attestation.
* Nothing connected that number to `credits_micros`.

The observable consequence: a user could buy credits through Stripe, watch
the balance appear in the desktop footer, and watch it never move. This is
not a missing feature — on the money surface it is a false capability claim,
and it is the kind of claim that does not survive diligence.

The blocker was named honestly at the time rather than papered over:
`BillingState::default()` is `0` and `consume` is fail-closed, so wiring it
naively would have made **every** run fail for anyone who had not bought
credits. Local-first would have been dead on arrival.

---

## 2. The resolution: the free tier is a fact, not a promotion

The naive fix ("charge every run") breaks local-first. The fix here makes the
charge conditional on a **verifiable property of the run** rather than on a
marketing decision:

| Run | Traffic | Billed? | Why |
|---|---|---|---|
| Ollama (local daemon) | never leaves the machine | **no** | no third party bills us |
| Scripted mock provider | no socket at all | **no** | same |
| Any OpenAI-compatible gateway on loopback | stays local | **no** | same |
| DeepSeek / any remote host | leaves the machine | **yes** | the provider issues a bill |

That rule has exactly **one** definition, `llm::Provider::locality()`, and it
lives on the transport rather than in the billing code. Two copies would be a
revenue bug waiting to happen: one surface deciding a remote host is local,
another deciding it is not.

A "free model" gateway pointed at a **public** host is therefore billed, and
refused if it has no price. The label says free; the packet leaves the machine;
the bill can arrive from someone other than us. Assuming otherwise is how a
company accidentally ships an unmetered product.

---

## 3. Two phases, and why one is not enough

```
MeteringGate::open()      -> decide + HOLD the run's worst case
MeterLease::settle(cost)  -> debit the measured cost, release the difference
MeterLease::release()     -> give the hold back in full (abort path)
```

A settlement-time balance check is **not** a budget. If the check only ran at
the end, a run would discover at minute 40 that it has no credits — having
already spent the provider's money. The correct response to that fact is to
finish the run and record the debt; aborting would leave the user with neither
the work nor the money.

So the guarantee has to come **before** the spend. `open()` reserves the run's
worst case from the balance, fail-closed if it does not fit. Two concurrent
runs therefore cannot both pass the balance check and together overspend,
because `available_micros()` counts outstanding holds.

The hold is a *reservation*, not a debit: `credits_micros` is unchanged while
one is open.

### The crash reaper

`Drop` cannot release a hold (it is an `async` operation), so the lifecycle is
explicit — and the safety net for the path a panic or a `kill -9` can take is
`reap_stale_reservations`, called at the start of every `open()` **before** the
balance is read. Without it, one crashed client would silently and permanently
reduce the user's spendable balance, and the ledger would still look correct.

---

## 4. Two currencies, explicitly

Run cost and credits are not in the same currency, and pretending otherwise
would mean inventing a rate:

| Quantity | Unit | Source |
|---|---|---|
| `counters.cost_micros` | micro-**USD** | fabric `CostProfile` (per-million-token rates in micro-USD) |
| `BillingState::credits_micros` | micro-**EUR** | Stripe charges EUR; plans and packs are priced in EUR |

The conversion is **declared policy**, operator-visible, and fingerprinted:

* `fx_eur_per_usd_ppm` — EUR per USD in parts per million (`1_000_000` = 1.00).
  Default `900_000` (0.90). Range `[1_000, 5_000_000]`.
* `markup_bps` — platform margin on usage in basis points (`10_000` = 100%).
  Default `2_000` (20%). Range `[0, 10_000]`.

> **Neither is a market quote.** Milo does not hold an FX feed and does not
> pretend to. Nobody should read `900_000 ppm` as today's rate. Both are part
> of `MeterPolicy::fingerprint`, which is recorded in **every** settlement and
> inside the **signed** run attestation, so any charge can be recomputed from
> the evidence bundle alone. A dispute is answerable offline.

### Not the same number as the top-up fee

`billing::CREDIT_FEE_BPS = 500` (5%) is the fee on a credit **purchase**.
`markup_bps` is the margin on credit **consumption**. They are deliberately
not folded together: a customer comparing the two deserves to see both.

### Arithmetic

Integer only, `u128` intermediates so a product of three `u64`s cannot wrap.
Floor at each step, with one deliberate exception: **a non-zero cost never
charges zero.** Without that floor a $0.000001 call converts to 0.9 micro-EUR,
floors to 0, and an unbounded number of sub-cent calls would cost nothing.

---

## 5. Fail-closed, in this order

`MeteringGate::open` runs these steps in exactly this sequence. The order is
the security-relevant part.

1. **Kill switch** — before any state is read or written. Nothing is reserved,
   nothing is dialed.
2. **Locality** — a loopback run is never billed, so it is never blocked.
   Checked *before* pricing, so a local model the registry has never heard of
   still works. That is the entire point of local-first.
3. **Mode** — `off` skips metering entirely.
4. **Pricing** — a remote model the fabric registry cannot price is
   **refused**. `MeterError::UnpricedModel` names exactly what to do about it.
5. **Crash reaper** — releases holds abandoned by a dead client *before* the
   balance is read. A reaper failure is a warning, not a refusal: turning a
   housekeeping problem into an outage would be worse, and the balance check
   is still correct with stale holds present (it can only make it stricter).
6. **Hold** — reserve the worst case, refuse if it does not fit.

### Modes

| Mode | Blocks? | Measures? | Recorded |
|---|---|---|---|
| `enforce` (default) | yes | yes | yes |
| `warn` | no | yes | yes, as uncharged |
| `off` | no | no | yes, as not billed |

Both non-default modes are stamped into the settlement and into the
attestation, so **an uncharged run cannot produce a proof that implies it was
charged**. An escape hatch that leaves no trace is not an escape hatch, it is a
hole. `off` exists for a self-hosted deployment that pays for its own
inference, and is not a development convenience.

A malformed value is an **error**, never a fallback: falling back on
`MILO_CREDIT_MARKUP_BPS=20000` would quietly charge double, and falling back
on a malformed FX rate would quietly charge nothing.

---

## 6. One cap, two consumers

`--max-cost-micros` (and `MILO_MAX_COST_MICROS_PER_RUN`) is simultaneously:

* the run's `AutonomyBudget` ceiling — the agent stops at it, and
* the amount a metered run **reserves**.

Because it is one number, the enforced worst case and the held worst case
cannot drift, which makes `Settlement::capped` an unreachable state in a
correctly configured deployment rather than a silent overcharge path. (It is
still handled: the charge is clamped to the hold and the run is logged.)

`u64::MAX` is **refused** rather than read as "no cap". An uncapped metered run
reserves the entire balance and blocks every other run — a denial of service
the user could cause by accident.

A loaded `team_policy` may only **tighten** the cap, by minimum. `0` in
`ResourceLimits` means "no limit", so it is treated as "no policy opinion".

---

## 7. The ledger is tamper-evident

Every credit movement is hash-chained with domain separation
(`milo-credits-chain-v1`), and the balance must reconcile against the sum of
the deltas. Hand-editing `credits_micros` from `0` to `500_000_000` is a
one-line change to a JSON file — the chain makes it detectable.

`ChainVerdict` is deliberately **four**-valued. A `bool` would have to answer
`true` for a truncated or a pre-chaining ledger, which is precisely the quiet
over-claim this repository treats as a defect:

| Verdict | Meaning | `is_verified()` |
|---|---|---|
| `Verified` | every entry from genesis chains, hashes recompute, head matches, balance reconciles | `true` |
| `Truncated` | oldest entries evicted at `MAX_TRANSACTIONS`; the surviving suffix is internally consistent but its link to genesis is gone | **`false`** |
| `Unanchored` | the file predates chaining; its history is **not** claimed as verified. The chain starts at the next mutation. | `false` |
| `Broken` | a link, a hash, the head, or the balance disagrees. `reason` locates it. | `false` |

`Truncated` exists because of the `MAX_TRANSACTIONS = 500` eviction policy: a
bounded storage policy must not become an integrity claim.

---

## 8. The attestation carries the money claim

Before: the attestation held raw `cost_micros`, and the charge lived in a
different file. Nothing bound them, so a signed proof and a balance could
disagree.

Now every mutating desktop run adds two artifacts to the **signed** bundle:

* `credit_settlement` — the serialized `Settlement`: charge, quote, rate,
  margin, balance before and after, whether billed at all, and whether the run
  was free, local, `warn`-uncharged, or capped.
* `credit_policy` — the `MeterPolicy` fingerprint.

A customer can recompute the number, and a signer's key covers it.

A run that was **not** billed still produces a `Settlement` with
`charged_micros: 0` and an explicit `no_charge` reason. "We did not charge you,
and here is why" is a claim that has to be evidenced, not implied by silence.

---

## 9. Operator surface

```
milo credits status                    balance, holds, lifetime totals, integrity
milo credits verify                    recompute the chain; exit 8 on Broken OR Truncated
milo credits quote --cost-micros 1500000
                                        price a hypothetical run + the worst case it would reserve
milo credits grant --micros 5000000 --reason "support ticket 123"
                                        requires BOTH flags; recorded in the chained ledger
milo credits reap                      release holds abandoned by a crashed client
milo credits history [--limit 20]      what the runs actually cost, and what was refused
```

`quote` is pure — it writes nothing and holds nothing — and exists because a
metered run is *refused* unless it can reserve its whole worst case. Without
it, "can I afford this?" is only answerable by being refused.

`grant` requires an explicit amount **and** a non-empty reason. That refusal is
the only thing stopping a support tool from becoming a mint.

`reap`'s `0` means "use the policy TTL", not "release everything", and a
negative age is refused rather than clamped.

`history` reads the same `evidence/` directory the CLI and desktop write,
verifies it with the same `verify_bundle` the `evidence verify` command uses,
and lists settlements and refusals in one chronological list. If the bundle
does not verify it prints the verdict and exits `8` instead of quoting the
numbers. A refusal is printed with **no charge figure at all** — not `0` — so
"nothing was charged" and "you were refused" never look alike.

**The desktop shows the same history.** The app's billing card reads the
same evidence bundle the CLI does: the charges with their amounts, and
the refusals with their reason and **no figure at all**. The card also
used to say the balance only changes through purchases — which stopped
being true when runs became metered, and which would have told a
customer their balance never falls while it does.

`--dir` belongs to the `credits` command, not to its subcommands, so it goes
**before** the subcommand name: `milo credits --dir /srv/ledger history`.
`MILO_CREDITS_DIR` is the equivalent and is now honoured by the run path
too, so a ledger moved for an air-gapped deployment is the same ledger the
run spends from and the same one `history` reads.

**Small amounts are shown exactly.** Two decimals of a credit is 0.01 USD,
and a metered run routinely costs less than that — a reply priced in
micro-USD per million tokens lands in the low hundreds of micro. Where the
two-decimal form would round the amount away, the exact figure is printed
beside it: `charged 0.00 cr (286 micro)`, never a bare `0.00 cr` that
reads like a broken charge rather than a small one.

---

## 10. What is PROVEN, and how

Run these. Nothing below is a claim without the command.

| Claim | Command |
|---|---|
| `milo-core` compiles | `cargo check -p milo-core --lib --locked` |
| The metering rules hold (quote math, policy bounds, locality, fail-closed refusals, hold/settle/release, idempotency, tamper detection) | `cargo test -p milo-core --lib metering` |
| The evidence bundle is written and can be checked (layout, digest linking, refusals, signing, tamper detection, a broken chain is refused) | `cargo test -p milo-core --lib credit_evidence` |
| The credit CONTRACT holds from outside the crate (a second charge joins the first, a refusal carries no figure, a broken chain is refused, the cross-process lock is exclusive) | `cargo test -p milo-core --test credit_evidence_contract` |
| The wiring is real (money moves, refusals cost nothing, tampering is detected, holds are reaped, two runs cannot double-spend) | `cargo test -p milo-core --test metering_contract` |
| The CLI surface is honest (grant needs a reason, reap 0 releases nothing, a broken chain exits non-zero) | `cargo test -p milo-cli credits` |
| A real refused run leaves a bundle, and `history` reads it back without quoting a charge | `pwsh -File docs/verification/wp4d-e2e-refusal.ps1` |
| A real metered run leaves a settlement, and the hold, the release and the balance reconcile | `pwsh -File docs/verification/wp4d-e2e-settlement.ps1` |
| A SECOND run extends the credit history instead of replacing the first charge | `pwsh -File docs/verification/wp4d-e2e-twice.ps1` |
| A SIGNED bundle verifies against the matching key and is refused by a different one | `pwsh -File docs/verification/wp4d-e2e-signed.ps1` |
| A metered run produces a **NON-ZERO** charge that the evidence re-derives | `pwsh -File docs/verification/wp4d-e2e-charge.ps1` |
| The DESKTOP's credit wiring works, without a window | `cargo test -p milo-desktop --bin milo-desktop desktop_credit_tests` |
| TWO concurrent runs do not lose each other's charge | `pwsh -File docs/verification/wp4d-e2e-concurrent.ps1` |

Logs are written to `docs/verification/`.

**Status on 2026-10-19/21:** the `credit_evidence` row is green — 36/36,
rc=0 (`wp4d-core-36-tests-2026-10-21.log`). The `milo-cli credits` row is
green on the current source too — 15/15, rc=0
(`wp4d-cli-credits-tests-2026-10-21.log`), including the three `credits
history` tests and the ledger-path test. The billing row is green at
9/9 (`wp4d-core-billing-9-tests-2026-10-21.log`), the cross-process
lock at 4/4 (`wp4d-core-file-lock-4-tests-2026-10-21.log`), the metering
row at 51/51 (`wp4d-core-metering-51-tests-2026-10-20.log`), and the
desktop's own credit tests at 2/2
(`wp4d-desktop-credit-tests-2026-10-21.log`). `milo-cli --lib` and
`milo-desktop` both type-check
(`wp4d-cli-check-2026-10-19.log`, `wp4d-desktop-check-2026-10-21.log`).

**Two runs at the same time do not lose each other's charge.** The
ledger and the evidence bundle are read, changed and written back, and
that cycle is now guarded by a **cross-process** lock, not only by an
in-process mutex: a `milo` run in a terminal and the desktop app share
one ledger. Before the lock, two concurrent runs lost one charge — the
second writer's save overwrote the first's hold, so the first run's
settlement was refused and no charge record was left at all. Measured
by `wp4d-e2e-concurrent.ps1`, before and after.

**And the chain was driven end to end with the real binary**, not only
by tests: `docs/verification/wp4d-e2e-refusal.ps1` and
`wp4d-e2e-settlement.ps1` produce a live refusal bundle and a live
settlement bundle, which `credits history` reads back and
`evidence verify` correctly refuses to call verified while they are
unsigned (`wp4d-e2e-refusal-2026-10-20.log`,
`wp4d-e2e-settlement-2026-10-20.log`). `wp4d-e2e-twice.ps1` runs TWO
metered runs against one ledger and shows that the second EXTENDS the
credit history — both charges in the chain, both in `credits history`.
That script exists because the first version of the writer did the
opposite, and no unit test could see it. `wp4d-e2e-signed.ps1` mints a
key with the CLI's own keygen, signs both a refusal and a charge, and
shows `bundle verify: OK` (exit 0) with the matching public key and
`FAIL` (exit 1) with a different one — a verifier that can say YES, and
means it.

`milo doctor` now reports the credit state in the same command as the
rest of the health check: the balance, the ledger's chain verdict, and
whether the evidence bundle verifies.

Still unproven, stated plainly: a charge from a REAL cloud provider
(the live charge comes from a local stand-in provider reached over
this machine's own network interface — the endpoint is a stand-in, and
§14 of the verification record says exactly what that does and does
not cover), and a desktop run driven by a human clicking the button.
See `wp4d-refusal-evidence-2026-10-19.md` §5-§6 and §9-§15.

---

## 12. Launch checklist

Five commands, in this order. Each one answers a question an operator
has before letting anyone spend money.

| # | command | what it must print | if it does not |
|---|---|---|---|
| 1 | `milo doctor` | `credits: balance …, ledger credits: chain verified (…)` and `credits: evidence bundle verifies (N charge(s), M refusal(s), …)` | the ledger or the bundle is not what you think it is — **stop** and read `milo credits status` |
| 2 | `milo credits status` | the balance, the open holds, and the chain verdict | a broken chain means the balance file was edited; `milo credits verify` says where |
| 3 | `milo credits verify` | the chain reconciles, exit 0 | exit 8 — the ledger does not reconcile. Do not grant credits against it |
| 4 | `milo evidence verify --trust <pubkey>` | `bundle verify: OK`, exit 0 | exit 1 — the bundle is unsigned, or signed by someone you do not trust |
| 5 | `milo credits history` | every charge and refusal, newest first, each with a readable UTC time | exit 8 — the bundle does not verify; the numbers are deliberately not quoted |

**Read `doctor`'s two `credits:` lines, not its exit code.** The exit
code belongs to the Phase-1 proof gate, which is a different question:
on Windows it is `FAIL` out of the box, because the `network_boundary`
suite is Linux-only and `threat_model` is skipped when the workspace
has no `src/` directory. That is a documented platform gap, not a
money problem, and the two `credits:` lines are what say something
about the money. (Live transcript: `wp4d-launch-checklist-2026-10-20.log`.)

**Before the first real run**, set the signing key. Without it every
bundle is unsigned and step 4 can never say yes:

```
milo release keygen          # prints the public key; the secret goes to stderr
export MILO_SIGNING_KEY=<secret>
```

**Before the first real run**, decide where the ledger lives. If
`MILO_CREDITS_DIR` is set, the CLI *and* the desktop both spend from
it and write their evidence beside it; if it is not, they use the
platform data directory. One ledger, one history, whichever you choose.

**What "everything works" means here**, and what it does not:

* a refused run is refused with a reason, and the refusal is on disk;
* a charged run is charged, and the charge is on disk with the figures
  that produced it;
* the second run EXTENDS the history rather than replacing the first
  charge;
* a signed bundle verifies, and an unsigned one does not;
* a tampered bundle is refused by the writer, not extended.

What is still NOT demonstrated: a non-zero charge (the live runs
charged 0.00 cr because the provider call failed, and the agent's
usage counter had no price table for the unreachable model), and any
desktop run — the desktop writes through the same writer and compiles,
but a human has to click it.

---

## 11. Explicitly NOT claimed

* **The desktop WebView click path is UNVERIFIED.** The gate is in the Rust
  command; that a human sees the refusal card is not demonstrated headless.
* **No live Stripe checkout was exercised.** No grant in any test came from
  Stripe; `grant` is the operator path.
* **The FX rate and the margin are declared policy, not market data.**
* **The metering is not a payment processor.** It meters a local ledger that
  `confirm_and_grant` fills from a verified Stripe session. There is no card
  vault, no dunning, no proration, no refund workflow.
* **`Truncated` is not a pass.** A ledger whose prefix was deleted cannot be
  verified to genesis, and the tool says so.