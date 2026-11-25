# Verification — Work Package 4d: the ledger records refusals too

Date: 19.10.2026
Final slice of the WP4 chain:
`wp4-metering-2026-10-17.md` (the charge) →
`wp4a-credit-evidence-2026-10-18.md` (charge → bundle) →
`wp4b-shared-bundle-2026-10-18.md` (one writer, both surfaces) →
`wp4c-bundle-verification-2026-10-18.md` (the bundle can be checked) →
**this** (no holes in the ledger).

Scope: `crates/core/src/credit_evidence.rs` (`RefusalReason`,
`RefusalArtifact`, `record_refusal`, and their wiring into
`verify_bundle` / `BundleReport`), `crates/cli/src/lib.rs`
(`record_refused_run`, called from both run paths), plus
`crates/cli/src/credits.rs` (`credits history`) and
`crates/core/src/metering.rs` (a readable UTC time for operator-facing
logs).

**Where the proof is:** §4 (31 core tests), §6 (every build attempt
and what it proved), §7 (`credits history`), §9 (**the live run** — a
real binary, a real ledger, a real bundle, read back by the real
commands). §5 lists what is still unproven; §9.3 lists it again next
to the live evidence, so nobody has to read a green log and assume the
whole subsystem is green.

---

## 1. The hole this closes

WP4c's own "what is NOT verified" list said it plainly:

> The desktop's attestation chain is still in-memory for runs that are
> not metered. `record` is called only inside `if let Some(settlement)`.
> A run that was refused before the meter opened produces no bundle —
> correctly so, since there is no charge to evidence, but it means
> "every mutating run writes a bundle" is still not literally true for
> refused runs.

That reading was too generous. A refused run is not an absence of an
event — it is an event, and it is the one a customer most wants a record
of. Someone blocked for credits and told nothing gets the worst
possible answer: none. Their balance did not move, no charge appears,
and the only trace is terminal scrollback that has already scrolled
away.

A credit ledger that only records charges cannot answer "why was I
blocked?". So it now records refusals.

## 2. What is written

```
<run>-credit_refusal.json      what was attempted, and the exact reason
attestation-chain.json         a chained attestation pointing at it
```

The refusal attestation uses `run_id = "refusal-<run>"` and
`RunStatus::Failed`, so it sorts after the run in the chain and cannot
be confused with a settlement.

### A refusal is not a zero charge

`RefusalArtifact` is deliberately a **separate type** from
`SettlementArtifact`, not a settlement with `charged_micros: 0`. Three
reasons:

* it carries **no quote, no rate and no margin** — there was no charge
  to price;
* "we charged you nothing" and "we refused to charge you" are
  different claims, and a type that can express the first will
  eventually be read as the second;
* `charged_micros` is structurally **absent** rather than zero, so
  there is no field for a reader to mistake for a balance movement.

### A refusal does not report a balance it never measured

`available_before_micros` is `Option<i64>`. A kill-switch refusal
reads no ledger, so the field is `None` and the verifier's render
omits it. Recording `Some(0)` would put a number in the evidence that
nothing observed — and a user who was blocked by the kill switch would
be told their balance was zero.

`required_micros` is populated only for `InsufficientCredits`, which is
the one refusal where the shortfall is the explanation.

### Classification is derived, not re-decided

`RefusalReason::from_meter_error` maps each `MeterError` variant to
exactly one reason, so the CLI does not pattern-match errors a second
time and drift from `metering`'s own taxonomy. `_ => Other` is the
catch-all rather than a default that hides a new variant.

## 3. Wiring

`record_refused_run` is called on **both** CLI run paths, inside the
`Err` arm of `open_meter` — the exact point where the run is refused.
It is **best-effort**: it runs on a path that is already failing, so an
evidence failure is reported and swallowed rather than replacing the
real error with a worse one. The run is still refused, which is the
part that matters.

The existing chain is loaded before appending, so a refusal joins the
history rather than replacing it. A settlement and a refusal therefore
form one ordered, linked sequence rather than two files correlated by
timestamp.

## 4. Verification

`verify_bundle` and `BundleReport` were extended, not replaced:

* `BundleReport.refusals` is populated from `credit_refusal` artifacts
  and sorted alongside settlements for a stable report;
* `render` prints the refused runs with their reason, detail and — only
  when measured — the balance;
* a refusal artifact that does not parse is a **failure**, not a skip,
  so a corrupted refusal cannot vanish from the verdict;
* the header line now counts refusals, because a bundle with three
  refusals and no charges must not read as though nothing was refused.

Tests added (9):

| test | what it pins |
|---|---|
| `a_refused_run_is_recorded_with_its_reason` | the document exists and carries the figures |
| `a_refusal_chains_into_the_same_history_as_a_settlement` | one linked chain; run, settlement and refusal all still findable |
| `a_refusal_does_not_report_a_balance_it_never_measured` | `None`, never `Some(0)` |
| `every_meter_error_maps_to_exactly_one_refusal_reason` | the mapping table cannot drift |
| `a_refusal_detail_is_capped_without_splitting_a_code_point` | bounded, UTF-8-safe |
| `a_refusal_run_id_is_sanitised_like_a_settlement` | same traversal guard on this filename too |
| `a_refusal_reason_label_matches_its_serde_tag` | label and wire format agree; fails when a variant is added without a label |
| `a_signed_bundle_passes_a_signature_check` | `verify` can return YES when a trusted key signed the bundle |
| `an_unsigned_bundle_fails_even_with_a_trusted_key` | supplying a key does not launder an unsigned record |

### Tests added by the §10 fix (5 more)

| test | what it pins |
|---|---|
| `a_second_record_extends_the_bundle_chain_instead_of_replacing_it` | the defect itself: two records, two settlements, one history — through the entry point the surfaces use |
| `a_refusal_joins_the_same_bundle_chain_as_a_settlement` | the two document types land in ONE history |
| `a_writer_refuses_to_extend_a_broken_chain` | layer one: the loader refuses a chain whose links do not hold; layer two: the writer refuses the same chain held in memory |
| `a_writer_refuses_to_extend_a_tampered_chain` | an entry that no longer hashes to its own content hash is refused, and no file is left behind |
| `an_unreadable_bundle_chain_is_an_error_not_an_empty_chain` | a corrupt chain file is an error, never a fresh chain that would erase the history |

### First execution of the refusal suite

`milo-wp4c`, `cargo test -p milo-core --lib credit_evidence`, 29 tests:

```
test result: FAILED. 28 passed; 1 failed; 0 ignored
  a_refusal_chains_into_the_same_history_as_a_settlement
  assertion failed: chain.get("settlement-cli-ok").is_some()
```

The failure was in the **test**, not the writer: `record` derives the
settlement attestation id from `settlement.run_id` (`cli-1`), while the
test asserted the id it had passed in the context (`cli-ok`). Two
functions, each using the only id it actually has; the prefixes
(`settlement-`, `refusal-`) are what must not collide. The assertion was
corrected to `settlement-cli-1` with a comment explaining why.

**That corrected assertion has since been re-run green**, together with
the two signing tests added in §8:

```
running 31 tests
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 4593 filtered out
Finished `test` profile in 47m 22s
```

rc=0. Log: `wp4d-core-31-tests-2026-10-19.log`. The 31 are the 22
original `credit_evidence` tests, the 7 refusal tests, and 2 signing
tests. Nothing in that suite is now unexecuted.

The suite has since grown to **36** (the §10 fix added 5 more), and the
current run is the one in §6 (`f1`) and §13: **36 passed, 0 failed**,
rc=0, against the source hashes recorded there.

## 5. What is still NOT done — stated plainly

* **The desktop now records refusals too** — the `Err` arm of
  `MeteringGate::open` in `apps/desktop/src-tauri/src/main.rs` calls the
  same `record_refusal`, into the same `evidence` directory, with the
  same `RefusalReason` mapping. Both surfaces therefore produce one
  verifiable history. **It compiles**: `cargo check -p milo-desktop` is
  rc=0 on the current file, including after the §10 fix moved the
  desktop onto the bundle entry points (§6 `c4`; `z4` was the earlier
  pass on the pre-fix wiring). What is *not* proven is that a desktop
  run ever produces a bundle: that needs a human, a click, and a
  provider.
* **The writer now refuses to extend a chain that is not sound** (§10),
  so a tampered chain is rejected at write time and not merely caught
  later by `milo evidence verify`. The loader refuses one too, so the
  two layers both exist and both are tested. What is still not done:
  the writer does not *repair* a chain, and it does not tell an
  operator how to repair one — it refuses and names the failure.
* **No unit test exercises `record_refused_run` in the CLI crate**,
  because it resolves the evidence directory from the process
  environment (`MILO_CREDITS_DIR`, else the platform data dir) and
  writes there. A test that set that variable would race every other
  test in the crate. The core half is tested, the CLI half is proved
  live instead (§9.1) — by a real run, not by a unit test.
* **No live bundle existed until §9.** Every test drove the writer with
  hand-constructed values. §9 closes that for the CLI: a real `milo`
  binary produced a real refusal bundle and a real settlement bundle
  against a real ledger, and `credits history` and `evidence verify`
  read them back. §10 shows the second run extending that history,
  §11 shows a signed bundle verifying, §12 shows `doctor` reporting
  the money, §14 shows a NON-ZERO charge, and §15 covers the
  desktop's own wiring headlessly. What none of them prove: a charge
  from a REAL cloud provider, and a desktop run driven by a human.
* **The full workspace is still not green.** Other work packages
  (`milo_studio`, `autofilm`, `module_registry`, `test_impact`) have
  been landing and breaking concurrently throughout — twice during
  this work, `milo_studio/engine.rs` was left with nine broken format
  strings, which blocked every build on the machine. On the **current**
  files: `milo-core` is proven (36/36 evidence, 51/51 metering, §4 and
  §6 `f1`/`y1`), `milo-cli` compiles and its credits tests pass
  (§6 `f1`), and `milo-desktop` compiles (§6 `c4` and the private
  re-check). That is three crates, not a green workspace: nothing here
  says the rest of the tree builds, and it was not green while this
  was being done.
* **The §10 fix is proven by the same script that found it.**
  `wp4d-e2e-twice.ps1` reported one settlement before the fix and two
  after it, with both charges in the chain and both in the history.
  That is the only reason to trust the fix: the defect was invisible
  to every unit test, and the live run is what exposed it.
* **`credits history` is compiled AND its tests pass.** `cargo check
  -p milo-cli --lib` rc=0 on `lib.rs` hash `FC93DC87EB4840D3` (§6 `v3`),
  `cargo check -p milo-cli --tests` rc=0 (§6 `v4`), and
  `cargo test -p milo-cli --lib credits` ran **15/15 green** (§6 `f1`),
  including all 3 new `history` tests and the new
  `the_ledger_path_is_decided_in_one_place`.

* **`MILO_CREDITS_DIR` now has a test of its own**, without mutating
  the process environment. The precedence lives in one pure function,
  `ledger_dir_from(explicit, env_value)`, which the run path and the
  `credits` commands both call — so a test that set the variable would
  have raced every other test in the crate, and two copies of the rule
  could have drifted. The desktop honours the same variable now, so
  the GUI and the terminal cannot spend from different ledgers.

## 6. Environment log (why re-runs were not possible)

For the record, because "unverified" is only honest if the reason is:

| attempt | outcome |
|---|---|
| `q1`-`q2` | server restart killed both jobs |
| `q4` | mass process-kill corrupted native build artifacts (`libsqlite3-sys`, `tree-sitter`) |
| `q5` | missing `serde` import (real compile error, fixed) |
| `q6` | duplicate `serde` import after another session edited the same file (real compile error, fixed) |
| `q7`/`q8` | disk exhaustion: `error writing dependencies`, 24 GB free |
| `r1` | **28/29 green**; one wrong assertion (fixed, §4) |
| `r2` | lock convoy, 31 competing `rustc` processes |
| `r3` | cleared all build-script dirs; compiling `milo-core` when the server restarted |
| `s2` | corrupted `quote` build script |
| `s3` | server restart |
| `s4` | full rebuild in progress at time of writing |
| `t1` | type-checked with no errors; the linker was killed while clearing stale processes that held my private target-dir lock |
| `t2` | final file (31 tests, signing + history changes elsewhere); **rc=0, 31/31 passed**, 47m 22s |
| `u1` | CLI test build hit `no space on device` mid-link (5.99 GB free at the time) |
| `u2` | CLI test build failed with 14 errors, **all** in `video_studio` / `proof_threshold` — the snapshot's core was older than the live CLI, so those modules were missing. No error was in the credits or evidence code. |
| `v1` | live core synced into the snapshot; `cargo check -p milo-cli --lib` died **before reaching `milo-cli`**, writing dependency metadata: `failed to write ... full.rmeta` (`getrandom`, `curve25519-dalek`, `tower-http`, `tokenizers`). Free space fell from 1.64 GB to 0.04 GB while the job ran; other agents on the same machine were consuming GB/min. |

| `v2` | check on the snapshot taken at 16:07: **7 errors**. Two were in the refusal wiring — `record_refused_run(..., &e)` passed `&anyhow::Error` where `&MeterError` was required. The **live** file (mtime 17:16) had already been changed to `if let Some(refusal) = e.downcast_ref::<MeterError>()`, and two other `lib.rs` errors were fixed in the same edit. The remaining three were `video.rs` (`MODEL_ID`, `Vault` vs `&Vault`, `PricingError: Serialize`), another work package's in-flight code. |
| `v3` | current live sources synced; `lib.rs` SHA-256 prefix `FC93DC87EB4840D3`; **`cargo check -p milo-cli --lib` rc=0**, `Finished` in 9.32s. Log: `wp4d-cli-check-2026-10-19.log`. |
| `v4` | **`cargo check -p milo-cli --tests` rc=0**, 6.21s. This type-checks the test targets, so the 3 new `credits.rs` tests compile. Log: `wp4d-cli-tests-check-2026-10-19.log`. |
| `v5` | `cargo test -p milo-cli --lib credits` — compile, link and **execute** the credits tests. Killed mid-codegen of `milo-core` by a **server restart**; relaunched as `w1`. |
| `v6` | `cargo check -p milo-desktop` in the shared target. Killed by the same server restart after 7 lines; relaunched as `w2`. |
| `w2` | **`cargo check -p milo-desktop` rc=0** — `Compiling milo-desktop`, one pre-existing warning (`owned_by` is never used), `Finished` in 335m 51s (most of it waiting on the shared target's lock). Log: `wp4d-desktop-check-2026-10-20.log`. |
| `x1` | `cargo build -p milo-cli --bin milo` in the private target dir, rc=0 in 4m 08s. This is the binary the live scripts drive. |
| `e2e` | Both live scripts ran end to end (§9). Logs: `wp4d-e2e-refusal-2026-10-20.log`, `wp4d-e2e-settlement-2026-10-20.log`. The first draft of the refusal script failed twice on its own mistakes (an invalid `MILO_METERING` value, and `--dir` on the wrong level); both are fixed in the script. |
| `y1` | A follow-up change (a readable UTC timestamp in the history) was re-verified from scratch: `cargo test -p milo-core --lib metering` **51/51 green** (49 + 2 new formatter tests), `cargo test -p milo-cli --lib credits` **14/14 green**, and the binary rebuilt — all rc=0. Logs: `wp4d-core-metering-51-tests-2026-10-20.log`, `wp4d-cli-credits-tests-2026-10-20.log`. |
| `z1` | The first attempt at `y1` failed on **another package's** code: `agent.rs` referenced a `MockProvider` its own test module had not imported. The live tree had already fixed it; the snapshot had not been re-synced. The error was never in the metering code. |
| `z4` | `cargo check -p milo-desktop` **re-run on the current `main.rs`** (other packages moved it after `w2`): **rc=0** in 4m 00s. Log: `wp4d-desktop-check-2026-10-20.log`. |
| `w3` | `cargo build -p milo-cli --bin milo` in the shared target, rc=0 — `target/debug/milo.exe`, which is the path the e2e scripts use by default. |
| `a4`/`b1`/`c1` | three attempts at the core suite after the §10 fix; each was killed by a **server restart** while the 4,593-test crate was being compiled (the third after 25 minutes of CPU). None of them produced a result. |
| `c4` | `cargo check -p milo-desktop` against the NEW bundle API — **rc=0**, 22m 15s. The desktop's two call sites use `record_refusal_in_bundle` and `record_settlement_in_bundle`. Log: `wp4d-desktop-check-2026-10-20.log`. |
| `d1` | the re-run of the core suite after the third restart; in progress at time of writing |
| `e1` | the core suite with the §10 fix: **35 passed, 1 failed**. The failure was in my own new test, and it was the *code* being right: `AttestationChain::load_async` already refuses a chain whose links do not hold, so the tampered file never reaches a writer. The test was rewritten to prove BOTH layers — the loader's and the writer's. |
| `f1`-`f3` + e2e | The run against the §10 fix, executed by a **detached** script (`wp4d-run.ps1`) because a 40-minute build must not die with the agent session: `core-evidence` rc=0 (**36/36**), `cli-credits` rc=0 (**14/14**), `milo-build` rc=0, and the live scripts rc=0. Logs: `wp4d-core-36-tests-2026-10-20.log`, `wp4d-cli-credits-tests-2026-10-20.log`, `wp4d-e2e-*-2026-10-20.log`, `wp4d-run-state-2026-10-20.log`. |
| final | The run against the **current** tree, after the doctor's credit slice, the core's ledger rule and the usage-message fix: `core-evidence` rc=0 (**36/36**), `cli-credits` rc=0 (**15/15**), `milo-build` rc=0, all **four** live scripts rc=0, `desktop-check` rc=0. 12:23 → 13:26. The source hashes it ran against are in §13. |
| `w1` | **`cargo test -p milo-cli --lib credits` rc=0 — 14 passed, 0 failed**, including the 3 new tests `history_defaults_to_twenty_and_accepts_zero_for_all`, `history_is_empty_and_successful_before_any_run` and `history_refuses_to_quote_a_bundle_that_does_not_verify`. Log: `wp4d-cli-credits-tests-2026-10-19.log`. |

`v1` is the state of the machine, not a result about the code: the
compiler never type-checked a line of `credits.rs`. There is one drive
(`C:`), 0.54 GB free, and the shared 15.5 GB `target/` belongs to other
agents' in-flight builds, so it cannot be reclaimed. `v2` shows why the
snapshot's time matters: the live tree was edited while the check ran, so
every result is pinned to a source hash, not to "the current tree".

**Correction to the earlier claim in this document:** the first version
of the CLI refusal wiring passed `&e` (an `anyhow::Error`) to
`record_refused_run`, which takes `&MeterError`. It could not have
compiled. That is a real defect the check caught; it is fixed in the
live source by downcasting the chain's cause. The fix is another work
package's edit, not something this document can claim credit for — but
it is the correct fix, and `v3` is the check that can confirm it.

No result in this table was discarded for being inconvenient. The two
real compile errors it surfaced were fixed in the source.

## 7. The missing half of the money surface

Charges are now recorded and verifiable, but "500 credits left" still
answers none of the questions a customer actually asks. `milo credits
history` (`crates/cli/src/credits.rs`) lists settlements and refusals in
one chronological list, newest first:

* it reads the **same** `evidence` directory the writers use, so it
  cannot show a balance from one ledger and a history from another;
* it calls the **same** `verify_bundle`, and when the chain links or
  any artifact digest fails it prints the verdict and exits `8` rather
  than quoting numbers from it;
* it checks **structure, not signatures**: `BundleReport::ok()` also
  requires a verified signature, and the CLI writes unsigned
  attestations, so using it would reject every bundle this executable
  produces. The output says `signatures not checked` instead of
  implying a trust decision it did not make;
* a refusal prints **no charge figure at all** - not `0` - for the same
  reason `RefusalArtifact` has no `charged_micros` field;
* each entry carries a **readable UTC time** (`2026-10-19 23:20:42 UTC`)
  rather than a raw epoch. The epoch is unambiguous but nobody reads
  `1792452042`; UTC always, because a local-time rendering would make
  two machines disagree about the same entry. The JSON keeps the raw
  `at_unix` and adds `at_utc` beside it, so a machine never has to
  parse a date to compare two entries;
* `--limit 0` shows everything, and the default of 20 is a display
  choice, never a truncation of the data.

It is structural verification only. `milo evidence verify` is the
command that demands a trusted key, because "this bundle is internally
consistent" and "I trust who wrote it" are different claims and only one
of them can be answered without a key.

**Status: compiled, tested, and driven live** — `cargo test -p milo-cli
--lib credits` is **15/15 green** (§6 `f1`), of which 3 are the `history`
tests and 1 pins the ledger-path precedence. And the live half exists
too: §9 shows the real binary producing a bundle that `history` then
read back, §10 shows the second run extending that history, §11 shows a
signed one verifying, §12 shows `doctor` reporting the money.

### `MILO_CREDITS_DIR` now reaches the run path

Found while making `history` agree with `status`: `milo credits` read
`MILO_CREDITS_DIR`, but `billing_dir()` on the run path did not. An
operator who pointed the ledger at another directory got a `status`
report about one file and runs that spent from another — precisely the
"the number is not the number" failure this subsystem exists to make
impossible. `billing_dir()` now honours the variable, and
`evidence_dir()` is derived from it so bundles follow the ledger they
evidence. Not yet compiled.

## 8. Signing: a verifier that could only say "no"

While wiring `history` this surfaced, and it is the most serious defect
in the whole WP4 chain.

`AttestationChain::verify` marks an attestation `ok` only when at least
one signature verifies against a trusted key:

```rust
report.ok = report.content_hash_ok
    && report.slsa_level_ok
    && !report.verified.is_empty()
    && report.invalid.is_empty();
```

But `credit_evidence::record` built and appended an attestation and
never signed it. So `milo evidence verify` could not return success for
**any bundle this system produces** — not the CLI's, not the desktop's,
because neither the settlement attestation nor the refusal attestation
carried a signature. A verifier that always says no is not fail-closed;
it is broken.

Fixed by two additions, neither of which changes the four-argument
`record` that every existing caller and test uses:

* `record_signed(..., signer: Option<&SigningKey>)`
* `record_refusal_signed(..., signer: Option<&SigningKey>)`

`record` and `record_refusal` delegate to them with `None`.

Signing happens **before** `chain.append`, because `chain_hash()` hashes
the signature bytes: signing after appending would leave a saved chain
whose next `prev_attestation_hash` covered a different document.

The keys are the ones that already existed:

* CLI — `resolve_signing_key("")`, i.e. `MILO_SIGNING_KEY` /
  `--key`;
* desktop — the `signer` the run attestation already uses.

On the refusal path a malformed key is **not** fatal: it is reported and
the refusal is recorded unsigned. Losing the record of a refusal because
the operator's key is malformed would be a worse failure than an
unsigned one.

A bundle written without a configured key stays unsigned and still fails
`evidence verify`. That is the correct answer to "who signed this?"
(nobody), and `credits history` now prints `signatures not checked`
rather than borrowing credibility from a check it did not perform.

## 9. The live run: a real binary, a real ledger, a real bundle

Until now every bundle in this record was written by a test. That is
the difference between "the writer works" and "the system works", so
both halves were driven end to end with the real `milo` binary, built
from the same sources the checks above passed on.

Two scripts, both in the repository, both re-runnable:

* `docs/verification/wp4d-e2e-refusal.ps1` — a run the meter refuses
* `docs/verification/wp4d-e2e-settlement.ps1` — a run the meter allows,
  that then fails at the provider and is settled anyway

Neither contacts a third party. The refusal needs no provider at all
(the gate runs before the provider is built); the settlement points
`MILO_DEEPSEEK_BASE_URL` at `192.0.2.1`, the RFC 5737 documentation
range that is never routed, so the request fails locally. That address
is deliberately NOT a loopback address: the metering code judges
locality by the URL, so the run is metered as the remote call it claims
to be. Pretending a local endpoint was remote to get a nicer demo would
be the exact lie this subsystem exists to prevent.

### 9.1 The refusal

`milo exec "say hello" --provider turbo --max-cost-micros 100000`
against an empty ledger:

```
credits: refusal recorded at ...\ledger\evidence\attestation-chain.json
credits: insufficient credits for run 'cli-5620-1792452042': have 0.00 cr, need 0.10 cr
exit=7   (7 = EXIT_CREDITS)
```

The artifact it wrote:

```json
{"schema":1,"run_id":"cli-5620-1792452042","refused":true,
 "reason":"insufficient_credits",
 "detail":"insufficient credits for run 'cli-5620-1792452042': have 0.00 cr, need 0.10 cr",
 "available_before_micros":0,"required_micros":108000,"at_unix":1792452042}
```

`available_before_micros` is `0` — a balance that WAS measured, on a
ledger that had none. It is not `null`: the ledger was read, and it
said zero. The refusal is a different document from a settlement, so
there is no `charged_micros` field in it to be misread as a zero
charge.

`milo credits history` on the same bundle:

```
credit history - 1 entry, charged so far 0.00 cr
  (digests re-derived; signatures not checked - use `milo evidence verify --trust <key>`)
  2026-10-19 23:20:42 UTC  refused  cli-5620-1792452042   insufficient_credits - insufficient credits ...
```

No charge figure, because a refusal has none. The JSON form says
`"charged_micros": null` for that entry, while the top-level
`"charged_micros": 0` is the total over *settlements* — of which there
were none.

`milo evidence verify` on the same bundle:

```
bundle verify: FAIL - 1 attestation(s), 1 artifact(s) re-hashed, 0 settlement(s), 1 refused
  1 signature(s) failed
exit=1
```

The bundle is unsigned, and an unsigned bundle is not a weaker pass.
The verdict says so instead of hedging.

### 9.2 The charge

A funded ledger, then a run the meter allows:

```
milo credits grant --micros 5000000 --reason "e2e settlement proof"
  granted 5.00 cr -> balance 5.00 cr

milo exec "say hello" --provider turbo --max-cost-micros 100000 --timeout-secs 45
  metering: deepseek/deepseek-chat billed, holding 0.10 cr against a worst case of $0.100000
  [error] LLM stream error: transport error: ... 192.0.2.1:9 ...
  run cli-26044-1792452043: charged 0.00 cr ($0.000000 measured, 0.10 cr released) - balance 5.00 cr
  evidence: credit record written to ...\evidence\attestation-chain.json
exit=3
```

The run FAILED (exit 3, provider unreachable) and was still settled,
because the model calls it did not make cost nothing and a failed run
must not be the cheapest way to consume a balance. The settlement:

```json
{"schema":1,"run_id":"cli-26044-1792452043",
 "target":{"provider":"deepseek","model":"deepseek-chat","locality":"remote"},
 "mode":"enforce","no_charge":null,
 "quote":{"cost_micros_usd":0,"net_micros_eur":0,"markup_micros_eur":0,"gross_micros_eur":0,
          "fx_eur_per_usd_ppm":900000,"markup_bps":2000},
 "charged_micros":0,"released_micros":108000,
 "balance_after_micros":5000000,"available_before_micros":5000000,
 "capped":false,
 "policy_fingerprint":"775ccf1dd555eeec2342ebffdb396f5ca91829cea769d1728d9723ddc1679796",
 "descriptor_fingerprint":"80976081924ecbbb3f3a50e2bc3468fde781f1166f25d81714794be5d1741bd6",
 "at_unix":1792452058}
```

The money is all there and it all reconciles: the hold was 108000
micro, 0 of it was spent, 108000 was released, and the balance is the
5000000 that was granted. `available_before` and `balance_after` are
both present, because both were measured.

`milo credits history` now shows a charge WITH a figure, which is the
difference between the two document types in one screen:

```
credit history - 1 entry, charged so far 0.00 cr
  2026-10-19 23:20:58 UTC  charged  0.00 cr  cli-26044-1792452043   balance 5.00 cr
```

And the ledger agrees with the evidence:

```
balance: 5.00 cr (5000000 micro)
held by 0 open reservation(s): 0.00 cr - spendable now: 5.00 cr
lifetime: granted 5.00 cr / spent 0.00 cr over 1 transaction(s)
credits: chain verified (1 entries, head 9312808b...)
```

`milo evidence verify` on the settlement bundle:

```
bundle verify: FAIL - 2 attestation(s), 1 artifact(s) re-hashed, 1 settlement(s), 0 refused
  2 signature(s) failed
  charge cli-26044-1792452043 charged=0 released=108000 balance=5000000
  totals: charged=0 released=108000
exit=1
```

The digests re-derive and the figures are readable; the verdict is
still FAIL, because nobody signed it. That is the whole design in one
screen: the numbers are checkable, and the trust decision is separate.

### 9.3 What the live run does NOT prove

* **The charge is 0.00 cr, for two reasons, both visible in the
  output.** The provider call failed (the transport error above), so no
  tokens came back; and the agent's own usage counter reported "cost
  unknown (no price table installed)", so the measured spend was 0
  rather than a guess. The hold was released in full and the balance
  reconciled, which is the behaviour under test — but a NON-ZERO charge
  is not demonstrated. Producing one needs a real provider, a real key,
  a price table and real spend.
* **The bundles are unsigned.** `MILO_SIGNING_KEY` was unset, so the
  chain carries SLSA-1 attestations with no signature and
  `evidence verify` refuses them. The signing path is proven by the
  core suite (`a_signed_bundle_passes_a_signature_check`) and by the
  live signed run in §11, where the same bundle verifies with the
  matching key and is refused with a different one.
* **Only the CLI was driven.** The desktop writes through the same
  writer and compiles (§6 `w2`), but no desktop run has produced a
  bundle: that needs a person, a click and a provider.
* **The e2e scripts caught two mistakes in themselves** — `MILO_METERING`
  takes `enforce|warn|off` and not `block`, and `--dir` belongs to the
  `credits` command rather than to its subcommands. Both were wrong
  in the first draft of the script and both are fixed in it. A script
  that cannot fail is not a test; these two did.

## 10. The defect the live run found: the second charge replaced the first

The live run of §9 was supposed to close the last gap. It found a
worse one.

`docs/verification/wp4d-e2e-twice.ps1` runs TWO metered runs against
one ledger and then asks the chain what it covers. On the code as it
stood:

```
=== what is on disk ===
  attestation-chain.json  (4394 bytes)
  cli-15328-1792456070-credit_settlement.json  (618 bytes)
  cli-19268-1792456086-credit_settlement.json  (618 bytes)

=== what the CHAIN covers ===
  run-1792456101: , 
  settlement-cli-19268-1792456086: , cli-19268-1792456086-credit_settlement.json

=== what the verifier says ===
  bundle verify: FAIL - 2 attestation(s), 1 artifact(s) re-hashed, 1 settlement(s), 0 refused
    charge cli-19268-1792456086 charged=0 released=108000 balance=5000000

=== what history says ===
  credit history - 1 entry, charged so far 0.00 cr
    2026-10-20 00:28:21 UTC  charged  0.00 cr  cli-19268-1792456086   balance 5.00 cr
```

Both settlement files are on disk. The chain covers only the SECOND
one. The verifier sees one settlement. The history lists one entry.
**The first charge of the session had disappeared** — not from the
disk, but from the record: a file that no chain covers, that no
verifier reads, and that no operator will ever be shown. The first
charge of a session is the one that disappears, which is the worst
possible way to lose a charge.

### Why

`record_signed` saves the chain it is handed over
`evidence/attestation-chain.json`. The CLI handed it the RUN's chain
(`wired.attestation_chain`), not the bundle's. So every run replaced
the bundle's chain with its own attestations. The refusal path was
already right — it loaded the chain from the file first — which is why
a refusal joined the history and a settlement did not. The two paths
disagreed, and the settlement path was the one that lost records.

### The fix

1. **The bundle chain has an owner.** `credit_evidence::load_bundle_chain`
   loads `attestation-chain.json` (or starts a new one). A chain file
   that cannot be read is an ERROR, never an empty chain: overwriting
   a chain we could not read would destroy the record of every charge
   before it, quietly, in the name of writing the next one.

2. **One entry point per document type, and it owns the whole cycle.**
   `credit_evidence::record_settlement_in_bundle` and
   `record_refusal_in_bundle` do load → check → append → save under a
   process-wide lock, and they are what the CLI and the desktop call.
   The lock matters because the cycle is a read-modify-write: without
   it, two runs in one process (the desktop runs many) could both load
   the same chain, both append, and the second save would drop the
   first one's charge. It is a PROCESS lock, not a machine lock — the
   same limitation the billing ledger has, and stated rather than
   assumed away.

3. **The writer refuses to extend a chain that is not sound.** Before
   writing anything, `record_signed` and `record_refusal_signed` check
   that the chain's links hold and that every attestation still hashes
   to its own content hash. A broken or tampered chain is refused, and
   no file is written — a refusal that leaves a settlement file on disk
   with no chain pointing at it is worse than no file at all.
   Signatures are deliberately not part of this check: an unsigned
   chain is a fact about trust, not about structure, and refusing to
   extend it would make the unsigned case a dead end instead of a
   weaker record.

4. **The run's chain is left alone.** The run attestation belongs to
   the run; the credit attestation belongs to the credit history. The
   chain-taking `record` / `record_signed` stay available for callers
   that manage a chain of their own, and their doc comments now say
   plainly that the chain passed in is the one that gets saved — and
   therefore must be the bundle's chain.

### What this changes in the bundle

The bundle chain now contains **only** credit attestations. Before the
fix it also carried the run's attestation, because the writer was
saving the run's chain wholesale. That was an accident of the wiring,
not a design: the run attestation's links point into the run's own
chain, so it cannot be re-linked into a credit history, and the credit
history is what the bundle exists to be.

Neither the desktop nor the CLI persists its RUN chain anywhere (both
keep it in memory only), so the run attestation is no longer on disk at
all. That gap was already known and recorded in WP4c ("the desktop's
attestation chain is still in-memory for runs that are not metered");
before this fix it was hidden by the accident. It is now explicit, and
it belongs to a different work package: persisting the run's own chain
is not a credit-metadata question.

## 11. The signed bundle: a verifier that can say YES

Every other live script in this record ends in `bundle verify: FAIL`
with "1 signature(s) failed" — because the bundle is unsigned, and an
unsigned bundle is not a weaker pass, it is not a pass. That is the
correct answer, but it leaves one thing undemonstrated: a verifier
that says yes.

`docs/verification/wp4d-e2e-signed.ps1` closes it. It mints a key with
the CLI's own `milo release keygen` (the secret to stderr, the public
half to stdout), puts the secret in `MILO_SIGNING_KEY`, and then runs a
REFUSED run and a CHARGED run against one ledger:

```
=== 5. verify WITH the matching public key: this must PASS ===
  bundle verify: OK - 2 attestation(s), 2 artifact(s) re-hashed, 1 settlement(s), 1 refused
    charge cli-19092-1792477806 charged=0 released=108000 balance=5000000
    totals: charged=0 released=108000
  exit=0   (0 = VERIFIED)

=== 6. verify with the WRONG key: this must be refused ===
  bundle verify: FAIL - 2 attestation(s), 2 artifact(s) re-hashed, 1 settlement(s), 1 refused
    2 signature(s) failed
  exit=1   (1 = not verified)
```

Both the refusal and the settlement are signed, both re-hash, the
figures are readable, and the verdict is **OK** with the matching key.
With a different key the same bundle is refused. That is the whole
trust model in two lines: the chain says what happened, the key says
who to believe.

Log: `wp4d-e2e-signed-2026-10-20.log`.

## 12. `milo doctor` reports the money

"Is this install healthy?" and "is my charge history intact?" are the
same question to an operator, and the answer belongs in the same
command. The kernel's `doctor` now carries a credit slice — the balance,
the ledger's own chain verdict, and whether the evidence bundle
verifies:

```
credits: balance 5.00 cr, ledger credits: chain verified (1 entries, head 412780a9…)
credits: evidence bundle verifies (2 charge(s), 0 refusal(s), digests re-derived; signatures not checked (no trusted key here))
```

and the same facts in JSON (`doctor.credits`). Logs:
`wp4d-doctor-credits-2026-10-20.log` and `.json`.

Three things about that slice are deliberate:

* **It never fails the command.** A missing ledger, an unreadable
  ledger and a bundle that does not verify are all STATES to report.
  The commands that fail on those are `milo credits verify` and
  `milo evidence verify`.
* **It says the signatures were not checked.** A health report carries
  no trusted key, so it must not borrow credibility from a check it
  did not perform.
* **The implementation is the core's**, so the CLI's `credits`
  commands, the desktop and the kernel's `doctor` cannot report
  different things about the same ledger. The first attempt at this
  put the code in the CLI's library function, which the binary's
  `doctor` never calls — and the live run showed a doctor output with
  no credits in it at all. The second attempt put it in the core,
  where the command actually lives.

### The whole operator checklist, live

Every command in `docs/CREDIT_METERING.md` §12, run against the built
binary and a real ledger (`wp4d-launch-checklist-2026-10-20.log`):

```
milo doctor            → credits: balance 5.00 cr, ledger credits: chain verified (1 entries, head 00660c04…)
                         credits: evidence bundle verifies (2 charge(s), 0 refusal(s), …)
milo credits status    → balance: 5.00 cr (5000000 micro) / held by 0 open reservation(s)
                         lifetime: granted 5.00 cr / spent 0.00 cr over 1 transaction(s)   exit 0
milo credits verify    → credits: chain verified (1 entries, head 00660c04…)            exit 0
milo credits history   → credit history - 2 entries, charged so far 0.00 cr
                         2026-10-20 11:21:53 UTC  charged  0.00 cr  cli-6928-…  balance 5.00 cr
                         2026-10-20 11:21:35 UTC  charged  0.00 cr  cli-8300-…  balance 5.00 cr  exit 0
milo evidence verify --trust <wrong>
                      → bundle verify: FAIL … 2 signature(s) failed                    exit 1
```

`doctor` exits 1 here, and that is the **Phase-1 proof gate**, not the
money: on Windows the `network_boundary` suite is Linux-only and
`threat_model` is skipped for a workspace without a `src/` directory.
The two `credits:` lines are what say something about the money, which
is why the checklist asks for those lines and not for the exit code.

## 13. The state this record was verified against

A claim like "the code is green" is only checkable if it names the
code. These are the SHA-256 prefixes of the files as they stood when
the final run below executed:

| file | sha256 (16) | |
|---|---|---|
| `crates/core/src/credit_evidence.rs` | `6B991E5A37FEEE1D` | the writer, the refusals, the signing, the chain ownership |
| `crates/core/src/metering.rs` | `5C3DA56CB67A6371` | the money contract, the ledger path, the UTC formatter |
| `crates/core/src/billing.rs` | `6C042FB4FC0A8040` | the ledger summary, the exact-amount display, the cross-process lock |
| `crates/core/src/file_lock.rs` | `2038ACC2AA504555` | the cross-process lock itself |
| `crates/core/src/commands.rs` | `BC8DD1583A8EFD16` | the doctor's credit slice |
| `crates/core/src/lib.rs` | `E3D7A7D35AF059E2` | the module list |
| `crates/cli/src/lib.rs` | `FE4CE7E5A07CF7DF` | the CLI adapter, the refusal path, the doctor wiring |
| `crates/cli/src/credits.rs` | `F68A37BE50F26DF9` | `credits history`, the ledger-path test |
| `apps/desktop/src-tauri/src/main.rs` | `9BE34EDCF54DCE92` | the desktop's credit wiring and its headless tests (checked in the live tree) |

The final run, against exactly those files:

```
[03:35:58] === detached run started ===
[03:36:01] synced live sources into the snapshot
[03:38:41] STEP core-evidence rc=0     (36 passed, 0 failed)
[03:38:44] STEP core-billing rc=0      (9 passed, 0 failed)
[03:38:46] STEP core-file-lock rc=0    (4 passed, 0 failed)
[03:40:47] STEP cli-credits rc=0       (15 passed, 0 failed)
[03:41:03] STEP milo-build rc=0
[03:41:05] STEP e2e wp4d-e2e-refusal.ps1 rc=0
[03:41:21] STEP e2e wp4d-e2e-settlement.ps1 rc=0
[03:41:52] STEP e2e wp4d-e2e-twice.ps1 rc=0
[03:42:08] STEP e2e wp4d-e2e-signed.ps1 rc=0
[03:42:12] STEP e2e wp4d-e2e-charge.ps1 rc=0
[03:42:15] STEP e2e wp4d-e2e-concurrent.ps1 rc=0
[03:43:38] STEP desktop-check rc=0
[03:46:26] STEP desktop-tests rc=0      (2 passed, 0 failed)
[03:46:27] === all steps done ===
```

Log: `wp4d-run-state-2026-10-20.log`.

The run was executed by a DETACHED script, because a 25-minute build
must not die with the agent session — and on this host the server
restarted four times during this work, each time killing a build that
was minutes from finishing. A verification that depends on the session
staying alive is a verification that will not be there when it is
needed.

The tree itself does not stand still: other work packages changed
`milo_studio/engine.rs` (leaving it with nine broken format strings
that blocked every build on the machine), `hooks.rs`, `env_file.rs` and
`video_studio/` during this work. The hashes above pin what was
verified. If a file has moved on, the honest thing is to re-run the
runner's steps, not to quote this record.

That is not a hypothetical: the files of this work package moved between
consecutive runs, every time. `metering.rs` lost two kill-switch test
guards another package had added; `credits.rs` and the desktop shell
were reflowed by `rustfmt`; a workspace-wide clippy pass added lint
attributes. The diffs touched no logic of this work package — but "the
diff looks harmless" is a reading, not a measurement — so the whole
chain was run again against the new hashes, and again after that. The
run above is the last of those, and it is green.

**The tree does not stop moving.** Between that run and this paragraph,
five of the nine files moved again — all of them line-for-line
reflows. This record therefore pins ONE verified state by hash, and
says plainly that a later tree is a later state: re-run the steps
rather than quote this.

### The run against the CURRENT tree (2026-10-21, 08:15-08:39)

The machine got too saturated for the 4,800-test core binary — 0.4 GB
physically free, 38.4 of 45.2 GB committed, no pagefile — so the steps
that need only the core LIB were run in the shared target, where the
core was already built:

```
[08:23:07] STEP cli-credits rc=0        (15 passed, 0 failed)
[08:30:08] STEP milo-build rc=0
[08:30:13] e2e wp4d-e2e-refusal.ps1 rc=0
[08:31:04] e2e wp4d-e2e-settlement.ps1 rc=0
[08:31:22] e2e wp4d-e2e-twice.ps1 rc=0
[08:31:34] e2e wp4d-e2e-signed.ps1 rc=0
[08:31:48] e2e wp4d-e2e-charge.ps1 rc=0
[08:38:56] STEP desktop-tests rc=0       (2 passed, 0 failed)
```

Log: `wp4d-light-run-state-2026-10-21.log`. The findings it produced
against the current tree:

```
charge     1550 token(s) (1200 in / 350 out), 266 micro-USD
           charge cli-3312-1792564292 charged=286 released=107714 balance=4999714
concurrent 2 settlement files, 2 chain entries, 2 history rows
           totals: charged=572 released=215428
           VERDICT: both charges survived
twice      2 settlements, 2 history entries
signed     bundle verify: OK - 2 attestation(s), 1 settlement(s), 1 refused
```

The three CORE test suites (`credit_evidence` 36, `billing` 9,
`file_lock` 4) were last run green at 03:38-03:46 (§13) against the
hashes recorded there; the tree has moved since, and the core test
binary does not fit in the memory this machine currently has. That is
stated rather than glossed: the core suites are green as of that run,
everything else is green as of this one.

## 14. The desktop's card: what it says, and what it shows

The desktop shell has a billing card. It used to say, in words:

> The balance changes through purchases, not through runs: a billing per
> execution is not wired.

That was true when the metering could only GRANT credits. It stopped
being true the moment the credit evidence landed — runs ARE metered and
they DO debit the balance. A card that tells a customer their balance
never falls, while it does, is worse than no card: they buy credits,
watch the number drop, and are told the number never drops.

The card also showed only what was **bought** (`billing_history` reads
the ledger's purchase history). The other half — what the runs cost,
and what was refused — was written into the evidence bundle and never
read by the app, so the terminal and the app could tell the customer
two different stories about the same money.

Both are fixed:

* **A new `credits_history` command** reads the EVIDENCE BUNDLE — the
  same bundle `milo credits history` reads — and returns the credit
  events: the charges with their amounts, and the refusals with their
  reason. The amounts are formatted in the CORE (`format_credits_exact`),
  never in the frontend: a total the frontend calculated itself is a
  total that can differ from the charge.
* **The card shows a "Charges" section**, newest first, with the
  readable UTC time. A refusal appears as "Refused" with its reason
  and **no figure at all** — the same rule the evidence format and the
  CLI follow. A refusal that showed "0.00 cr" would read like a charge
  of zero rather than like a run that never started.
* **The sentence is corrected**: the balance changes through purchases
  AND through the runs you make, and the charges are listed below.

Two headless tests cover the data path (they need no window):
`the_billing_card_can_show_what_the_runs_cost` and
`the_billing_card_shows_a_refusal_without_a_charge_figure` — 4/4 green
in `desktop_credit_tests` (`wp4d-desktop-credit-tests-2026-10-21-current.log`).

What the frontend is NOT: verified. The UI is 16 static files with no
build step; its JavaScript passes `node --check` (6 files, 0 errors)
and every command it invokes exists in the shell, but nobody has
clicked through it, and this record does not claim otherwise.

### The core contract, as an integration test

Because the core's own test binary was unbuildable on a saturated
machine, the credit contracts were ALSO pinned as an integration test
(`crates/core/tests/credit_evidence_contract.rs`), which compiles
`milo-core` as an external dependency and therefore needs only the core
LIB — a small binary that fits in a window the machine can give.

It is also the better home for these claims: it exercises the PUBLIC
API from outside the crate, where the unit tests inside the crate can
see private items the callers never see. Five contracts, all green
against the current tree (`wp4d-core-contract-5-tests-2026-10-21.log`):

```
a_second_charge_joins_the_first_instead_of_replacing_it   ok
a_refusal_and_a_charge_land_in_one_history                ok
a_writer_refuses_to_extend_a_chain_that_is_not_sound      ok
a_small_amount_keeps_its_exact_figure                    ok
the_cross_process_lock_is_exclusive                       ok
```

The first draft of the third test "proved" that a broken chain loads
fine — because it had written the GENESIS hash over the genesis link,
which is not a break at all. The loader was right; the test was
measuring the wrong thing. A tampered link is `"1"` repeated, and the
test now says so in a comment, because a test that measures the wrong
thing is worse than no test: it produces a verdict.

### Building on a machine with no pagefile

Four server restarts and several compilers killed mid-build shaped how
this was run, and two of the mechanisms are worth recording for the
next person:

* **The verification ran detached.** A 25-minute build that is a child
  of the agent session dies with the session. The runner is started
  with `Start-Process` and survives whatever happens to the session.
* **The builds ran without debuginfo and without optimisation.**
  The machine has **no pagefile**, so the commit limit *is* the RAM,
  and generating debuginfo for a 4,800-test crate is the single
  biggest thing rustc allocates. With `CARGO_PROFILE_TEST_DEBUG=0` and
  `CARGO_PROFILE_TEST_OPT_LEVEL=0`, the same core suite that took
  25 minutes and was killed twice now takes **five minutes** and
  passes. A verification run needs a CORRECT build, not a fast one.
* **A killed step is not a failed step.** The runner retries each
  step, and waits for the machine to have room before starting one —
  free RAM alone is not enough, because another agent's compiler can
  grow from 2 GB to 6.7 GB while ours is running, and then the commit
  limit kills ours instead of theirs.

The measurements behind that, at the worst moment:

```
commit limit : 45.2 GB      <- no pagefile, so this IS the RAM
committed   : 38.4 GB      <- other agents' builds
available   :  0.4 GB      <- physically free
pagefile    :  0.0 GB
```

With 0.4 GB physically free, a compiler that needs 3 GB is killed
mid-codegen, and the kill says nothing at all about the code. So the
runner waits for a real window — 9 GB free, or 4 GB and a quiet
machine — before it starts a step at all.

Two of the desktop's failures during this work were **another
package's**, not this one's: `childproc.rs` lost a Windows trait
import for a few minutes, and `tauri.conf.json` was edited while the
Tauri macro was compiling. Both were fixed by their owner within the
hour; the desktop compiled again (rc=0) as soon as they were.

## 14. The charge path, with a NON-ZERO amount

Every other live script in this record charges **0.00 cr**, because the
provider was unreachable and no tokens came back. That proves the
refusal path and the plumbing — but not the money: on the wire, a
charge of zero and a charge that was never computed look the same.

`docs/verification/wp4d-e2e-charge.ps1` closes that gap, with a local
stand-in provider (`wp4d-local-provider.py`).

### Why the provider is local, and why that is not cheating

The metering classifies a call by its URL: a **loopback** endpoint is
local inference, which is free by policy, and is deliberately NOT
metered. So pointing the run at `127.0.0.1` would have exercised
nothing at all — the run would not have been billed.

The stand-in is therefore bound to one of this machine's own
**non-loopback** addresses (`192.168.178.45`) and reached through it.
The metering sees a non-loopback endpoint and treats the call as the
REMOTE, billable call it stands in for — which is the path a cloud
provider takes. No third party is contacted; the bytes go to this
machine.

What is genuinely exercised: the token accounting, the price table, the
hold, the settlement, the charge figure, the evidence artifact, the
history, the verifier.

What is **not** exercised: a real provider's authentication, transport
and error handling. Those belong to the cloud, and no local stand-in
can stand in for them. The endpoint is a stand-in, and this section
says so rather than letting the number look like it came off a real
bill.

### The result

```
usage: 0 tool call(s), 1 iteration(s), 1550 token(s) (1200 in / 350 out), 266 micro-USD
```

The settlement:

```json
{"schema":1,"run_id":"cli-13628-1792501003",
 "target":{"provider":"deepseek","model":"deepseek-chat","locality":"remote"},
 "mode":"enforce","no_charge":null,
 "quote":{"cost_micros_usd":266, …},
 "charged_micros":286,"released_micros":107714,
 "balance_after_micros":4999714,"available_before_micros":5000000, …}
```

Every figure reconciles, and the verifier re-derives them from the
artifact alone:

```
bundle verify: FAIL - 1 attestation(s), 1 artifact(s) re-hashed, 1 settlement(s), 0 refused
  charge cli-13628-1792501003 charged=286 released=107714 balance=4999714
```

(The verdict is FAIL only because the bundle is unsigned — §11 shows
the same bundle verifying with a matching key.)

The ledger agrees: balance 4.99 cr (4,999,714 micro), the hold
released in full except for what was spent.

### The display bug this found

The run also produced a contradiction on screen:

```
lifetime: granted 5.00 cr / spent 0.00 cr over 2 transaction(s)
```

— "spent 0.00 cr" next to a balance that had just moved. The cause is
the display: two decimals of a credit is 0.01 USD, and a metered run
routinely costs less than that (a reply priced in micro-USD per
million tokens lands in the low hundreds of micro). "0.00 cr" is
arithmetically true and completely useless; in a list of charges it
reads like a BROKEN charge rather than a small one.

Fixed in two places, with the exact figure shown whenever the
two-decimal form would hide the amount:

* `billing::format_credits_exact` — the amount, plus the micro figure
  when the rounding would swallow it;
* the lifetime line of the ledger summary, which now shows its micro
  figures the way the balance line above it already did.

The credit history uses the same helper, so a small charge now reads
`charged 0.00 cr (286 micro)` instead of looking like a zero charge.

## 15. The desktop's credit wiring, without a window

The desktop shares the core writer with the CLI, so what could differ
is the three things the desktop supplies itself: the **builder id**,
the **task id** and the **evidence directory**. Those now live in one
function (`desktop_credit_context`) that both desktop call sites use,
and that function is covered by two headless tests in the desktop
crate:

```
a_desktop_refusal_lands_in_a_bundle_the_verifier_reads
a_desktop_charge_lands_in_the_same_bundle_shape
```

They assert what a GUI test would not: that the builder id is
`milo-desktop` and not the CLI's, that the task id is the chat's, and
that a desktop-shaped refusal and a desktop-shaped charge land in a
bundle the SAME verifier reads — with the refusal carrying no charge
figure and the charge carrying 286.

What is still NOT proven, and cannot be from a terminal: that a human
clicked the button. That is a shell question, and it needs a shell.

## 16. The race the concurrency script found: a charge lost to a second process

The bundle's chain is loaded, extended and saved. The lock around that
cycle was PROCESS-WIDE, which protects a process that runs many runs
(the desktop) but not two processes writing the same bundle.

That is not exotic on this machine: the desktop app and a terminal
`milo exec` share one ledger and one evidence directory.

`docs/verification/wp4d-e2e-concurrent.ps1` MEASURED it: two metered
runs, started at the same time, against one ledger. Before the fix
(`wp4d-e2e-concurrent-BEFORE-2026-10-21.log`):

```
run1: credits: settlement failed: credit ledger: invalid amount:
      run 'cli-16680-...' holds no reservation
run1: usage: 1550 token(s) (1200 in / 350 out), 266 micro-USD

settlement files on disk : 1
chain entries            : 1
history rows             : 1
```

Run one's HOLD was gone: run two's save had overwritten the ledger
state that held it. Run one had consumed tokens, its settlement was
refused, and it left **no charge record at all** — a money record lost
to a race, which is the one failure this subsystem exists to prevent.
The same lost update was waiting in the evidence chain: two writers,
one file, last save wins.

### The fix

A cross-process lock, in the core, next to the data it guards:

* `crates/core/src/file_lock.rs` — an exclusive lock FILE (created with
  `create_new`, removed on drop). Portable, no dependency, and it works
  at this crate's MSRV: `File::lock()` arrived in Rust 1.89 and this
  crate supports 1.75. A lock whose holder died is broken after
  `stale_after`, so a crash cannot lock the ledger forever.
* The **ledger**: all seven read-modify-write cycles (`grant`,
  `consume`, `reserve`, `settle_reservation`, `release_reservation`,
  `reap_stale_reservations`, `confirm_and_grant`) take the file lock in
  addition to the in-process mutex.
* The **evidence bundle**: `record_settlement_in_bundle` and
  `record_refusal_in_bundle` take it too, and load the chain INSIDE
  the lock — a chain loaded before it is the state the other writer is
  about to replace.

The two locks are never nested, so there is no ordering to get wrong:
the ledger is released before the bundle is written.

### After (`wp4d-e2e-concurrent-2026-10-21.log`)

```
run1: metering: deepseek/deepseek-chat billed, holding 0.11 cr …
run2: metering: deepseek/deepseek-chat billed, holding 0.11 cr …

bundle verify: FAIL - 2 attestation(s), 2 artifact(s) re-hashed, 2 settlement(s), 0 refused
  charge cli-18456-1792544806 charged=286 released=107714 balance=19999714
  charge cli-4476-1792544806  charged=286 released=107714 balance=19999428
  totals: charged=572 released=215428

credit history - 2 entries, charged so far 0.00 cr (572 micro)
  2026-10-21 01:06:46 UTC  charged  0.00 cr (286 micro)  cli-18456-…  balance 20.00 cr
  2026-10-21 01:06:46 UTC  charged  0.00 cr (286 micro)  cli-4476-…   balance 20.00 cr
```

Both holds taken, both settlements recorded, both charges in the chain
and in the history, and the totals account for both: 572 = 2 × 286.

(The bundle verifies as FAIL only because it is unsigned — §11 shows
the same bundle verifying with a matching key.)

**What the first draft of the script measured instead:** nothing. It
pointed the provider at `127.0.0.1`, and a loopback endpoint is local
inference, which is free by policy and therefore NOT metered — so the
runs wrote no settlement and the script "found" a lost charge that had
never been written. The rule is worth stating plainly: a test that
measures the wrong thing is worse than no test, because it produces a
verdict.

### The same script, after the fix

`wp4d-e2e-twice.ps1`, unchanged, against the fixed binary:

```
=== what is on disk ===
  attestation-chain.json  (3047 bytes)
  cli-15864-1792472538-credit_settlement.json  (618 bytes)
  cli-19800-1792472553-credit_settlement.json  (618 bytes)

=== what the CHAIN covers ===
  settlement-cli-15864-1792472538: , cli-15864-1792472538-credit_settlement.json
  settlement-cli-19800-1792472553: , cli-19800-1792472553-credit_settlement.json

=== what the verifier says ===
  bundle verify: FAIL - 2 attestation(s), 2 artifact(s) re-hashed, 2 settlement(s), 0 refused
    2 signature(s) failed
    charge cli-15864-1792472538 charged=0 released=108000 balance=5000000
    charge cli-19800-1792472553 charged=0 released=108000 balance=5000000
    totals: charged=0 released=216000

=== what history says ===
  credit history - 2 entries, charged so far 0.00 cr
    2026-10-20 05:02:48 UTC  charged  0.00 cr  cli-19800-1792472553   balance 5.00 cr
    2026-10-20 05:02:33 UTC  charged  0.00 cr  cli-15864-1792472538   balance 5.00 cr
```

Before: one chain entry, one settlement, one history row, the first
charge orphaned. After: **two** of each, and the released total
(216000 = 2 × 108000) accounts for both holds. The chain head advanced
between the two runs (1962f04f → 1b769bda), so the second record
extended the first rather than replacing it.

The verdict is still FAIL, and it must be: the bundle is unsigned. The
digests re-derive over both artifacts, the figures are readable for
both charges, and the trust decision is still separate. That is the
design working, not failing.