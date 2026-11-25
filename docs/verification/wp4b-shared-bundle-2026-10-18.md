# Verification — Work Package 4b: one bundle writer, both surfaces

Date: 18.10.2026
Continues `wp4-metering-2026-10-17.md` (the charge) and
`wp4a-credit-evidence-2026-10-18.md` (the charge becomes evidence).

Scope: `crates/core/src/credit_evidence.rs` (new),
`crates/cli/src/lib.rs` (now a thin adapter),
`apps/desktop/src-tauri/src/main.rs` (the charge is finally persisted).

Reproduce with:

```
cargo test -p milo-core --lib credit_evidence::
cargo test -p milo-core --lib metering::
cargo check -p milo-cli
cargo check -p milo-desktop
```

Raw logs: `wp4b-credit-evidence-core-2026-10-18.log`,
`wp4b-desktop-baseline-2026-10-18.log`.

---

## 1. Why this package exists

WP4a put the bundle writer in `crates/cli`. That was the wrong home,
and the tree said so immediately:

* the desktop shell meters runs too, and had its own inline copy of the
  same idea — so a bundle written by one surface and a bundle written by
  the other would not have been the same format;
* the layout, the digest linking, the chaining and the path-traversal
  guard were only reachable from the CLI's test binary, which is not
  where evidence code gets tested.

This moves all of it into `milo-core::credit_evidence`, next to
`metering`, and reduces the CLI to an adapter that answers two questions
the core must not: *where* does this surface put a bundle, and *who*
built the run.

Roadmap item 10 — "ein einziger, dokumentierter Enforcement-Pfad" —
applied to the evidence path.

## 2. What the desktop was doing

The desktop already attached the settlement to its attestation, which
was further along than the CLI had been:

```rust
if let Some(s) = settlement.as_ref() {
    builder = builder.with_artifact(Artifact::from_bytes("credit_settlement", &bytes));
}
```

So it had the same two defects, and they are related:

1. `Artifact::from_bytes` stores a **digest, not content**. The desktop
   could prove the charge had not been *altered* and still could not
   tell a verifier what was *charged*.
2. `state.attestation_chain` was never saved. Grep across the desktop
   for `.save(` found exactly three hits — the signing key, a loaded
   file, and the evidence store. The chain itself was appended to and
   then discarded with the process.

The desktop's ordering was actually better than the CLI's: it built its
attestation *after* the settlement existed, so no second attestation was
needed for the run itself. Only the settlement content and the
persistence were missing.

## 3. What changed

```rust
if let Some(settlement) = settlement.as_ref() {
    let ctx = milo_core::credit_evidence::CreditContext { … };
    let mut chain_guard = chain.lock().await;
    match milo_core::credit_evidence::record(
        &mut chain_guard,
        &billing_dir.join("evidence"),
        &ctx,
        settlement,
    ).await {
        Ok(path) => tracing::info!("credits: evidence bundle written to {}", path.display()),
        Err(e) => {
            // Never swallowed.
            tracing::error!("credits: evidence bundle not written: {e:#}");
            bridge_clone.push_warning(format!("credits: evidence not recorded: {e}")).await;
        }
    }
}
```

`CreditContext` is passed explicitly rather than read out of a live
agent or machine, so the bundle records what the run *was*, not whatever
an object happens to hold at the moment the run finishes.

A failure here surfaces in the UI as a warning rather than being
swallowed: an unrecorded charge is a charge nobody can audit, and a
silent failure would turn "we record every charge" into a claim again.

The bundle lands in the same `<account>/evidence/` directory the CLI
uses, with the same file names, so one verifier reads both.

## 4. The second artifact: the policy fingerprint

The desktop recorded the fingerprint as its own `"credit_policy"`
artifact; WP4a's CLI writer did not. Since the fingerprint is what binds
a charge to a rate, and a charge that cannot be tied to a rate is not
checkable, the shared writer now emits both:

* `credit_settlement` — the numbers, written to a file;
* `credit_policy` — the fingerprint, so a verifier can read the rate
  without re-parsing the money.

Two tests pin it: one asserts the fingerprint digest matches the
fingerprint, one asserts a forged settlement file no longer matches the
digest its attestation recorded.

## 5. Results

All four gates green, each verified from the attached log:

| gate | result |
|---|---|
| `cargo test -p milo-core --lib metering::` | **49 passed / 0 failed** |
| `cargo test -p milo-core --lib credit_evidence::` | **11 passed / 0 failed** |
| `cargo test -p milo-cli --lib` | **26 passed / 0 failed** |
| `cargo check -p milo-cli` | **0 errors, 0 warnings** |
| `cargo check -p milo-desktop` | **0 errors**; 5 warnings, all pre-existing (identical to the baseline log) |

Raw logs: `wp4b-metering-2026-10-18.log`,
`wp4b-credit-evidence-core-2026-10-18.log`, `wp4b-cli-tests-2026-10-18.log`,
`wp4b-cli-check-2026-10-18.log`, `wp4b-desktop-check-2026-10-18.log`,
and the pre-change `wp4b-desktop-baseline-2026-10-18.log`.

`crates/cli` is warning-free. Two warnings that were present on the way
in are gone: `std::path::PathBuf` and `milo_core::bootstrap::env_keys`
were both over-qualified given what the file already imports. One
attempt to fix a warning made it worse — importing
`milo_core::metering::Settlement` made every *other*
`milo_core::metering::…` in the file an unnecessary qualification, so
the import was reverted and the qualified paths kept. Recorded because
it is the kind of thing that looks like a fix and is a regression.

### The 11 `credit_evidence` tests

Written as a third party would perform them — read the bytes off disk,
recompute, compare:

| test | failure it would catch |
|---|---|
| `the_bundle_is_written_and_readable_by_a_third_party` | the bundle not being written, or the settlement not parsing back |
| `the_recorded_digest_matches_the_file_on_disk` | the recorded digest drifting from the file |
| `a_tampered_settlement_file_is_detectable_against_the_recorded_digest` | a forged charge passing the digest check |
| `the_policy_fingerprint_is_recorded_alongside_the_charge` | the rate not being bound to the charge |
| `the_run_attestation_is_not_displaced_by_its_settlement` | the settlement shadowing the run record |
| `stripping_the_settlement_changes_the_head` | head-hash equivalence after removal |
| `an_uncharged_run_is_still_evidenced` | an uncharged run producing no evidence |
| `a_traversal_run_id_cannot_escape_the_bundle_directory` | a write outside the bundle |
| `a_degenerate_run_id_still_yields_a_usable_name` | a sanitiser returning `.`/`..`/empty |
| `an_ordinary_run_id_is_left_readable` | over-aggressive sanitising |
| `the_bundle_names_are_distinct_per_run` | two runs colliding on one file |

The eight CLI-local duplicates of these were **deleted**, not left to
drift. The CLI retains one note pointing at where the tests now live.

## 6. The chaining guarantee, restated precisely

Carried over unchanged from WP4a, because it is the part most likely to
be over-claimed:

* **It does buy:** a verifier holding a head hash cannot be handed a
  chain with the settlement removed and be told nothing is owed. The
  heads differ and the difference is checkable.
* **It does not buy:** infallible truncation detection. A chain with its
  last attestation deleted is still internally consistent —
  `validate_links()` returns `None` for it. Catching that needs an
  external anchor for the head, which this does not provide and does not
  claim.

`stripping_the_settlement_changes_the_head` asserts the head difference
and asserts internal consistency at the same time, so the test cannot be
mistaken for a stronger claim than the code makes.

## 7. What is deliberately NOT claimed

* **No live end-to-end run.** The tests drive `record` with a real
  `Settlement` against a real temp directory. They prove the bundle is
  written, readable, digest-consistent and chained. They do not prove a
  live `milo exec` or a live desktop run produces one, which needs a
  provider.
* **The desktop's attestation chain is still in-memory for runs that are
  not metered.** `record` is called only inside
  `if let Some(settlement)`. A run that was refused before the meter
  opened produces no bundle — correctly so, since there is no charge to
  evidence, but it means "every mutating run writes a bundle" is still
  not literally true for refused runs.
* **No signing of the settlement attestation by a release key.** The
  desktop has an optional signer on its run attestation; the settlement
  attestation inherits the chain's hashing, but this package does not
  introduce signing of its own.
* **`--json` consumers see no change.** The bundle write reports on
  stderr only.