# Verification — Work Package 4a: the charge becomes evidence

Date: 18.10.2026
Continues `wp4-metering-2026-10-17.md`. Same money path, one layer up:
WP4 made the charge *correct and enforced*; WP4a makes it *evidence*.

Scope: `crates/core/src/metering.rs` (the artifact contract),
`crates/cli/src/lib.rs` (`record_credit_evidence`, the bundle writer,
the filename guard, and the two run paths that call it).

Reproduce with:

```
cargo test -p milo-core --lib metering::
cargo test -p milo-cli  --lib
```

Raw logs: `wp4a-metering-tests-2026-10-18.log`,
`wp4a-cli-tests-2026-10-18.log`.

---

## 1. The defect this closes

`settle_meter` returned a `Settlement` and every caller **discarded it**:

```rust
if let Err(e) = settle_meter(l, usage.cost_micros).await {
    eprintln!("credits: settlement failed: {e}");
}
```

One line reached stderr and the value was dropped. Meanwhile
`metering.rs` states, as design contract #6:

> Every settlement carries the policy fingerprint, the quote inputs, and
> the ledger read-back, so it is independently checkable from the
> evidence bundle.

No evidence bundle contained one. A customer disputing a CLI charge had
terminal scrollback and nothing else.

Worse, the machinery to do better already existed and was unused.
Verified by grep across `crates/core`, `crates/cli` and the desktop
shell:

| symbol | production callers before |
|---|---|
| `AttestationChain::save` / `save_async` | **0** |
| `AttestationChain::load` / `load_async` | **0** (only `#[cfg(test)]`) |
| `AttestationChain::append` | 1 (`agent_wiring_v2::build_attestation`) |

So a run built a signed, hash-chained `AttestationChain` in memory —
with the machinery to verify it — and threw it away when the process
exited. Same failure shape as `billing::consume`: the capability exists,
nothing calls it. This is roadmap item 3's headline claim ("every
mutating run produces a complete, signed evidence bundle") being false
on the CLI surface.

## 2. What is now written

One call, `record_credit_evidence`, on both run paths — completion and
Ctrl-C:

```
<MILO_DATA_DIR>/Milo/evidence/
  <run>-credit_settlement.json     the numbers, canonical form
  attestation-chain.json           the signed, hash-chained record
```

### Two files, not one — and why

`Artifact` stores a **digest**, not content:

```rust
pub struct Artifact { name, path: Option<String>, digest: String,
                      size_bytes: u64, media_type: Option<String> }
```

`Artifact::from_bytes` SHA-256s the bytes and throws them away. An
artifact carrying only the settlement's digest would prove the charge
has not been *altered* while telling a verifier nothing about what was
*charged* — and a credit dispute is exactly the case where the amount
must be readable.

So the content is written as a file and referenced by
`(name, path, digest, size_bytes)`. The attestation commits to the
bytes; the file supplies them. `the_settlement_artifact_points_at_the_
written_file` recomputes the SHA-256 from the file on disk and asserts
it equals the recorded digest, so the reference cannot dangle.

### Chained, not adjacent

The settlement attestation's `prev_attestation_hash` is the **run
attestation's own hash**, so removing the charge changes the chain head
and `validate_links` no longer yields the original head. A side-file
could be deleted and nothing would notice.

It is deliberately *not* folded into the run attestation: that one is
hashed inside `WiredAgentV2::run`, before the meter settles. The charge
does not exist yet at that point. Appending afterwards is the only
ordering that is both truthful and backward-compatible with the run's
hash.

The settlement attestation uses `run_id = "settlement-<run>"`, so
`AttestationChain::get(run_id)` keeps returning the **run**, never
shadowing it.

### Uncharged runs get the same record

A free-tier run produces the same bundle with `no_charge:
"local_inference"` and `charged_micros: 0`. Silence is not a record of
"we did not charge you".

## 3. A defect the new tests caught

The first version of `SettlementArtifact` declared

```rust
pub no_charge: Option<&'static str>,
```

which makes the type **impossible to deserialize** — a verifier reading
the artifact out of a file cannot manufacture a `'static` borrow from
runtime bytes. The round-trip test failed to compile with exactly that
error, which is the test doing its job: the property under test was
"a verifier can read the charge back", and the type did not permit it.

Changed to `Option<String>`. The type is now owned and round-trips.

## 4. A path-traversal guard

The run id reaches a filename from configuration, so
`evidence_file_stem` reduces it to `[A-Za-z0-9_-]`, caps it at 64 bytes
and refuses `.` / `..` / empty results. Without it, a run id of
`../../etc/passwd` would write outside the bundle directory that the
attestation describes.

Three tests cover it, including the degenerate ids (`""`, `".."`, `"///"`,
`"\0"`) that sanitise to nothing.

## 5. Tests

`milo-core` metering: **49 passed / 0 failed** (45 from WP4, plus 4 new
for the artifact contract — determinism, round-trip, uncharged-run
evidencing, tamper-sensitivity).

`milo-cli` lib: **29 passed / 0 failed**, of which 8 are new:

| test | what it would catch |
|---|---|
| `recording_a_settlement_writes_a_readable_bundle` | the bundle not being written, or the settlement file not parsing back |
| `the_settlement_artifact_points_at_the_written_file` | the recorded digest drifting from the file on disk |
| `the_settlement_is_chained_so_it_cannot_be_dropped_silently` | a stripped chain presenting the original head |
| `the_run_attestation_is_not_displaced_by_its_settlement` | the settlement shadowing the run record |
| `an_uncharged_run_is_still_evidenced` | an uncharged run producing no evidence |
| `a_traversal_run_id_cannot_escape_the_bundle_directory` | a write outside the bundle |
| `an_empty_or_degenerate_run_id_still_yields_a_usable_name` | a sanitiser returning `.`/`..`/empty |
| `an_ordinary_run_id_is_left_readable` | a sanitiser so aggressive it destroys normal ids |

## 6. What is deliberately NOT claimed

* **Not verified: the desktop surface.** The desktop already carries
  `meter_policy_fingerprint` into its attestation, but it has its own
  settlement path and was not touched here. Its Tauri dependencies are
  absent from the offline registry cache, so it cannot be compiled in
  this environment at all.
* **Not verified: end-to-end against a live run.** The tests drive
  `record_credit_evidence` directly with a real `Settlement` against a
  real temp directory. They prove the bundle is written, readable and
  digest-consistent; they do not prove a live `milo exec` produces one,
  which needs a provider.
* **Honest limit of the chaining claim.** A chain truncated at the
  settlement is still *internally* consistent — `validate_links()`
  returns `None` for it. What changes is the head hash. So the
  guarantee is precise: a verifier holding the original head cannot be
  handed the stripped chain and be told the charge is absent. It is not
  "tamper-proof against all truncation", and the test asserts exactly
  the head difference rather than claiming more.
* **The chain file is not signed by a release key in this path.**
  `WiredAgentV2` holds an optional `signer`; the settlement attestation
  is appended to the same chain and inherits its hashing, but this work
  package does not introduce signing of its own.