# Verification — Work Package 4c: the bundle can be checked

Date: 18.10.2026
Continues `wp4-metering-2026-10-17.md` (the charge),
`wp4a-credit-evidence-2026-10-18.md` (charge → bundle),
`wp4b-shared-bundle-2026-10-18.md` (one writer, both surfaces).

Scope: `crates/core/src/credit_evidence.rs` (`verify_bundle`,
`BundleReport`, `resolve_within`), `crates/cli/src/lib.rs`
(`milo evidence verify`), `crates/cli/src/main.rs` (dispatch).

---

## 1. The gap

WP4b left the loop open at one end. A run now writes a signed chain plus
a settlement file the attestation references by digest — and nothing
could ever check it. Grep across the workspace:

| symbol | production callers before this package |
|---|---|
| `AttestationChain::verify` | **0** |

The verifier existed, worked, and had zero callers. So did
`ChainVerifyReport::render`. Meanwhile WP4b introduced a second problem
of its own: `chain.verify` checks the attestation document's internal
consistency and **never opens the artifacts it points at**. A bundle
could name a settlement file whose bytes had been edited and still pass
the chain check.

A bundle nothing can check is decoration, and an edit-detecting hash
that is never recomputed is a comment.

## 2. What `verify_bundle` does

Three things `chain.verify` cannot:

1. chain links + signatures, via the chain's own `verify`;
2. **every artifact that names a file is resolved on disk and its
   SHA-256 re-derived**, along with its recorded size;
3. every `credit_settlement` artifact is parsed back into
   `SettlementArtifact`, so the verifier reads the amounts rather than a
   hash of them.

`BundleReport::ok()` is the conjunction of all three. A bundle with one
bad artifact is not "mostly fine" — it is unverified.

## 3. The untrusted-input finding

The chain document is supplied by whoever hands over the bundle, which
makes `Artifact.path` **attacker-controlled**. `dir.join(path)` on an
unvalidated string is an arbitrary-read primitive: a chain naming
`../../../etc/passwd` would make the verifier read outside the bundle
and report its hash — which is a hash oracle over the host filesystem.

`resolve_within` refuses a path that is absolute, carries a drive prefix
or root, or contains a `..` component. Everything else becomes a
**reported failure**, never a silent skip.

## 4. A real bug the tests found

The first implementation canonicalised the bundle root but compared it
against the **unresolved** joined path whenever the intermediate
directory did not exist:

```rust
let root  = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
let probe = joined.parent().map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
if !probe.starts_with(&root) { return Err(...) }
```

That rejects legitimate nested paths like `sub/dir/file.json` — the
guard was fail-closed on a technicality, which for a verifier means
"every real bundle fails".

Fixed by splitting the two concerns: the **lexical** check (absolute /
prefix / root / `..`) does the real work and never touches the
filesystem; the **symlink** check runs only when the target actually
exists, and compares two canonicalised paths. A missing file now fails
at the read, with a better message.

## 5. How it was verified, and why that method

The full-crate test could not run: `milo-core` currently has 130+
compile errors in `milo_studios/`, `edit_transaction.rs`, `edit_tx.rs`,
`content_address.rs`, `llm.rs`, `cache.rs` and `model_fabric/mod.rs`,
all from other work packages landing concurrently. Those are recorded
rather than hidden — see `wp4c-full-build-blocked-2026-10-18.log`.

`credit_evidence.rs` itself produced **zero errors** in every one of
those runs, but "no errors" is not "tests pass", and the distinction
matters.

So the two dependency-free functions that carry the security property —
`resolve_within` and `evidence_file_stem` — were extracted **verbatim**
into a zero-dependency crate and tested there. That is a real test of
the real code, not a mock: the source is the source
(`wp4c-containment-harness-source.rs`).

The extraction is verified, not asserted: comparing the function bodies in
the harness against the live `crates/core/src/credit_evidence.rs` gives
`identical: True` for both. The harness therefore tests the bytes that
ship, not a paraphrase.

```
test result: ok. 7 passed; 0 failed
```

| test | what it pins |
|---|---|
| `a_traversal_run_id_cannot_escape_the_bundle_directory` | `../`, `..\`, `a/b/c`, `%2f` all sanitise |
| `a_degenerate_run_id_still_yields_a_usable_name` | `""`, `".."`, `"///"`, `"-_-"` never yield `.`/`..`/empty |
| `an_ordinary_run_id_is_left_readable` | normal ids untouched; over-long ids capped at 64 |
| `a_parent_component_is_refused_outright` | `..` refused structurally, not by canonicalisation |
| `an_absolute_artifact_path_is_refused` | `/etc/passwd`, `C:\…`, UNC refused |
| `a_dot_prefixed_relative_path_stays_inside_and_is_allowed` | `./x` is NOT a traversal and must pass |
| `a_planted_file_outside_the_bundle_is_unreachable` | a real file planted outside is refused; the same name inside is fine |

The last two are the ones that would have caught the bug in §4.

### The green/red decision, tested separately

The roadmap rule is that **UNVERIFIED must never go green**, and that
rule lives entirely in `BundleReport::ok()`. So it was tested on its own
too: `BundleReport` was extracted verbatim into a second zero-dependency
crate (`wp4c-bundle-report-harness-source.rs`, verified byte-identical to
the live file) with `ChainVerifyReport` and `SettlementArtifact` stubbed to
the same field sets — nothing in `BundleReport` calls a method on either.

```
test result: ok. 9 passed; 0 failed
```

| test | what it pins |
|---|---|
| `a_clean_bundle_is_green` | the positive case still passes |
| `one_bad_artifact_is_not_green` | one bad artifact ⇒ not verified |
| `one_unreadable_settlement_is_not_green` | an unparseable settlement ⇒ not verified |
| `a_broken_chain_is_not_green_even_with_no_failures` | links broken, artifact list empty ⇒ still not verified |
| `a_failed_signature_is_not_green_even_when_the_chain_links` | **the important one**: a chain can be internally perfect and still fail on a signature |
| `totals_are_the_sum_of_every_settlement` | the arithmetic a dispute reads |
| `totals_saturate_instead_of_overflowing` | two `i64::MAX` charges must not wrap into a negative — a refund presented as a charge |
| `a_failing_render_never_prints_a_green_banner` | the output cannot claim `OK` on a failing report |
| `an_uncharged_run_renders_its_reason_rather_than_nothing` | a verified zero charge still names why |

### The artifact walk, tested against a stubbed chain

The glue — load the chain, walk every attestation, resolve each path,
re-hash, compare digest and size, parse settlements, collect *every*
failure rather than bailing at the first — was extracted into a third
harness (`wp4c-glue-harness-source.rs`) with the chain and settlement
types stubbed to the same field sets and method signatures, so the real
`reproducibility_v2` module does not have to build.

```
test result: ok. 10 passed; 0 failed
```

| test | what it pins |
|---|---|
| `a_matching_bundle_re_hashes_the_artifact_and_reads_the_charge` | the happy path end to end |
| `an_edited_settlement_is_caught_by_the_digest_check` | editing the amount on disk stops the bundle verifying, and the charge is **not** reported |
| `a_deleted_artifact_is_a_failure_not_a_skip` | a missing file is reported, not silently passed |
| `a_settlement_that_is_not_json_is_reported_as_unparseable` | matching digest is not enough — the content must parse |
| `a_chain_pointing_outside_the_bundle_cannot_read_the_file` | **a planted file outside the bundle, with a correct digest, is still refused** |
| `every_bad_artifact_is_collected_not_just_the_first` | two bad artifacts produce two findings |
| `artifacts_without_a_path_are_skipped_silently_and_that_is_correct` | `credit_policy` adds no phantom failure |
| `settlements_are_returned_in_a_stable_order` | two runs verify identically regardless of write order |
| `a_size_that_disagrees_with_the_digest_is_still_a_failure` | size is an independent second check |
| `a_directory_with_no_chain_is_an_error_not_a_pass` | an empty directory verifies as nothing |

### How faithful the extraction is — stated precisely

A line-by-line diff of the extracted block against the live file shows
**three** differences, all mechanical:

1. `std::path::Component::ParentDir` → `Component::ParentDir`
2. `std::path::Component::Prefix(_) | std::path::Component::RootDir`
   → `Component::Prefix(_) | Component::RootDir`
3. `dir.join(CHAIN_FILE)` → `dir.join("attestation-chain.json")`

(1) and (2) are a shortened import; (3) inlines a constant to its
value. No logic differs. The other two harnesses — containment and the
report — are byte-identical, verified by comparison rather than
asserted.

What this harness still does **not** prove: that the real
`AttestationChain::load_async` parses the same JSON, or that the real
`chain.verify` computes the signature verdict. Those belong to the real
module's tests.

## 6. The CLI surface

`milo evidence verify [--dir] [--trust HEX]... [--json]`, wired through
`Sub::Evidence` in `crates/cli/src/main.rs`.

Fail-closed in the same shape as the existing `milo release verify`:

> no trusted public keys: pass `--trust <64 hex chars>` or set
> `MILO_TRUSTED_KEYS`. A bundle whose signatures were not checked is
> NOT verified.

No keys is a **usage error**, not a pass. That is the item-3 rule
("UNVERIFIED darf nie grün werden") applied to the evidence surface.
Exit 0 only when links, signatures, every artifact digest and every
settlement parse all hold; exit 1 otherwise.

## 7. What is NOT verified — stated plainly

* **The in-crate `verify_bundle` tests HAVE now been executed** —
  superseding the earlier note here that said they had never run.
  `milo-wp4c`, `cargo test -p milo-core --lib credit_evidence`, rc=0:
  **22/22 passed** (`n4.log`), including
  `a_freshly_written_bundle_verifies`,
  `a_missing_artifact_is_a_failure_not_a_skip` and
  `an_artifact_pointing_outside_the_bundle_is_refused`. That run proves
  the two things the extracted harnesses could not: the real
  `AttestationChain::load_async` parses the bundle's JSON, and the real
  `chain.verify` produces the verdict. The current module (31 tests:
  22 original, 7 refusal, 2 signing) is green:
  **31 passed, 0 failed**, rc=0 — see
  `wp4d-refusal-evidence-2026-10-19.md` §4 and
  `wp4d-core-31-tests-2026-10-19.log`.

  The three extracted harnesses are therefore **superseded, not
  contradicted**: path containment (7), the green/red decision (9) and
  the artifact walk (10) were run while the crate would not build, and
  their conclusions were subsequently confirmed by the real suite.
* **`milo evidence verify` has still never been executed end to end.**
  The CLI compiles and its dispatch is wired; no command has been run
  against a bundle produced by a real run, because no such bundle
  exists. The core function it calls is tested; the argv path is not.
* **Unsigned bundles cannot pass, and the writer did not sign.** Found
  while closing WP4d: `AttestationChain::verify` counts an attestation
  as ok only when at least one signature verifies against a trusted
  key, but `credit_evidence::record` appended an unsigned attestation.
  The command could therefore never return success for any bundle this
  system produced — a verifier that can only say "no". Fixed in WP4d by
  `record_signed` / `record_refusal_signed`, which use the CLI's
  existing `MILO_SIGNING_KEY` and the desktop's signer; signing happens
  before `append`, because `chain_hash` covers the signatures. A bundle
  written without a configured key remains unsigned and still fails
  verification, which is the honest answer and is now printed as such
  rather than implied by a green check.
* **The CLI and desktop bundles in one directory are untested.** Both
  write `<account>/evidence/` with the same names, but their run
  attestations come from different builders, so a mixed directory is
  unexercised.
* **No live bundle exists yet.** Every test drives the writer with a
  hand-constructed `Settlement`; nothing has produced a bundle from a
  real run.
* **The symlink-escape branch is untested on Windows**, where creating
  the symlink a test would need requires privileges the suite lacks.
