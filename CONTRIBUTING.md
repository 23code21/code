# CONTRIBUTING.md

> Pre-release project. The rules below protect the evidence model that
> makes this repository worth anything. If a rule seems bureaucratic, it
> is because a past failure made it necessary — the reason is cited inline.

---

## 1. The one rule

**IMPLEMENTED ≠ INTEGRATED ≠ PROVEN.** Code that exists is not code that
works, and code that works on your machine is not code that is proven.
A change is done when:

1. It compiles under `cargo check --workspace --all-targets --locked`.
2. It is formatted (`cargo fmt --all`) and clippy-clean
   (`cargo clippy --workspace --all-targets --locked -- -D warnings`).
3. Its tests pass **and** the full suite still passes
   (`cargo test --workspace --all-targets --locked --no-fail-fast`).
4. `STATUS.md` still describes reality — update it if your change moves a
   claim between IMPLEMENTED / PROVEN / NOT PROVEN.

## 2. Workflow

```bash
make help          # every recurring command
make ci            # fmt-check + clippy + test. What CI runs.
```

* Work in completed packages: implement → test → diagnose → fix → retest.
  More building than testing, but every substantial change gets tested, and
  release gets the full validation (`scripts/run-full-verification.ps1` on
  Windows, `.sh` on Linux/macOS).
* Iteration budget: at most 3 attempts per defect (STATUS.md cites this as
  the "3-iteration rule"). After the third failed attempt, stop retrying
  blindly — document the defect, route around it, and record the
  follow-up with its gate. Retries without a new hypothesis are not worked.
* Extend the existing structure. No new top-level directories or files
  without need; no duplicate modules — `*_v2` pairs exist only as
  `#[deprecated]` shims during migration, never as parallel implementations.
* No skeleton code: no `todo!`, no `unimplemented!`, no fake success. The
  workspace lint policy denies both. Test fixtures that detect fakes are
  the only exception, and they must be labelled as such.

## 3. Memory and hardware constraints

* The full lib suite on a 16 GB machine can exhaust the Windows commit
  charge (error 1455) under default parallelism. If you see mass failures
  across unrelated modules with `failed to spawn thread`, it is the runner,
  not your code. Re-run bounded first:

  ```bash
  cargo test -p milo-core --lib --locked -- --test-threads=4
  ```

* Do not run a full workspace build while another suite holds the target
  lock. Coordinate, don't compete.

## 4. Security contributions

* Read `SECURITY.md` and `crates/core/src/threat_model.rs` first.
* New tools go through the Tool-Forge rule: schema, capability set,
  default-deny, time/RAM/network limits, audit events, fatal-vs-retriable
  error classification — then prototype in isolation, test against the
  evaluation pool, and promote only on measured benefit plus a green
  escape/injection suite. Prototypes without benefit are deleted.
* Never weaken a fail-closed path to make a test green. Fix the test or
  fix the caller; the boundary stays.

## 5. Documentation

* Every public claim needs a command that proves it. If you write "X
  works", add the verification to `STATUS.md` §1.
* Code comments explain **why**, not what. The workspace `Cargo.toml` is
  the model: every non-obvious setting carries its rationale.
* Keep `README.md` (onboarding), `STATUS.md` (honest state), and
  `SECURITY.md` (threat model) consistent with each other. A change that
  contradicts any of them is incomplete.

## 6. Licensing

The tree is proprietary, all rights reserved (`LICENSE`, Appendix A
explains the decision and its one-line revert). Do not introduce
copyleft-licensed dependencies — `deny.toml` will fail the build, which
is the intended behavior, not a bug in the policy.

## 7. What not to do

* Don't train or vendor a foundation model into this repo.
* Don't copy a competitor's feature without its success criterion and a
  test that measures it.
* Don't claim security via prompt text or token blacklists.
* Don't benchmark without hidden tests, and don't claim a win from one
  cherry-picked task.
* Don't display "done" while an evidence gap is known — mark it
  UNVERIFIED instead. The UI's Zero-Fiction rule applies to contributors
  too.
