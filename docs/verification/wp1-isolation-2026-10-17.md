# Verification — Work Package 1: Isolation real machen

Date: 17.–18.10.2026
Scope: `crates/core/src/isolation.rs` (new) plus its wiring in
`sandbox/*`, `evidence.rs`, `agent_wiring_v2.rs`, `commands.rs`,
`crates/cli/*`, `apps/desktop/src-tauri/src/main.rs`.

## 0. What is actually proven here, and what is not

Stated first, because everything below it depends on this table.

| claim | status | evidence |
|---|---|---|
| `milo-core` lib compiles with the new module | **verified** | `cargo check -p milo-core --tests` — zero errors and zero warnings attributable to `isolation.rs`, `sandbox/*`, `evidence.rs`, `agent_wiring_v2.rs` or `isolation_contract.rs` |
| `isolation::tests` behaviour | **verified** | `cargo test -p milo-core --lib isolation::` → **55 passed, 0 failed** |
| `isolation_contract.rs` (13 integration tests) | **verified** | `cargo test -p milo-core --test isolation_contract` → **13 passed, 0 failed** |
| Firecracker boot path on Linux + KVM | **NOT verified** | the host is Windows; the path is `#[cfg(target_os = "linux")]` and was reviewed, not executed |
| CLI / desktop compile | **NOT verified in this pass** | the live tree did not compile while this work package ran (see §10) |

Three defects were found by these runs and fixed. They are listed in
§11 rather than quietly folded into the result.

Reproduce with:

```
cargo check -p milo-core --tests
cargo test  -p milo-core --lib isolation::
cargo test  -p milo-core --test isolation_contract
cargo clippy -p milo-core --all-targets -- -D warnings
```

---

## 1. The defect this closes

`agent_wiring_v2.rs` documented its own gap before this change:

> **No OS sandbox.** `sandbox::apply` has zero production callers in
> this repository — the only non-doc mention is a comment in `lib.rs`.

Verified by grep across the tree at the start of this work package:

| symbol | production callers before | after |
|---|---|---|
| `sandbox::apply` | 1 (CLI `--sandbox` only) | 1 (`isolation::apply_os_sandbox`, reached by CLI + desktop + wired agent) |
| `microvm_firecracker::*` | 0 | 1 (`isolation::FirecrackerRuntime::boot`) |
| `microvm_orchestrator::{VmPool, BackendKind::Firecracker}` | 3 (kernel, commands, cloud_agents — none on the run path) | + `isolation::FirecrackerRuntime::boot` |

Both run surfaces signed an `IsolationClaim` whose `details` said "no
OS sandbox applied" while `verified` was `true`. That was an accurate
description of a product that did not isolate, covered by a signature.

## 2. What is now enforced

One entry point: `IsolationEnforcer::enforce` / `enforce_once`
(`crates/core/src/isolation.rs`).

```
IsolationTier:  in_process(0) < os_sandbox(1) < container(2) < microvm(3) < firecracker(4)

enforce(req):
  1. guard()      kill switch -> req.validate() -> policy.validate()      [all refusals]
  2. apply(req)   InProcess  -> mechanism table, every kernel layer recorded NOT installed
                  OsSandbox  -> sandbox::apply(strict=false), structured layer outcomes
                  Container/ -> runtime.availability() first, then runtime.boot()
  3. decide(req, proof)
                     applied < minimum_tier                -> Err
                     applied < requested && !allow_degraded -> Err
                     applied < requested && allow_degraded -> Ok, degraded = true
```

`prove_self()` is the invariant every downstream consumer relies on:
the proof hash covers requested tier, applied tier, every mechanism's
name/installed flag/detail, the VM receipt hash, and the degradation
reason — and deliberately excludes `enforced_at_unix`, so two
identical enforcements on two machines produce the same digest.

## 3. The honesty rule, and why it is load-bearing

A mechanism carries a `required` flag, and that flag is the whole
design:

| state | meaning | effect on the proof | effect on the attestation |
|---|---|---|---|
| required, installed | this platform/tier was supposed to install it, and did | — | a claim with `verified: true` |
| required, missing | it was supposed to install it, and did not | `is_verified() == false` | a claim with `verified: false` ⇒ caps at L2 |
| informational, installed | extra hardening | — | folded into the headline detail |
| informational, missing | a dimension nobody claimed to confine | `is_verified()` unaffected | folded into the headline detail as `name=not-enforced` |

The distinction is not cosmetic. An earlier revision of this module
had no `required` flag and required *every* mechanism to be installed
for `is_verified()`. The consequence was that a Firecracker run could
never be verified — its `network_confinement` was always recorded as
not installed — so a microVM run could never sign above L2 and the
SLSA level became a constant. Two tests now pin the corrected
behaviour from both sides: `an_informational_gap_does_not_invalidate_the_proof`
and `a_missing_required_mechanism_caps_slsa_at_l2`. The latter also
pins "nothing was required, therefore everything was fine": a proof
with no required mechanisms at all is unverified too.

`reproducibility_v2::derive_slsa_level` computes
`isolated = !isolation.is_empty() && all(|c| c.verified)` and returns
L2 when that is false. Therefore:

* one missing **required** layer ⇒ **L2**;
* a degraded tier ⇒ `is_verified()` false ⇒ **L2**;
* a fully-installed tier ⇒ **L3** reachable.

All three are pinned by *signed* attestations. An unsigned one is L1
whatever its claims say, so an unsigned L2 assertion would pass
vacuously — an earlier revision of this test made exactly that mistake
and the failing run caught it:

* `a_degraded_proof_caps_slsa_at_l2`
* `a_clean_proof_reaches_l3_when_signed`
* `a_missing_required_mechanism_caps_slsa_at_l2`

## 4. Platform-specific honesty

* **Default limits are not requirements.** The CLI ships
  `--sandbox-memory-mb 2048` and `--sandbox-max-pids 128` as
  *defaults*. Treating a missing default as a hard requirement would
  refuse every run on a host without delegated cgroup v2 — and the fix
  operators actually apply under that pressure is `--sandbox off`,
  which is the exact outcome this work package exists to prevent. So
  `IsolationRequest::require_limits` (set by `--sandbox strict`) is
  what turns a missing limit into a gate. Without it the limit is
  recorded, reported by `milo isolation`, and carried in the signed
  headline as `resource_limits=not-enforced`, but does not decide the
  verdict. Pinned by
  `a_default_limit_that_did_not_install_is_not_a_gate`.
* **Windows.** A Job Object bounds processes and memory. It does not
  confine the filesystem. `sandbox/windows.rs` records
  `windows_fs_isolation` with `installed: false`, and `isolation.rs`
  classifies it as **required**. Consequence, stated plainly: a Windows
  run can sign **L2 and never L3**, because no configuration at user
  privilege can confine the filesystem. That is the truth, and the
  previous shell claimed `verified: true` on a claim that never
  mentioned it. Operators who need L3 run the CLI on Linux or WSL.
* **Linux Landlock partial.** A partially-enforced ruleset is recorded
  as a **missing required** mechanism. "Partially enforced" is not
  "enforced".
* **macOS `auto` mode.** `sandbox_init` records as required and
  installed; `sandbox_init_network` records as **informational and not
  installed**, because the generated SBPL profile still allows the
  network in `auto` by design. It appears in the signed headline as
  `network_confinement=not-enforced` without pretending to be a gate.
* **`InProcess`.** `workspace_confinement` and `ticketed_execution` are
  required; `filesystem_confinement`, `network_confinement` and
  `resource_limits` are informational and recorded as not installed —
  because that tier never claimed them. The headline still reads
  `applied=in_process … filesystem_confined=false`. Pinned by
  `in_process_is_enforced_without_any_kernel_mechanism`.
* **microVM.** `microvm_boundary`, `filesystem_confinement` and
  `resource_limits` are required; guest `network_confinement` is
  informational, because host-side code configures the guest's
  interfaces and the guest image owns its own egress policy.

## 5. Fail-closed, tested at every branch

| test | asserts |
|---|---|
| `the_engage_kill_switch_refuses_before_the_kernel_is_touched` | kill switch ⇒ `Err`, and the microVM runtime is never invoked (0 boots) |
| `an_unavailable_tier_fails_closed_and_never_boots` | unavailable ⇒ `Err` naming the reason; 0 boots |
| `a_failed_boot_fails_closed` | boot error ⇒ `Err` naming the error |
| `a_microvm_tier_reaches_the_runtime_and_records_the_receipt` | the enforcement path really boots (1 boot) and binds the receipt |
| `a_policy_floor_of_firecracker_cannot_be_satisfied_by_a_lower_tier` | ladder reports availability honestly per tier |
| `a_degraded_allowed_policy_still_refuses_to_go_below_the_firecracker_floor` | an incoherent policy is refused at construction |
| `a_refusal_is_never_cached_as_a_success` | a refusal leaves no memoised proof |

## 6. Gate coupling

`evidence::ClaimKind::IsolationEnforced` is new:
`default_severity() == Critical`, `must_be_supported() == true`, and
present in `ClaimKind::all()`. The completion gate cannot open while it
is unsupported.

`IsolationProof::as_evidence(id)` emits:
* a `Supports` `Authoritative` record when `is_verified()`;
* **also** a `Refutes` `Authoritative` record when it is not — recording
  only the flattering half would let a degraded run reach `Supported`
  and open the gate.

Pinned by `a_degraded_run_leaves_the_isolation_claim_not_supported`
(status is not `Supported`) and `a_clean_run_supports_the_isolation_claim`.

## 7. Process-global memoisation

OS isolation is a property of the process, not of a run.
`enforce_once` memoises the proof and re-validates it against each
caller's policy, so a stricter policy later in the same process is
refused rather than satisfied by a laxer earlier proof
(`a_cached_proof_cannot_satisfy_a_stricter_policy`). `enforce` remains
the explicit, un-cached primitive (`enforce_always_reapplies_by_design`).

## 8. Operator visibility

`milo isolation` (new) prints the ladder for the host, the reason any
tier is unavailable, the default policy, and the process proof — or
says plainly that none has been established yet. Read-only; it applies
nothing.

## 9. Known limits (stated, not hidden)

* The Firecracker tier's production `boot()` is `#[cfg(target_os =
  "linux")]` and was **not executed** in this pass: the verification
  host is Windows. `the_firecracker_runtime_is_honest_about_this_host`
  and `the_firecracker_runtime_refuses_to_boot_off_linux` cover the
  off-Linux refusal and the availability contract; the Linux boot path
  itself is reviewed, not proven, until CI runs it on a KVM host.
* `microvm_firecracker` remains `#[cfg(unix)]`. The tier therefore
  resolves to an honest `Unavailable` on Windows rather than
  pretending. That is the correct behaviour, and it is the behaviour
  under test.
* The isolation ladder is an **independent** gate. It is not yet
  cross-checked against `ClaimKind::InvariantsHold` or the Phase-1
  `sandbox_capabilities` suite; those remain separate and both are
  reported.

## 10. Concurrent-workspace note

A second agent session was editing this working tree concurrently
during this work package. It rewrote `crates/cli/src/lib.rs`,
`crates/cli/src/main.rs` and `apps/desktop/src-tauri/src/main.rs` at
09:14 and clobbered the first application of the CLI and desktop
wiring; it was re-applied afterwards. Core files
(`isolation.rs`, `sandbox/*`, `evidence.rs`, `agent_wiring_v2.rs`,
`commands.rs`) were stable throughout.

The compile and test runs recorded here were executed against an
isolated snapshot (`%TEMP%\opencode\wp1v`) because the live tree did
not compile during the work package — `metering.rs`,
`command_registry.rs` and `module_registry.rs`, all owned by the other
session, had in-progress errors at the time. Those files were left
untouched in the live tree. Two local, snapshot-only patches were
needed to get a compile and are **not** part of this work package:

* `commands.rs` — `doctor()` passed `root` by value into
  `Phase1ProofConfig::full(root)` and then borrowed it for
  `module_surface_output(&root)`.
* `module_registry/tests.rs` — `f.iter().map(|(k, _)| *k)` on a
  `Vec<String>` key.

The host also ran out of disk (≈7–11 GB free with 15–25 concurrent
compiler processes). `CARGO_INCREMENTAL=0` and `-j 1` were needed to
get a successful link. Both are environment facts, not code facts.

## 11. Defects these runs found

Recorded because a work package whose verification log only contains
green results has not been verified, it has been asserted.

1. **The memoisation cache keyed on the tier alone.**
   `enforce_once` compared `cached.requested_tier == req.tier`, so a
   second run in the same process against a *different workspace* was
   handed the first run's proof — an attestation naming a boundary
   that was never applied. Found by
   `a_cached_proof_cannot_satisfy_a_stricter_policy` reading wrong.
   Fixed by keying on the whole `IsolationRequest`; pinned by
   `a_second_workspace_never_inherits_the_first_workspaces_proof` and
   `the_same_workspace_does_reuse_the_proof`.

2. **A microVM run could never reach SLSA L3.**
   `is_verified()` required *every* mechanism, and
   `microvm_mechanisms` always records guest `network_confinement` as
   not installed. The level became a constant, which is worse than no
   level: it teaches operators to read the number without reading it.
   Found by `a_microvm_tier_reaches_the_runtime_and_records_the_receipt`.
   Fixed by the `required` flag described in §3.

3. **`as_claims()` pinned the stored hash, not the recomputed one.**
   A proof edited after construction still carried its original
   `proof_hash` into the signed claim, so the edit was invisible to any
   consumer that did not already know to call `verify_self()`. Found by
   `tampering_with_a_stored_proof_breaks_the_attestation_verification`.
   Fixed by pinning `sha256=<recomputed>` alongside
   `stored=<proof_hash>` and `self_consistent=<bool>`.

Two further test failures were *test* defects, not product defects,
and are worth recording because they are the kind that hide:

* `a_degraded_proof_caps_slsa_at_l2` asserted `SlsaLevel::L2` on an
  **unsigned** attestation. `derive_slsa_level` returns L1 for an
  unsigned attestation whatever its claims say, so the assertion was
  comparing against the wrong value and would have passed for the
  wrong reason on a different code path. Fixed by signing, and
  `a_clean_proof_reaches_l3_when_signed` now pins the other side so
  "caps at L2" cannot be satisfied by "caps at L1 forever".
* `proof_hash_ignores_timestamp_so_two_runs_compare_equal` asserted
  that two proofs built 5 ms apart had *different* timestamps.
  `now_unix()` has one-second resolution, so they usually did not. The
  test now constructs proofs with explicitly different timestamps,
  which is what the exclusion claim actually needs.