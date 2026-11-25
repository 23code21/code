# Verification — Work Package 4: Credit-/Cost-Metering verdrahten

Date: 17.10.2026
Scope: `crates/core/src/metering.rs` (new, previously untested and not
compiling), `crates/core/src/billing.rs`, `crates/core/src/isolation.rs`
(compile only), `crates/core/src/tools.rs` (compile only),
`crates/core/src/hardening/redaction.rs` (compile only),
`crates/cli/src/lib.rs`, `apps/desktop/src-tauri/src/main.rs`.

Reproduce with:

```
cargo test -p milo-core --lib metering::
cargo test -p milo-core --lib billing::
cargo check -p milo-core --lib
```

Raw logs: `wp4-metering-tests-2026-10-17.log`,
`wp4-billing-tests-2026-10-17.log`.

---

## 1. The defect this closes

`metering.rs` existed but was **not compiling** and had **zero tests**.
`cargo check -p milo-core` failed with five errors in the module before
this work package:

| # | Location | Error |
|---|---|---|
| 1 | `metering.rs` | `Meter` defined twice — an enum (the decision) and a unit struct (the gate) |
| 2 | `metering.rs` | `MeterError::Insufficient` format string referenced `have_label`/`need_label`, which were never fields |
| 3 | `metering.rs` | `MeterError::Chain(ChainVerdict)` required `ChainVerdict: Display`, which it did not implement |
| 4 | `isolation.rs` | `impl MicroVmRuntime for FirecrackerRuntime` was missing `#[async_trait::async_trait]`, so it did not match the trait's desugared signature (E0195) |
| 5 | `hardening/redaction.rs` | `BTreeSet` used without qualification in four places |

A money-critical module that does not compile is not "nearly done"; it
is a capability claim with nothing under it.

## 2. The money bug the tests found

This is the substantive finding, and it is why the test suite exists.

`quote()` applied the platform margin with the **wrong divisor**:

```rust
let net    = (cost * fx) / 1_000_000;                    // correct
let markup = (cost * fx * markup_bps) / 10_000_000;       // WRONG: 1000x too large
```

The margin numerator carries **two** unit conversions — the FX scale
(`* fx / 1e6`, micro-USD → micro-EUR) and the basis-point scale
(`/ 10_000`) — but only the second was in the denominator. The result:

| quantity | before the fix | correct |
|---|---|---|
| margin on a $1.00 cost at 20% | 180 000 000 µEUR | 180 000 µEUR |
| charge for the default $5.00 run cap | **€904.50** | **€5.40** |

At the default policy (0.90 EUR/USD, 20% margin) the platform billed
**167× the correct amount**. Because `MeteringGate::open` holds the run's
worst case at that inflated number, an ordinary run needed a balance of
904 500 000 µEUR (~€904) to start — so in practice this reads as "every
run is refused for insufficient credits", and the first thing an
operator would reach for is raising the FX rate, which makes it worse.

Fixed by naming both scales and multiplying them, so the omission cannot
recur silently:

```rust
pub const FX_PPM_PER_UNIT: u128 = 1_000_000;
pub const BPS_PER_UNIT: u128  = 10_000;

let net    = (cost * fx) / FX_PPM_PER_UNIT;
let markup = (cost * fx * markup_bps) / (FX_PPM_PER_UNIT * BPS_PER_UNIT);
```

Two tests pin it, and they state the *relationship* rather than only
the constants, so dropping either scale again fails:

* `the_margin_is_applied_to_the_converted_cost_exactly_once`
* `the_default_run_cap_prices_as_its_face_value` (EUR 5.40 for $5.00)

## 3. Compile fixes

**Name collision.** The gate and its result both wanted `Meter`. The
unit struct is the gate — it holds no state; the enum is the decision —
so the struct became `MeteringGate` and `Meter` kept the name the CLI
and desktop already match on:

```rust
let decision = MeteringGate::open(dir, &policy, run_id, target).await?;
match decision {
    Meter::NotBilled { .. } => ...,
    Meter::Tracked(lease) => ...,
}
```

Both consumers updated: `crates/cli/src/lib.rs:128` and
`apps/desktop/src-tauri/src/main.rs:5547`.

**Error payloads.** `MeterError::Insufficient` now renders through
`billing::format_credits` via thiserror's expression form, so a reader
never has to know the unit. `ChainVerdict` gained a `Display` impl that
deliberately omits the `credits:` prefix its `render()` carries,
because `Display` appears *inside* a larger message and the prefix would
stutter.

**`Display` on public result types.** `Meter`, `MeterLease` and
`MeteringGate` had no `Debug`, so no caller could `expect_err` a refused
run or log one. All three now derive it.

## 4. `billing::consume` is explicitly not the run path

`consume` had zero call sites — the original complaint behind this work
package. It now says so in its own doc, names what it is for (manual
spend, administrative adjustment, non-run feature charge), and points at
`MeteringGate::open`. The reason is not stylistic: a settlement-time
balance check discovers an empty balance *after* the provider's money is
spent, and the caller is then forced to choose between abandoning the
user's work and letting the balance go negative. The guarantee has to
come before the spend, which is what the hold does.

## 5. What the 45 tests cover

`metering.rs` had none. It now has 45, grouped by the failure they catch:

* **Pure arithmetic (6)** — exact integer pins for FX and margin; the
  sub-cent floor (`$0.000001` must still cost one credit micro, or an
  unbounded number of sub-cent calls is free); `u64::MAX` clamps to
  `i64::MAX` instead of wrapping; monotonicity in cost.
* **Policy (5)** — default enforces; the fingerprint changes when any
  charging field changes; every out-of-range field is refused, not
  clamped; a malformed env var is an error rather than a silent
  fallback; a blank env var *is* a fallback (the one leniency, and it
  is asserted so it stays deliberate).
* **Target (4)** — locality decides billing, not the model name; an
  unknown model is unpriced and never free; label capping lands on a
  UTF-8 boundary so the record stays serializable.
* **The enforcement point (9)** — the hold exists before the spend;
  exactly-enough is enough; one credit short refuses *and writes
  nothing*; unpriced refuses under `enforce`; `warn` measures an
  unpriced model instead of refusing it; `warn` does not block an
  unaffordable run; `off` skips metering; local inference is never
  billed even in enforce mode; an engaged kill switch refuses **before
  any ledger write** (asserted by transaction count, not just balance).
* **The money lifecycle (7)** — settle debits the measured cost and
  releases the rest; a cost above the cap is clamped to the hold and
  flagged; settling twice charges once; release returns the whole hold
  with no debit on the ledger; releasing a closed lease is a no-op;
  **two runs cannot double-spend the same balance**.
* **Evidence and integrity (6)** — an unbilled run still produces a
  full settlement record; a charged render states the release; an
  in-flight lease banner does not claim to be a charge; a metered run
  leaves the chain `Verified`; a hand-edited balance is reported
  `Broken`; `status()` reconciles balance, holds and policy.
* **Env hygiene** — `CleanEnv` clears all five metering env vars for
  every test. Without it an operator running the suite with a real
  `MILO_METERING=off` in their shell would have every enforcement test
  silently degrade into a no-op that still reports green.

## 6. Result

```
test metering:: ... 45 passed; 0 failed; 0 ignored
test billing::  ...  5 passed; 0 failed; 0 ignored
```

Both exit 0.

`cargo check -p milo-core --lib` over the live tree leaves **no error
and no warning in any file this package touched**:
`metering.rs`, `billing.rs`, `isolation.rs`, `hardening/redaction.rs`,
`tools.rs`, `crates/cli/src/lib.rs`. One further warning was cleared
here in passing: `isolation.rs` imported `std::path::Path` for two
Linux-gated call sites (`FirecrackerRuntime::resolve_binary` and the
`/dev/kvm` probe), so it was an unused import on every other target —
and CI compiles with `-D warnings`. It is now `#[cfg(target_os =
"linux")]`-gated at the import, which is the actual dependency rather
than a blanket `allow`.

The five warnings and one error still reported by that run are all in
files owned by other concurrently-landing work packages
(`agent_wiring_v2.rs`, `knowledge_graph.rs`, `microvm_orchestrator.rs`,
`sandbox/windows.rs`, `task_supervisor.rs`, `module_registry.rs`); they
are listed here rather than silently omitted.

## 7. What is deliberately NOT claimed

* **Not verified: the desktop binary.** `MeteringGate::open` at
  `main.rs:5547` is the same one-token rename verified in the CLI, but
  the Tauri crate is excluded from these runs (its dependencies are not
  in the offline registry cache). The rename was made in both surfaces
  together so they cannot drift.
* **Not verified: a full `--workspace` green.** A full
  `cargo test -p milo-core --lib` was run over the whole tree
  (`wp4-full-lib-run-2026-10-17.log`). It reached **4924 passed /
  46 failed** before the test binary aborted with
  `0xC0000409 STATUS_STACK_BUFFER_OVERRUN` around `trust_graph` /
  `vault`. The failures, by module, are all in files owned by other
  concurrently-landing work packages:

  | module | failures | belongs to |
  |---|---|---|
  | `hardening` (`release_signing`, `redaction`, `gate`) | 23 | item 8 |
  | `module_registry` | 14 | items 2 / 6 |
  | `isolation` | 5 | item 1 |
  | `command_registry` | 1 | item 6 |
  | `evidence` | 1 | item 3 |
  | `bootstrap` | 1 | — |
  | `env_engine` | 1 | — |
  | **`metering`** | **0** | this package |
  | **`billing`** | **0** | this package |

  All 45 metering tests and all 5 billing tests passed *in the full
  run as well as in isolation*, so the package is not dependent on test
  ordering or on a filtered run. The abort site is unrelated to the
  metering path.
* **Not changed: any billing behaviour beyond the margin divisor.** The
  sub-cent floor, the hold semantics, the `enforce`/`warn`/`off`
  contract and the fail-closed refusals are as they were; they are now
  pinned by tests instead of asserted in prose.
* **`MeterTarget::is_free_priced()` was added but enforces nothing.** A
  registry entry priced at zero is exposed as a query, not turned into a
  billing exemption. Making it free is a product decision about who
  absorbs the provider's bill, and making it silently inside the
  enforcement path is the kind of unearned claim this work package
  exists to remove.
* **The before/after test log is attached as evidence of the defect**,
  not as a passing run: `wp4-metering-tests-BEFORE-FIX-2026-10-17.log`
  records 37 passed / 6 failed, and the six failures are the margin bug
  plus four ledger-underfunding assertions that were sized against the
  inflated number.