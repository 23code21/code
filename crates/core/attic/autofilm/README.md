# attic/autofilm

Parked 18.10.2026. Not deleted, not compiled, not referenced.

## What this was

A third autonomous film surface: agents, assembly, a shot compiler,
an orchestrator and a store, over the same product area as
`milo_studio` (which is the one that ships).

## Why it is parked

Two facts, both verified at the moment of the move:

1. **It had no callers.** Its only consumer was
   `apps/desktop/src-tauri/src/studio_ipc.rs`, and that file was
   deleted by its author. After that, the string `autofilm` appeared
   nowhere in the workspace except the `pub mod` line that declared
   it. A module whose only reference is its own declaration is not
   wired; it is a public surface with nothing behind it.

2. **It did not compile.** `cargo check -p milo-core` reported 25
   errors inside this directory - type mismatches, a `?` operator
   over incompatible error types, a `u32`-as-`char` cast, a missing
   `Debug` impl, a missing `provider_prices` method. It was never
   declared while it was being written, so the compiler had never
   seen any of it. Declaring it turned a hidden module into a build
   break.

The alternative to parking - fixing 25 errors in a module nobody
calls - would have produced a lot of compile-clean code with no
product behind it.

## What it collides with

`crates/core/src/milo_studio` is DECLARED, wired from
`apps/desktop/src-tauri/src/studio.rs`, and is the surface the
Studios window actually uses. This directory was a parallel
implementation of the same thing.

## How to bring it back

Only if a slice decides to reconcile it with `milo_studio` rather
than replace it. Move the directory back to `crates/core/src/autofilm`,
add `pub mod autofilm;` to `lib.rs`, and expect the 25 errors above
to come straight back - they are the work. Wiring it means declaring
a consumer too; `module-surface-check.js` will report an undeclared
or unwired module the moment it is back without one.
