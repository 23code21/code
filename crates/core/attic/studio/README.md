# attic/studio

Parked 18.10.2026. Not deleted, not compiled, not referenced.

## What this was

An autonomous cinematic production loop: `agents`, `assembly`,
`compiler`, `model`, `runner`, `store`, `view`. A `Runner` that walks a
production through stages and reports findings per stage.

## Why it left `crates/core/src`

It was unreachable. `crate::studio` had no reference from any crate
that is built: none from `crates/core` outside this directory, none
from `crates/cli`, none from `apps/desktop/src-tauri/src`. The desktop
binds two DIFFERENT and later modules instead:

  * `apps/desktop/src-tauri/src/studio.rs` imports `milo_core::milo_studio`
  * `apps/desktop/src-tauri/src/studio_ipc.rs` imports `milo_core::autofilm`

So this directory was an earlier attempt at the same product surface,
superseded twice, with nothing left pointing at it.

Two repository gates disagreed about what to do with that:

  * `fix-integrity-check.js` - every file under `crates/core/src` must
    have a `pub mod` declaration.
  * `module-surface-check.js` - a declared module must be reachable, or
    staged AND feature-gated.

Declaring it satisfies the first and fails the second. Staging it is
not expressible: a `staged_modules!` row carries a single FILE, so a
folder module leaf (`studio::view`) has no row that can name it.
Parking the directory outside the crate root satisfies both, keeps
every line, and compiles nothing.

## How to bring it back

Only if a future slice decides this surface is the one to keep. Move
the directory to `crates/core/src/studio`, add `pub mod studio;` to
`lib.rs`, and give it a real caller - a `pub mod` with no caller is
the exact false capability claim `module-surface-check.js` exists to
prevent, and it will fail the gate the moment the file is back.

Check what it would collide with first: `milo_studio` (declared,
reachable from `studio.rs`) and `autofilm` (declared, reachable from
`studio_ipc.rs`) are both live.
