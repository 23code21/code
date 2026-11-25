# attic/milo_studio/parallel_backup

Parked 19.10.2026. Not deleted, not compiled, not referenced.

## What this was

Seven files copied out of `crates/core/src/milo_studio/` while that
module was being reshaped: `agents.rs`, `assembly.rs`, `domain.rs`,
`orchestrator.rs`, `prompt.rs`, `render.rs`, `store.rs`. Roughly
7,400 lines.

## Why it is parked

It was a safety copy made mid-refactor, and the refactor finished.
The directory has no `mod.rs` and nothing declared it, so it was
never compiled — but it sat INSIDE the module directory, where a
reader counting files would count twenty-two modules instead of the
six that `mod.rs` actually declares:

    pub mod assembly;   pub mod director;   pub mod domain;
    pub mod engine;     pub mod promptc;     pub mod store;

`docs/verification/unreached-source-check.js` reports exactly this
("UNREACHED TREE ... has no mod.rs and nothing declares it"), and it
is the same trap the sibling `attic/milo_studio_superseded` was: dead
code inside a live directory reads as live code.

## What is NOT parked

The film loop that ships is `crates/core/src/milo_studio/`, bound to
the desktop through `apps/desktop/src-tauri/src/studio.rs`. Nothing in
this directory is a prerequisite for it.