# attic/milo_studio_superseded

Parked 19.10.2026. Not deleted, not compiled, not referenced.

## What this was

The first four files of the `milo_studio` film loop, written on
18.10.2026 between 10:10 and 10:19: an agent layer (`agents.rs`), a
production-bible builder (`bible.rs`), a prompt writer (`prompt.rs`)
and a state machine (`state.rs`). Roughly 3,400 lines.

## Why it is parked

The module was rewritten around them. `mod.rs` was last written on
18.10.2026 at 12:23 — two hours after the last of these four files —
and it declares six modules: `assembly`, `director`, `domain`,
`engine`, `promptc` and `store`. Those four names are not among them,
and they never were after the rewrite.

The replacements are not renames, they are a different design:
`promptc.rs` compiles a typed shot specification into a provider
request where `prompt.rs` concatenated prose; `director.rs` plans
story, scenes and shots where `agents.rs` dispatched by agent role;
`state.rs`'s transitions moved into `engine.rs` alongside the driver
that actually advances them.

A file inside a module directory that no `mod` line names is not
"part of the module". It is a trap: every future reader counts the
directory, assumes eleven live modules, and reasons about a design
that stopped existing two hours after it was written. The
`unreached-source-check` gate reports exactly this, and it was the
only reason the directory looked bigger than the module.

## How to bring anything back

1. Move the file to `crates/core/src/milo_studio/`.
2. Add the `pub mod <name>;` line to `mod.rs` in alphabetical order.
3. Run `node docs/verification/unreached-source-check.js` and
   `cargo check -p milo-core`.

Expect real work in step 3. These files predate the schema in
`db.rs` (schema 6) and the store API in `store.rs`, so they will not
compile against either as written.

## What is NOT parked

The film loop that ships is `crates/core/src/milo_studio/`, and it is
the one the desktop binds to through
`apps/desktop/src-tauri/src/studio.rs`. Nothing here is a
prerequisite for it.