# attic/module_registry_tests

Parked 19.10.2026. Not deleted, not compiled, not referenced.

## What this was

741 lines of unit tests for `crates/core/src/module_registry.rs`
— the staged-module ledger's own test suite, kept in a sibling
directory and pulled in with `#[cfg(test)] mod tests;`.

## Why it is parked

Its subject is gone. Every one of these tests exercises a `scan`
submodule:

    super::scan::production_text(src)
    super::scan::count_references(&text, module)

`module_registry.rs` was truncated to zero bytes at one point (this
is the truncation that broke the crate outright: `commands.rs` calls
`Finding`, `surface_report` and `verify` out of a module that exported
nothing). `module_registry.rs` was rebuilt from what `lib.rs` actually
gates, and the rebuild carries the public surface — `Finding`,
`ModuleAudit`, `surface_report`, `verify` — but not `scan`, whose two
functions have no surviving declaration to test.

Wiring the file back in as-is would not compile, and it would fail at
the first line. The tests are parked rather than deleted because two
of them pin a real regression that is worth keeping in mind when
`scan` is written again:

> The cut rule must not be "truncate at the first `#[cfg(test)]`".
> `execution_ticket.rs` has a single test-only item at its end;
> cutting there hid 94% of the file and made the module look
> unwired when it was fully referenced.

## What exists instead

`module_registry.rs` now carries its own `#[cfg(test)] mod tests`
covering the same public contract from the other direction: the
ledger is non-empty, every row has a purpose and a real file, feature
names are unique, an unreadable tree is an `Err` rather than a clean
pass, and the default build contains no staged module.

## If `scan` is ever written again

1. Add `pub mod scan;` to `module_registry.rs`.
2. `production_text` must strip comments AND mask `#[cfg(test)]`
   items while preserving byte offsets and everything after them.
3. `count_references` counts occurrences in that masked text.
4. Move this file back to `crates/core/src/module_registry/tests.rs`
   and add `#[cfg(test)] mod tests;` to the module.
5. Run `cargo test -p milo-core module_registry`.