// ============================================================================
// SUPERSEDED — this file is NOT part of the build.
//
// The `xtask` binary is declared in `crates/core/xtask/Cargo.toml` as:
//
//     [[bin]]
//     name = "xtask"
//     path = "src/main.rs"
//
// so the compiled entry point is `crates/core/xtask/src/main.rs`, NOT this
// file. Cargo's binary auto-discovery only ever looks at `src/main.rs` and
// `src/bin/`, never at a `.rs` file in the crate root, so this file has never
// been compiled by `cargo build --manifest-path crates/core/xtask/Cargo.toml`.
//
// It is a STALE DUPLICATE of `src/main.rs`, kept here only until this note was
// written. `src/main.rs` is a strict superset — it carries the same
// `ReconcileReport` / `Diagnostic` / `parse_diagnostic_line` / `truncate` code
// AND additionally:
//
//   * `mod preflight;` — the workspace-structure preflight, which answers the
//     six structural questions (root manifest declares a workspace, `members`
//     non-empty, every member directory exists, every member has its own
//     manifest, `xtask` is correctly NOT a member, every `pub mod X;` in a
//     member's `src/lib.rs` resolves to a file),
//   * the `preflight` arm in `main()`,
//   * `find_workspace_root()`,
//   * `write_output()`.
//
// WHY THIS FILE IS A HAZARD RATHER THAN HARMLESS REDUNDANCY
// --------------------------------------------------------
// Two copies of the same diagnostic-parsing logic drift. That is the ordinary
// argument for deleting a duplicate, and it is the weaker one. The concrete
// failure is this: a reader (or an agent) who opens `xtask/main.rs` sees a
// `main()` with no `preflight` arm and concludes that the preflight subcommand
// is unwired — a false defect report about a feature that is fully implemented
// and tested in `src/main.rs`. The stale file is missing exactly the thing that
// makes the crate's own `//!` documentation true.
//
// The real entry point is `src/main.rs`. This note exists so that opening
// either file tells you which one you are looking at.
//
// Replacement is a one-line change in `crates/core/xtask/Cargo.toml`
// (`path = "main.rs"`), should the layout ever be inverted on purpose.
// ============================================================================
