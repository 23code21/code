// ============================================================================
// Standalone execution harness for the CLI'S COMMAND SURFACE.
//
// WHAT IT PROVES
// --------------
// The text `milo commands` prints and the text `milo --help` appends come
// out of the canonical registry and out of nothing else: this harness
// compiles the REAL `crates/cli/src/registry.rs` — the CLI's renderer —
// against the REAL `crates/core/src/command_registry.rs`, runs it, and
// hands the bytes to `docs/verification/check-cli-surface.js`, which
// compares them row by row with the registry it parsed from the source.
//
// The two halves use the same rows from two different directions: the
// JavaScript check reads the Rust SOURCE, this harness executes the Rust
// CODE. A renderer that grew a command of its own, dropped one, invented
// a section or shortened a reason cannot satisfy both.
//
// WHAT IS REAL HERE
//   * `crates/core/src/command_registry.rs`      — verbatim, via `#[path]`
//   * `crates/cli/src/registry.rs`               — verbatim, via `#[path]`
//   * the two `use milo_core::command_registry` paths and the
//     `crate::EXIT_OK` the CLI's renderer names are supplied by this
//     crate root, which is what `crates/cli/src/lib.rs` supplies in the
//     real build (`extern crate self as milo_core` is the usual spelling
//     for "this crate is also reachable under that name").
//
// WHAT IS NOT PROVEN HERE
//   * clap itself. `milo --help` is clap rendering a `Command`; what this
//     harness covers is the `after_help` payload clap is handed
//     (`milo_cli::help_listing()`), which is the part the registry owns.
//     The wiring from `cli_command()` to `Cli::from_arg_matches` is a
//     static check in the gate.
//
// COMPILE (never by hand — `check-cli-surface.js` assembles this)
//   rustc --edition 2021 docs/verification/cli-surface-harness-main.rs \
//     --extern anyhow=target-verify/debug/deps/libanyhow-<hash>.rlib \
//     --extern serde=target-verify/debug/deps/libserde-<hash>.rlib \
//     --extern serde_json=target-verify/debug/deps/libserde_json-<hash>.rlib \
//     -L dependency=target-verify/debug/deps \
//     -o %TEMP%\opencode\cli_surface_harness.exe
//
// RUN
//   cli_surface_harness.exe            print the human-readable listing
//   cli_surface_harness.exe --json     print the registry's wire form
// ============================================================================

#![allow(dead_code)]

// `crates/cli/src/registry.rs` names `milo_core::command_registry` (the
// same path the crate uses in the real build) and `crate::EXIT_OK` (the
// constant `crates/cli/src/lib.rs` defines). Both are supplied here so
// the renderer can be compiled WITHOUT being edited: an edited renderer
// would be a different renderer, and a proof about a different renderer
// is not a proof about this one.
extern crate self as milo_core;

pub const EXIT_OK: u8 = 0;

#[path = "../../crates/core/src/command_registry.rs"]
pub mod command_registry;

#[path = "../../crates/cli/src/registry.rs"]
mod cli_renderer;

fn main() {
    let json = std::env::args().any(|a| a == "--json");
    if json {
        let entries = cli_renderer::registry_entries();
        match cli_renderer::render_json(&entries) {
            Ok(text) => print!("{text}"),
            Err(e) => {
                eprintln!("cli-surface-harness: serialisation failed: {e}");
                std::process::exit(1);
            }
        }
    } else {
        // Exactly what `milo commands` prints and what `milo --help`
        // appends: `help_listing()` over `command_registry::entries()`.
        print!("{}", cli_renderer::help_listing());
    }
}
