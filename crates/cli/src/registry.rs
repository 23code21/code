// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE CLI'S VIEW OF THE CANONICAL COMMAND REGISTRY
// ============================================================================
//
// Two surfaces answer the same two questions in this product:
//
//   * the desktop's command palette (the slash bar above the composer)
//   * the terminal (`milo commands`, and the help the terminal prints)
//
// "Which commands exist?" and "which of them actually run?" must have
// one answer in both, or the app and the terminal disagree about what
// the product can do — and the user has no way to tell which one is
// lying.
//
// THE ANSWER IS `code_core::command_registry`
//
// That module is the canonical table: a closed `CommandId` enum, the
// `SPECS` prose table, and the derived `section()` / `status()` that
// say where a command lives and whether it works. The desktop's
// `list_commands` returns `command_registry::entries()` verbatim, so
// the palette's rows ARE the table's rows.
//
// This file reads that table and lays it out for a terminal. It holds
// NO command names, NO section names and NO section order: every word
// it prints comes out of the registry row it is printing. That is the
// whole point of the split — the FACTS belong to one table, the
// LAYOUT belongs to the surface that presents.
//
// (The rule has teeth: a test at the bottom of this file reads this
// source and fails if it ever names a command itself.)
//
// WHY THE TERMINAL NEEDED THIS
//
// The terminal could already run many of these things — `milo sbom`,
// `milo iac`, `milo coverage`, `milo replay`, `milo skills`,
// `milo sched` — but it could not SHOW the product's command set, and
// it could not say which of those commands are stubs. A user who typed
// a command into the app and got "voice is the microphone and speaker
// controls in the top bar" had no way to find that sentence from the
// terminal. Now they can, and the sentence is the same one the app
// shows, because it is the same string.
//
// THE TWO CLI SURFACES ARE NOT THE SAME THING
//
// `milo --help` lists this binary's own subcommands: the kernel
// control plane (`code_core::commands::Command`) — doctor, run,
// deploy, vm-start. The registry above is the PRODUCT's slash
// commands, the ones a user types into a chat. The two are separate
// surfaces on purpose (`command_registry.rs` says so explicitly) and
// the CLI keeps them separate: one is clap's subcommand list, the
// other is the registry listing.
//
// ============================================================================
// HONESTY RULES THIS FILE FOLLOWS
// ============================================================================
//
//  * A command that cannot run is printed WITH the registry's reason.
//    Never a shortened version, never "unavailable", never a guess.
//  * A command that can run is printed WITHOUT a reason. The reason
//    field is `Some` exactly when the command is a stub, and the
//    listing prints exactly what the row carries.
//  * The section order is the registry's. If the registry delivers no
//    sections, the listing is FLAT and says so — the CLI does not
//    invent an order, because an invented order looks authoritative
//    and is wrong.
//  * `--json` emits the registry's own wire form: the same array the
//    desktop's palette receives, field for field.
// ============================================================================

use anyhow::Result;
use code_core::command_registry::{self, CommandEntry};

/// The registry rows, in the registry's own order.
///
/// The desktop's palette payload, unchanged. `milo commands --json`
/// emits exactly the array `list_commands` returns, so a script and
/// the app read the same rows — including the `ok` flag and the
/// `reason` that comes with it.
pub fn registry_entries() -> Vec<CommandEntry> {
    command_registry::entries()
}

/// The registry listing, as `milo commands` prints it and as the
/// terminal's help carries it.
///
/// Read-only and offline: the registry is a pure table, so this needs
/// no kernel, no workspace and no provider.
pub fn help_listing() -> String {
    render_listing(&registry_entries())
}

/// `milo commands` — the product's slash commands, from the canonical
/// registry.
///
/// Exit 0 in all non-error cases: this is an inventory, not a verdict.
/// Nothing here can fail because a command is a stub — a stub is a
/// fact the listing reports, not an error the command raises.
#[allow(clippy::print_stdout)]
pub fn cmd_commands(json: bool) -> Result<u8> {
    let entries = registry_entries();
    if json {
        println!("{}", render_json(&entries)?);
    } else {
        print!("{}", render_listing(&entries));
    }
    Ok(crate::EXIT_OK)
}

/// The machine-readable listing: the registry's own wire form.
///
/// Not a re-encoding of the text above. The rows are the registry
/// rows, serialised by the registry's own `Serialize` implementation,
/// so a consumer sees exactly the fields the desktop's palette sees:
/// `name`, `args`, `help`, `section`, `sectionOrder`, `label`, `ok`,
/// `reason` (only when `ok` is false) and `needsArg`.
pub fn render_json(entries: &[CommandEntry]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(entries)
}

/// The human-readable listing.
///
/// Grouped by the registry's canonical section order, and honest about
/// every command in it: the argument template when the command has
/// one, the availability of every command, and the reason for every
/// command that cannot run.
pub fn render_listing(entries: &[CommandEntry]) -> String {
    let mut out = header(entries.len());
    out.push('\n');
    if entries.is_empty() {
        out.push_str("\n  no command is registered in this build\n");
        return out;
    }
    let width = name_column_width(entries);
    match groups(entries) {
        Some(list) => {
            for group in list {
                out.push('\n');
                out.push_str(group.label);
                out.push_str(":\n");
                for command in &group.commands {
                    out.push_str(&command_line(command, width));
                    if let Some(reason) = command.reason {
                        out.push_str(&reason_line(reason));
                    }
                }
            }
        }
        None => {
            // The flat fallback. The registry delivered no section for
            // at least one command, so there is no canonical order to
            // print and no group a command could be dropped from. The
            // listing keeps the registry's own order and SAYS that the
            // order is missing — an invented section order would look
            // authoritative and be wrong.
            out.push_str("\n  (the registry delivered no section order; listed flat)\n\n");
            for command in entries {
                out.push_str(&command_line(command, width));
                if let Some(reason) = command.reason {
                    out.push_str(&reason_line(reason));
                }
            }
        }
    }
    out
}

// ============================================================================
// LAYOUT
// ============================================================================

/// The heading of the listing.
///
/// The count is READ from the rows, never written down here: a
/// registry that grows tomorrow must not make this line a lie.
fn header(count: usize) -> String {
    format!(
        "code slash commands (canonical registry, {count} command{}):",
        if count == 1 { "" } else { "s" }
    )
}

/// One section of the listing.
struct Group<'a> {
    /// The heading, spelled the way the registry spells it.
    label: &'a str,
    /// The section's position in the registry's canonical order.
    order: u8,
    /// The commands under the heading, in registry order.
    commands: Vec<&'a CommandEntry>,
}

/// The sections of the listing, in the registry's canonical order.
///
/// `None` means the registry delivered no usable section: either there
/// are no rows at all, or at least one row names no section. The
/// caller then prints the flat list.
fn groups<'a>(entries: &'a [CommandEntry]) -> Option<Vec<Group<'a>>> {
    if entries.is_empty() {
        return None;
    }
    let mut out: Vec<Group<'a>> = Vec::new();
    for entry in entries {
        let label = entry.section.trim();
        if label.is_empty() {
            // A command without a section is a command a grouping
            // would DROP. Printing headings anyway would hide it, so
            // the whole listing falls back to the flat form.
            return None;
        }
        match out.iter_mut().find(|group| group.label == label) {
            Some(group) => {
                group.commands.push(entry);
                // Two rows of one section claiming different ranks is
                // registry drift. The smallest rank is the only one
                // that cannot move the section LATER than the
                // registry put it.
                if entry.section_order < group.order {
                    group.order = entry.section_order;
                }
            }
            None => out.push(Group {
                label,
                order: entry.section_order,
                commands: vec![entry],
            }),
        }
    }
    // The canonical order is the registry's `sectionOrder`. The label
    // is only a tiebreak for two sections that claim the same rank —
    // drift the CLI must not resolve by guessing; a stable,
    // alphabetical tiebreak at least makes the output deterministic.
    out.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.label.cmp(b.label)));
    Some(out)
}

/// The width of the name column: the longest `name` plus its argument
/// template, capped.
///
/// The cap keeps one command with a long template from pushing every
/// other description off the right edge. A row longer than the cap
/// simply runs long — a truncated command name would be a lie.
const MAX_NAME_COLUMN: usize = 40;

/// The width of the availability column.
const STATUS_COLUMN: usize = "unavailable".len();

/// The availability of one command, in words.
///
/// The registry's `ok` is a boolean; a terminal needs a word. The two
/// words below are the CLI's own vocabulary for that boolean — they
/// are not registry data and they are not derived from prose.
fn status_word(entry: &CommandEntry) -> &'static str {
    if entry.ok {
        "available"
    } else {
        "unavailable"
    }
}

/// The width of the name column for this listing.
fn name_column_width(entries: &[CommandEntry]) -> usize {
    let longest = entries
        .iter()
        .map(|entry| {
            let args = if entry.args.is_empty() {
                0
            } else {
                1 + entry.args.chars().count()
            };
            entry.name.chars().count() + args
        })
        .max()
        .unwrap_or(0);
    longest.min(MAX_NAME_COLUMN)
}

/// One command line, with its availability and its description.
fn command_line(entry: &CommandEntry, name_width: usize) -> String {
    let mut line = String::from("  ");
    let mut label = entry.name.to_string();
    if !entry.args.is_empty() {
        // The argument template rides with the name: a command that
        // takes an argument is one thing a user can copy, not two.
        label.push(' ');
        label.push_str(entry.args);
    }
    push_padded(&mut line, &label, name_width);
    line.push_str("  ");
    push_padded(&mut line, status_word(entry), STATUS_COLUMN);
    line.push_str("  ");
    line.push_str(entry.help);
    line.push('\n');
    line
}

/// The reason line of a command that cannot run.
///
/// The registry's sentence, verbatim. A shortened reason is a
/// different sentence, and a different sentence is a different truth.
fn reason_line(reason: &str) -> String {
    format!("      reason: {reason}\n")
}

/// Append `text`, padded to `width` columns.
fn push_padded(out: &mut String, text: &str, width: usize) {
    out.push_str(text);
    let used = text.chars().count();
    if used < width {
        for _ in used..width {
            out.push(' ');
        }
    }
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed assertion
    // IS the report. The production paths these tests cover are the
    // ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use code_core::command_registry::Section;

    /// The rows the listing is built from: the REAL registry, not a
    /// copy of it. A test that passes here therefore also holds
    /// against the table the desktop's palette reads.
    fn real_entries() -> Vec<CommandEntry> {
        command_registry::entries()
    }

    /// The listing's blocks: one command line, and the reason line
    /// that follows it when the command carries one.
    fn blocks(text: &str) -> Vec<(&str, Option<&str>)> {
        let mut out: Vec<(&str, Option<&str>)> = Vec::new();
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            if !line.starts_with("  /") {
                continue;
            }
            let reason = lines
                .peek()
                .and_then(|next| next.trim_start().strip_prefix("reason: "))
                .map(|reason| reason.trim());
            if reason.is_some() {
                lines.next();
            }
            out.push((line, reason));
        }
        out
    }

    /// Whether a rendered line belongs to this command.
    ///
    /// The name must be followed by the end of the line or by the
    /// argument template — never by more name, so two names that share
    /// a prefix cannot claim each other's line.
    fn line_is_for(line: &str, entry: &CommandEntry) -> bool {
        let trimmed = line.trim_start();
        let rest = match trimmed.strip_prefix(entry.name) {
            Some(r) => r,
            None => return false,
        };
        rest.is_empty() || rest.starts_with(' ')
    }

    #[test]
    fn every_registered_command_gets_a_line() {
        let entries = real_entries();
        let text = render_listing(&entries);
        let blocks = blocks(&text);
        assert_eq!(
            blocks.len(),
            entries.len(),
            "one line per registered command, none dropped, none doubled"
        );
        for entry in &entries {
            assert!(
                blocks.iter().any(|(line, _)| line_is_for(line, entry)),
                "{} has no line in the listing",
                entry.name
            );
        }
    }

    #[test]
    fn a_stub_is_listed_with_the_registry_reason() {
        let entries = real_entries();
        let stub = entries
            .iter()
            .find(|entry| !entry.ok)
            .expect("the registry documents at least one stub");
        let expected = stub.reason.expect("a stub carries a reason");
        let listing = render_listing(&entries);
        let blocks = blocks(&listing);
        let found = blocks
            .iter()
            .find(|(line, _)| line_is_for(line, stub))
            .expect("the stub has a line");
        assert_eq!(
            found.1,
            Some(expected),
            "{} must carry the registry's own reason",
            stub.name
        );
    }

    #[test]
    fn an_available_command_is_listed_without_a_reason() {
        let entries = real_entries();
        let live = entries
            .iter()
            .find(|entry| entry.ok)
            .expect("the registry registers at least one live command");
        assert!(live.reason.is_none(), "a live command carries no reason");
        let listing = render_listing(&entries);
        let blocks = blocks(&listing);
        let found = blocks
            .iter()
            .find(|(line, _)| line_is_for(line, live))
            .expect("the command has a line");
        assert!(
            found.1.is_none(),
            "{} is available and must not be given a reason",
            live.name
        );
    }

    #[test]
    fn a_command_with_a_template_shows_it() {
        let entries = real_entries();
        let text = render_listing(&entries);
        let blocks = blocks(&text);
        for entry in entries.iter().filter(|entry| !entry.args.is_empty()) {
            let found = blocks
                .iter()
                .find(|(line, _)| line_is_for(line, entry))
                .expect("the command has a line");
            assert!(
                found.0.contains(entry.args),
                "{} must show its argument template",
                entry.name
            );
        }
    }

    #[test]
fn the_groups_follow_the_registry_section_order() {
        let entries = real_entries();
        let text = render_listing(&entries);
        // The headings, in the order the listing prints them. A
        // heading starts at the left margin; a command line and a
        // reason line are indented, so they cannot be mistaken for
        // one.
        let headings: Vec<&str> = text
            .lines()
            .skip(1)
            .filter(|line| !line.starts_with(' ') && line.ends_with(':'))
            .map(|line| line.trim_end_matches(':'))
            .collect();
        // The sections the registry declares, in its order, narrowed to
        // the ones that hold a command. Derived, never written down.
        let expected: Vec<&str> = Section::ORDER
            .iter()
            .map(|section| section.label())
            .filter(|label| entries.iter().any(|entry| entry.section == *label))
            .collect();
        assert_eq!(
            headings, expected,
            "the listing's groups must be the registry's sections in the registry's order"
        );
    }

    #[test]
    fn the_header_counts_the_registry() {
        let entries = real_entries();
        let text = render_listing(&entries);
        let header = text.lines().next().unwrap_or_default();
        assert!(
            header.starts_with("code slash commands (canonical registry, "),
            "the header names the source: {header}"
        );
        assert!(
            header.contains(&format!("{} command", entries.len())),
            "the count must be the registry's own: {header}"
        );
    }

    #[test]
    fn a_registry_without_sections_is_listed_flat() {
        // A registry that delivers no section has no canonical order to
        // print. The CLI must not invent one: it prints a flat list,
        // says that the order is missing, and invents no heading.
        let entries = vec![
            CommandEntry {
                name: "/alpha",
                args: "",
                help: "First command.",
                section: "",
                label: "Alpha",
                ok: true,
                reason: None,
                needs_arg: false,
                section_order: 0,
            },
            CommandEntry {
                name: "/beta",
                args: "<x>",
                help: "Second command.",
                section: "",
                label: "Beta",
                ok: false,
                reason: Some("not wired in this build"),
                needs_arg: true,
                section_order: 0,
            },
        ];
        let text = render_listing(&entries);
        for line in text.lines().skip(1) {
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with("  "),
                "no heading may be invented: {line}"
            );
        }
        assert!(text.contains("/alpha"), "the flat list keeps every command");
        assert!(text.contains("/beta <x>"), "the template is still shown");
        assert!(
            text.contains("reason: not wired in this build"),
            "the reason is still shown"
        );
    }

    #[test]
    fn the_json_listing_is_the_registry_wire_form() {
        let entries = real_entries();
        let json = render_json(&entries).expect("the registry serialises");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let array = value.as_array().expect("an array of rows");
        assert_eq!(array.len(), entries.len());
        for (row, entry) in array.iter().zip(entries.iter()) {
            assert_eq!(row["name"], entry.name);
            assert_eq!(row["args"], entry.args);
            assert_eq!(row["help"], entry.help);
            assert_eq!(row["section"], entry.section);
            assert_eq!(row["sectionOrder"], entry.section_order);
            assert_eq!(row["ok"], entry.ok);
            if entry.ok {
                assert!(
                    row.get("reason").is_none(),
                    "an available command ships no reason key"
                );
            } else {
                assert_eq!(row["reason"], entry.reason.unwrap_or_default());
            }
        }
    }

    #[test]
    fn the_cli_holds_no_second_command_list() {
        // The CLI must not name a command itself: every name it prints
        // comes out of the registry row it is printing. A literal name
        // in this file would be a second list — free to drift, and
        // invisible until someone edits the registry and forgets it.
        //
        // The scan covers this file's own source, comments included, so
        // the file must not mention a command even in prose.
        let source = include_str!("registry.rs");
        for entry in real_entries() {
            let bare = entry.name.trim_start_matches('/');
            assert!(
                !source.contains(&format!("/{bare}")),
                "the CLI names /{bare} itself; the name must come from the registry"
            );
        }
    }
}


