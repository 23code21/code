// Do the two promoted command arms keep the properties that made them
// promotable, and does the trajectory recorder still flush?
//
// `/replay` was promoted because the desktop records every run into the
// trajectory store, and `/export` because the workspace's review queue is
// persisted. Both promises are made by a handful of lines, and a later
// edit can quietly break them:
//
//   * a `/replay` arm that stops reading the store (or that starts
//     writing) would claim a capability it no longer has,
//   * an `/export` arm that wrote into the user's repository instead of
//     Milo's own data directory would put a file into `git status`,
//   * dropping the recorder's final flush loses the tail of every run —
//     including the `Done` event — while the store still looks populated.
//
// This gate is structural, not behavioural: it reads the shipped source
// and fails when a shape changes. It proves nothing about runtime, and
// the runtime proofs are the harnesses beside it
// (`replay-renderer-harness-*.log`, `export-renderer-harness-*.log`).
//
// Usage: node docs/verification/check-replay-export-arms.js

// Usage: node docs/verification/check-replay-export-arms.js [main.rs] [command_registry.rs]
//
// The paths are arguments so the selftest can point this gate at a
// mutated copy: a gate that cannot be shown to fail is not a gate.

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..", "..");
const mainPath = process.argv[2] || path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registryPath = process.argv[3] || path.join(root, "crates", "core", "src", "command_registry.rs");

// A Rust string continuation ("... \<newline>    rest") splits one
// sentence across two lines. Joining it first means a check can look
// for the sentence the user would read, not for the source's line
// breaks. The continuation only exists inside string literals, so
// joining it cannot change the code's meaning.
const joinContinuations = (src) => src.replace(/\\\r?\n\s*/g, "");

const main = joinContinuations(fs.readFileSync(mainPath, "utf8"));
const registry = joinContinuations(fs.readFileSync(registryPath, "utf8"));

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

// Extract the block that starts at `marker`, matching braces while
// ignoring braces inside string and character literals. Without this a
// `format!("{x}")` would close the block early.
function extractBlock(src, marker) {
  const at = src.indexOf(marker);
  if (at < 0) return null;
  const open = src.indexOf("{", at);
  if (open < 0) return null;
  let depth = 0;
  let i = open;
  while (i < src.length) {
    const c = src[i];
    if (c === '"' || c === "'") {
      const quote = c;
      i++;
      while (i < src.length) {
        if (src[i] === "\\") { i += 2; continue; }
        if (src[i] === quote) { i++; break; }
        i++;
      }
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    if (c === "{") depth++;
    if (c === "}") {
      depth--;
      if (depth === 0) return src.slice(open, i + 1);
    }
    i++;
  }
  return null;
}

// ---- the /replay arm ------------------------------------------------------

const replay = extractBlock(main, "CommandId::Replay =>");

ok("the /replay arm exists", replay !== null);
if (replay) {
  ok("the /replay arm is not the stub form",
    !/refusal\(CommandId::Replay\)/.test(replay));
  ok("the /replay arm reads the run list",
    /list_runs\(/.test(replay),
    "the arm must show which runs the store holds");
  ok("the /replay arm replays one run's events",
    /\.replay\(/.test(replay));
  ok("the /replay arm renders through the bounded renderers",
    /render_replay_runs\(/.test(replay) && /render_replay_events\(/.test(replay));
  ok("the /replay arm binds its own chat",
    /Some\(args\.chat_id\)/.test(replay),
    "a read that guessed the chat would answer with another tab's data");
  ok("the /replay arm writes nothing",
    !/tokio::fs::write|fs::write|remove_file|rename\(/.test(replay),
    "replaying recorded events must not touch the disk");
  ok("the /replay arm does not re-execute a run",
    !/agent\.run\(|CommandId::Execute|spawn\(/.test(replay));
  ok("the /replay arm reports an empty store instead of inventing one",
    /no runs recorded yet/.test(replay));
}

// ---- the /export arm ------------------------------------------------------

const exportArm = extractBlock(main, "CommandId::Export =>");

ok("the /export arm exists", exportArm !== null);
if (exportArm) {
  ok("the /export arm is not the stub form",
    !/refusal\(CommandId::Export\)/.test(exportArm));
  ok("the /export arm goes through the bundle writer",
    /write_export_bundle\(/.test(exportArm));
  ok("the /export arm refuses an empty queue instead of writing an empty file",
    /is_empty\(\)/.test(exportArm) && /false,/.test(exportArm));
  ok("the /export arm binds its own chat",
    /Some\(args\.chat_id\)/.test(exportArm));
}

const writer = extractBlock(main, "async fn write_export_bundle(");
ok("the export writer exists", writer !== null);
if (writer) {
  ok("the export writes into a data directory, not into the workspace",
    /data_dir\.join\("exports"\)/.test(writer),
    "an export must not land in the user's repository");
  ok("the export arm hands the writer Milo's own data directory",
    /write_export_bundle\(&state\.data_dir/.test(exportArm || ""),
    "the arm must not pass the workspace root as the destination");
  ok("the export never writes below the workspace root",
    !/root\.join\(|workspace_root\.join\(|canonical_queue_path/.test(writer));
  ok("the export names the file it wrote",
    /path\.display\(\)/.test(writer) && /export: wrote/.test(writer),
    "an export without a path is not an export");
  ok("the export says that nothing was sent anywhere",
    /nothing was sent anywhere/.test(writer));
  ok("the export counts the items it left out",
    /items_omitted/.test(writer) || /omitted/.test(writer));
}

// ---- the recorder flush ----------------------------------------------------

const pump = extractBlock(main, "if let Err(e) = r.flush().await {");
ok("the trajectory recorder is flushed", pump !== null);
if (pump) {
  ok("the flush is awaited",
    /r\.flush\(\)\.await/.test(main));
  ok("and its failure is not swallowed silently",
    /tracing::warn!/.test(pump),
    "a flush that fails must say so, not disappear");
}

ok("the recorder is created for the run",
  /Recorder::new\(/.test(main));

// ---- the registry side -----------------------------------------------------

const available = extractBlock(registry, "pub const fn status(self) -> CommandStatus {");
ok("the registry status table exists", available !== null);
if (available) {
  const unavailable = available.slice(available.indexOf("Self::Approve"));
  ok("/replay is listed as available",
    /\| Self::Replay/.test(available));
  ok("/export is listed as available",
    /\| Self::Export/.test(available));
  ok("neither /replay nor /export keeps a refusal reason",
    !/Self::Replay => CommandStatus::Unavailable/.test(unavailable)
    && !/Self::Export => CommandStatus::Unavailable/.test(unavailable));
}

const section = extractBlock(registry, "pub const fn section(self) -> Section {");
ok("the registry section table exists", section !== null);
if (section) {
  ok("/replay and /export are Quality commands",
    /Self::Replay/.test(section) && /Self::Export/.test(section)
    && /Section::Quality/.test(section));
  ok("neither lands in the Unavailable bucket",
    !/Self::Replay[\s\S]{0,400}Section::Unavailable/.test(section)
    && !/Self::Export[\s\S]{0,400}Section::Unavailable/.test(section));
}

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
