// Does the `/rollback` arm keep the properties that made it promotable?
//
// `/rollback` restores the previous content of the files the agent
// changed, from the agent's undo stack. Three things can rot that:
//
//   * the arm stops going through `guard_workspace_write` — then it
//     writes into the workspace while the agent is working in that chat,
//     and the two race over the same file,
//   * the arm writes files itself instead of letting the undo stack do
//     it — then the "restore" is a second, different mechanism with
//     different path rules,
//   * the registry un-promotes it while the arm stays — then the button
//     would be grey while the handler still runs.
//
// This gate is structural, not behavioural: it reads the shipped source.
// The runtime proof is the desktop test
// `rollback_restores_the_previous_file_content`.
//
// Usage: node docs/verification/check-rollback-arm.js [main.rs] [command_registry.rs]

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..", "..");
const mainPath = process.argv[2] || path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registryPath = process.argv[3] || path.join(root, "crates", "core", "src", "command_registry.rs");

// A Rust string continuation ("... \<newline>    rest") splits one
// sentence across two lines; joining it first means a check can look
// for the sentence the user would read.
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
// ignoring braces inside string and character literals.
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

// ---- the arm ---------------------------------------------------------------

const arm = extractBlock(main, "CommandId::Rollback =>");

ok("the /rollback arm exists", arm !== null);
if (arm) {
  ok("the /rollback arm is not the stub form",
    !/refusal\(CommandId::Rollback\)/.test(arm));
  ok("the /rollback arm goes through the workspace-write gate",
    /guard_workspace_write\(/.test(arm),
    "a rollback writes into the workspace; without the gate it races the agent");
  ok("the /rollback arm binds its own chat",
    /Some\(args\.chat_id\)/.test(arm));
  ok("the /rollback arm uses the agent's undo stack",
    /\.undo\.lock\(\)/.test(arm) && /\.rollback\(/.test(arm),
    "the undo stack owns the restore; a second mechanism would have different path rules");
  ok("the /rollback arm does not write files itself",
    !/tokio::fs::write|fs::write|remove_file|rename\(|create_dir_all/.test(arm),
    "only the undo stack may write a restored file");
  ok("the /rollback arm reports how much it restored",
    /restored/.test(arm) && /file\(s\)/.test(arm));
  ok("the /rollback arm says so when there is nothing to undo",
    /nothing to roll back/.test(arm));
  ok("the /rollback arm does not guess the count",
    /parse_rollback_count\(/.test(arm));
}

// ---- the counter parser ----------------------------------------------------

const parser = extractBlock(main, "fn parse_rollback_count(");
ok("the count parser exists", parser !== null);
if (parser) {
  ok("an empty argument means one change",
    /text\.is_empty\(\)/.test(parser) && /Ok\(1\)/.test(parser));
  ok("a zero count is refused",
    /n == 0/.test(parser));
  ok("an unreadable count is refused, not guessed",
    /parse\(\)/.test(parser) && /map_err/.test(parser));
}

// ---- the registry side -----------------------------------------------------

const status = extractBlock(registry, "pub const fn status(self) -> CommandStatus {");
const section = extractBlock(registry, "pub const fn section(self) -> Section {");
const mutating = extractBlock(registry, "pub const fn mutating(self) -> bool {");

ok("the registry status table exists", status !== null);
if (status) {
  // The Available arm is the part that ends in
  // `=> CommandStatus::Available,`. A name elsewhere in the function
  // (a refusal arm, a comment) must not satisfy "it is available".
  const availableArm = status.slice(0, status.indexOf("=> CommandStatus::Available,"));
  const unavailableArm = status.slice(status.indexOf("=> CommandStatus::Available,"));
  ok("/rollback is listed as available",
    /\| Self::Rollback/.test(availableArm),
    "the Available arm does not name /rollback");
  ok("/rollback keeps no refusal reason",
    !/Self::Rollback => CommandStatus::Unavailable/.test(unavailableArm));
}
ok("the registry section table exists", section !== null);
if (section) {
  ok("/rollback is a Changes command",
    /Self::Rollback/.test(section) && /Section::Changes/.test(section));
}
ok("the registry mutating set exists", mutating !== null);
if (mutating) {
  ok("/rollback is declared mutating",
    /Self::Rollback/.test(mutating),
    "it writes files back into the workspace, so it needs the write gate");
}

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
