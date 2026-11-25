// Does the `/commit` arm keep the properties that made it promotable?
//
// `/commit` stages the files the agent changed and commits them. Three
// things can rot that:
//
//   * the arm stops going through `guard_workspace_write` — then it
//     writes the index and a commit object without the gate that the
//     file view also uses,
//   * the arm stages more than it should — the point of the command is
//     that it stages the files the AGENT changed (its undo stack knows
//     them), not the whole working tree,
//   * the arm invents an author — a commit authored by the tool is a
//     false record of who made the change, so a missing identity has
//     to refuse.
//
// This gate is structural, not behavioural: it reads the shipped source.
// The runtime proof is the desktop test
// `commit_stages_the_agents_files_and_writes_a_commit`.
//
// Usage: node docs/verification/check-commit-arm.js [main.rs] [command_registry.rs]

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

// Prose about a property must not satisfy a check about it: the arm
// says "not a `git add -A` hammer" in a comment, and a check that
// looks for `git add -A` would trip over the sentence that denies it.
function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/\/\/[^\n]*/g, " ");
}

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

const arm = extractBlock(main, "CommandId::Commit =>");
const armCode = arm ? stripComments(arm) : "";

ok("the /commit arm exists", arm !== null);
if (arm) {
  ok("the /commit arm is not the stub form",
    !/refusal\(CommandId::Commit\)/.test(armCode));
  ok("the /commit arm goes through the workspace-write gate",
    /guard_workspace_write\(/.test(armCode),
    "a commit writes the index and a commit object; without the gate it bypasses the file view's boundary");
  ok("the /commit arm binds its own chat",
    /Some\(args\.chat_id\)/.test(armCode));
  ok("the /commit arm refuses an empty message",
    /usage: \/commit/.test(armCode),
    "a commit without a message is not a commit");
  ok("the /commit arm refuses when the agent changed nothing",
    /the agent has not changed a file/.test(armCode));
  ok("the /commit arm takes the files from the agent's undo stack",
    /touched_paths\(\)/.test(armCode),
    "the stack knows exactly which files the agent changed; staging the whole tree is not this command");
  ok("the /commit arm does not stage everything itself",
    !/stage_all\(/.test(armCode),
    "the command stages the agent's files, not the working tree");
}

const helper = extractBlock(main, "async fn commit_agent_changes(");
const helperCode = helper ? stripComments(helper) : "";
ok("the commit helper exists", helper !== null);
if (helper) {
  ok("the helper stages file by file",
    /repo\.stage\(/.test(helperCode) && !/stage_all\(/.test(helperCode));
  ok("the helper commits through the repository",
    /repo\.commit\(/.test(helperCode));
  ok("the helper resolves the author and refuses without one",
    /resolve_author\(/.test(helperCode) && /no author identity/.test(helperCode),
    "a commit authored by the tool is a false record");
  ok("the helper refuses a path outside the workspace",
    /strip_prefix\(root\)/.test(helperCode) && /outside the workspace/.test(helperCode));
  ok("the helper makes the path relative for git",
    /replace\('\\\\', "\/"\)/.test(helperCode),
    "git wants a relative path with / separators");
}

// ---- the registry side -----------------------------------------------------

const status = extractBlock(registry, "pub const fn status(self) -> CommandStatus {");
const section = extractBlock(registry, "pub const fn section(self) -> Section {");
const mutating = extractBlock(registry, "pub const fn mutating(self) -> bool {");

ok("the registry status table exists", status !== null);
if (status) {
  const availableArm = status.slice(0, status.indexOf("=> CommandStatus::Available,"));
  const unavailableArm = status.slice(status.indexOf("=> CommandStatus::Available,"));
  ok("/commit is listed as available",
    /\| Self::Commit/.test(availableArm));
  ok("/commit keeps no refusal reason",
    !/Self::Commit => CommandStatus::Unavailable/.test(unavailableArm));
}
ok("the registry section table exists", section !== null);
if (section) {
  ok("/commit is a Changes command",
    /Self::Commit/.test(section) && /Section::Changes/.test(section));
}
ok("the registry mutating set exists", mutating !== null);
if (mutating) {
  ok("/commit is declared mutating",
    /Self::Commit/.test(mutating),
    "it writes the index and a commit object, so it needs the write gate");
}

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
