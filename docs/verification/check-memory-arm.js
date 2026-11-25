// Does the `/memory` arm keep the properties that made it promotable?
//
// `/memory` reads and writes the core's PERSISTED memory store
// (`milo_core::memory`), which the desktop opens under Milo's own data
// directory. Five things can rot that:
//
//   * the arm stops binding its own chat — then it answers with another
//     tab's notes, formatted exactly like a correct answer,
//   * the arm starts writing into the user's repository — a command that
//     drops a file into the working tree puts an untracked file into
//     `git status`, and the store belongs in Milo's own data directory,
//   * the arm loses the scope separation — the project scope id is
//     derived from the workspace, and that is the only thing that keeps
//     one workspace's notes out of another workspace's,
//   * the arm invents a refusal — an unknown scope has to name the
//     scopes that exist, and a note the core drops has to carry the
//     core's own reason,
//   * the registry stops saying what the arm does — a promoted command
//     whose row still reads "unavailable" is a button that explains
//     itself with a sentence about a gap the build no longer has.
//
// This gate is structural, not behavioural: it reads the shipped source.
// The runtime proofs are the desktop tests
// `memory_records_a_note_and_reads_it_back`,
// `memory_refuses_an_unknown_scope_and_a_secret_key`,
// `memory_keeps_one_workspace_out_of_another` and
// `memory_keeps_the_scopes_apart`.
//
// Usage: node docs/verification/check-memory-arm.js [main.rs] [command_registry.rs]
//
// The paths are arguments so the selftest can point this gate at a
// mutated copy: a gate that cannot be shown to fail is not a gate.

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
// says "the store is Milo's own data directory" in a comment, and a
// check that looked for that sentence would be satisfied by the
// comment alone.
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

// ---- the arm ----------------------------------------------------------------

const arm = extractBlock(main, "CommandId::Memory =>");
const armCode = arm ? stripComments(arm) : "";

ok("the /memory arm exists", arm !== null);
if (arm) {
  ok("the /memory arm is not the stub form",
    !/refusal\(CommandId::Memory\)/.test(armCode));
  ok("the /memory arm binds its own chat",
    /Some\(args\.chat_id\)/.test(armCode),
    "a guess would answer with another tab's notes");
  ok("the /memory arm does not fall back to the focused chat",
    !/current_chat_id/.test(armCode),
    "focus is a guess; the notes belong to the chat that asked");
  ok("the /memory arm resolves the chat's own workspace",
    /workspace_for\(&state, cid\)/.test(armCode));
  ok("the /memory arm goes through the command helper",
    /memory_command\(&dir, cid, &root, &argument\)/.test(armCode),
    "the helper is where the behaviour is; the arm only binds the chat");
  ok("the /memory arm refuses without a chat",
    /no active chat: bind a workspace first/.test(armCode));
  ok("the /memory arm writes no file itself",
    !/fs::write|remove_file|rename\(/.test(armCode),
    "the store persists; the arm must not write beside it");
}

// ---- the helper -------------------------------------------------------------

const helper = extractBlock(main, "async fn memory_command(");
const helperCode = helper ? stripComments(helper) : "";
ok("the memory helper exists", helper !== null);
if (helper) {
  ok("the helper opens the core's persisted store",
    /open_memory_store\(data_dir\)/.test(helperCode));
  ok("the helper derives the project scope from the workspace",
    /memory_project_id\(root\)/.test(helperCode),
    "the scope id is what keeps one workspace's notes out of another's");
  ok("the helper offers the three scopes the store has",
    /"project"/.test(helperCode) && /"user"/.test(helperCode) && /"session"/.test(helperCode));
  ok("the helper refuses an unknown scope and names the ones that exist",
    /unknown scope/.test(helperCode) && /project\|user\|session/.test(helperCode));
  ok("the helper passes the core's own refusal through",
    /refused/.test(helperCode),
    "a second sentence about the same refusal is a second truth");
  ok("the helper bounds what it prints",
    /MAX_SEARCH_OUTPUT_BYTES/.test(helperCode));
  ok("the helper redacts what it prints",
    /redact_secrets/.test(helperCode),
    "a note is operator free text");
  ok("the helper writes no file itself",
    !/fs::write|remove_file|rename\(/.test(helperCode));
}

const opener = extractBlock(main, "async fn open_memory_store(");
const openerCode = opener ? stripComments(opener) : "";
ok("the store opener exists", opener !== null);
if (opener) {
  ok("the store is the core's, loaded from disk",
    /milo_core::memory::Memory::load\(/.test(openerCode)
    && /milo_core::memory::Memory::new\(/.test(openerCode),
    "a store nobody can load is a store nobody can use");
  ok("the store is persisted in Milo's own data directory, not in the workspace",
    /with_persistence\(memory_store_root\(data_dir\)\)/.test(openerCode),
    "a file in the working tree would show up in `git status`");
  ok("the store is opened without the mission guard",
    /without_mission_requirement\(\)/.test(openerCode),
    "the desktop's unit of isolation is the workspace, not a mission");
}

const storeRoot = extractBlock(main, "fn memory_store_root(");
const storeRootCode = storeRoot ? stripComments(storeRoot) : "";
ok("the store root helper exists", storeRoot !== null);
if (storeRoot) {
  ok("the store root is inside the data directory",
    /data_dir\.join\("memory"\)/.test(storeRootCode));
  ok("the store root is not derived from a workspace",
    !/root\.join\(|workspace/.test(storeRootCode));
}

const projectId = extractBlock(main, "fn memory_project_id(");
const projectIdCode = projectId ? stripComments(projectId) : "";
ok("the project scope id helper exists", projectId !== null);
if (projectId) {
  ok("the scope id is derived from the canonical workspace path",
    /canonicalize\(\)/.test(projectIdCode),
    "the same workspace must get the same id, or its notes become unreachable");
  ok("the scope id carries a digest, not only the directory name",
    /Sha256|hasher/.test(projectIdCode),
    "two checkouts can share a directory name");
}

// ---- the registry side ------------------------------------------------------

const status = extractBlock(registry, "pub const fn status(self) -> CommandStatus {");
const section = extractBlock(registry, "pub const fn section(self) -> Section {");
const mutating = extractBlock(registry, "pub const fn mutating(self) -> bool {");

ok("the registry status table exists", status !== null);
if (status) {
  const availableArm = status.slice(0, status.indexOf("=> CommandStatus::Available,"));
  const unavailableArm = status.slice(status.indexOf("=> CommandStatus::Available,"));
  ok("/memory is listed as available",
    /\| Self::Memory/.test(availableArm));
  ok("/memory keeps no refusal reason",
    !/Self::Memory => CommandStatus::Unavailable/.test(unavailableArm));
}
ok("the registry section table exists", section !== null);
if (section) {
  const at = section.indexOf("Self::Memory");
  ok("/memory is in the section table", at >= 0);
  if (at >= 0) {
    // The arm text of `/memory`: from the variant up to the next one.
    // The slice starts AFTER the variant name, because splitting a string
    // that begins with the separator returns an empty first element.
    const armText = section
      .slice(at + "Self::Memory".length)
      .split("Self::")[0];
    ok("/memory is an Inventory command",
      /Section::Inventory/.test(armText),
      "a view over what is persisted belongs beside /docs: " + armText.trim());
    ok("/memory is not in the Unavailable bucket",
      !/Section::Unavailable/.test(armText));
  }
}
ok("the registry mutating set exists", mutating !== null);
if (mutating) {
  ok("/memory is not declared mutating",
    !/Self::Memory/.test(mutating),
    "the store lives in Milo's data directory, so the workspace-write gate does not apply");
}

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
