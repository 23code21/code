// Does the `/compare` arm keep the properties that made it promotable,
// and does the wiring it needed stay wired?
//
// `/compare` uses core's semantic-diff engine. That engine was a STAGED
// module: behind a Cargo feature that no surface enabled, so no command
// could reach it. Wiring it was the promotion, and it cost three things
// that can silently rot again:
//
//   * the arm stops using the engine (or starts using a different one),
//   * the arm reads files by a path that is not workspace-contained,
//   * the module is re-staged or re-gated, which puts the engine back
//     behind a feature nobody enables.
//
// This gate is structural, not behavioural: it reads the shipped source.
// The runtime proof is the desktop test
// `compare_reports_the_changed_declaration_of_two_real_files`.
//
// Usage: node docs/verification/check-compare-arm.js [main.rs] [command_registry.rs] [lib.rs] [module_registry.rs] [core Cargo.toml]

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..", "..");
const mainPath = process.argv[2] || path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registryPath = process.argv[3] || path.join(root, "crates", "core", "src", "command_registry.rs");
const libPath = process.argv[4] || path.join(root, "crates", "core", "src", "lib.rs");
const ledgerPath = process.argv[5] || path.join(root, "crates", "core", "src", "module_registry.rs");
const manifestPath = process.argv[6] || path.join(root, "crates", "core", "Cargo.toml");

// A Rust string continuation ("... \<newline>    rest") splits one
// sentence across two lines; joining it first means a check can look
// for the sentence the user would read.
const joinContinuations = (src) => src.replace(/\\\r?\n\s*/g, "");

const main = joinContinuations(fs.readFileSync(mainPath, "utf8"));
const registry = joinContinuations(fs.readFileSync(registryPath, "utf8"));
const lib = fs.readFileSync(libPath, "utf8");
const ledger = fs.readFileSync(ledgerPath, "utf8");
const manifest = fs.readFileSync(manifestPath, "utf8");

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

const arm = extractBlock(main, "CommandId::Compare =>");

ok("the /compare arm exists", arm !== null);
if (arm) {
  ok("the /compare arm is not the stub form",
    !/refusal\(CommandId::Compare\)/.test(arm));
  ok("the /compare arm binds its own chat",
    /Some\(args\.chat_id\)/.test(arm));
  ok("the /compare arm goes through the comparison helper",
    /compare_two_files\(/.test(arm),
    "the helper owns the reading, the diffing and the bounds");
  ok("the /compare arm writes nothing",
    !/tokio::fs::write|fs::write|remove_file|rename\(|create_dir_all/.test(arm),
    "/compare reads two files; it must not touch the disk");
  ok("the /compare arm says what to do when the count is wrong",
    /usage: \/compare/.test(arm));
}

const helper = extractBlock(main, "async fn compare_two_files(");
ok("the comparison helper exists", helper !== null);
if (helper) {
  ok("the helper uses core's semantic-diff engine",
    /semantic_diff::SemanticDiff/.test(helper) && /semantic_diff::LineExtractor/.test(helper),
    "the engine is the reason this command exists");
  ok("the helper reads through the workspace-contained reader",
    /read_workspace_file\(/.test(helper),
    "a path that is not workspace-contained must never be read");
  ok("the helper bounds what it reads",
    /MAX_COMPARE_FILE_BYTES/.test(helper));
  ok("the helper redacts before printing",
    /redact_secrets\(/.test(helper));
  ok("the helper bounds what it prints",
    /MAX_COMPARE_OUTPUT_BYTES/.test(helper) && /truncate_utf8\(/.test(helper));
  ok("the helper keeps the truncation marker",
    /TRUNCATION_MARKER/.test(helper));
}

// ---- the registry side -----------------------------------------------------

const status = extractBlock(registry, "pub const fn status(self) -> CommandStatus {");
const section = extractBlock(registry, "pub const fn section(self) -> Section {");
const mutating = extractBlock(registry, "pub const fn mutating(self) -> bool {");

ok("the registry status table exists", status !== null);
if (status) {
  const availableArm = status.slice(0, status.indexOf("=> CommandStatus::Available,"));
  const unavailableArm = status.slice(status.indexOf("=> CommandStatus::Available,"));
  ok("/compare is listed as available",
    /\| Self::Compare/.test(availableArm));
  ok("/compare keeps no refusal reason",
    !/Self::Compare => CommandStatus::Unavailable/.test(unavailableArm));
}
ok("the registry section table exists", section !== null);
if (section) {
  ok("/compare is a Changes command",
    /Self::Compare/.test(section) && /Section::Changes/.test(section));
}
ok("the registry mutating set exists", mutating !== null);
if (mutating) {
  ok("/compare is not declared mutating",
    !/Self::Compare/.test(mutating),
    "it reads two files, it writes nothing");
}

// ---- the wiring ------------------------------------------------------------

ok("the engine is declared in the default build",
  /pub mod semantic_diff;/.test(lib) &&
    !/#\[cfg\(feature = "mod-semantic_diff"\)\]\s*\n\s*pub mod semantic_diff;/.test(lib),
  "a cfg gate would put the engine back behind a feature nobody enables");
ok("the engine has no ledger row any more",
  !/semantic_diff\s+"semantic_diff\.rs"/.test(ledger),
  "a reachable module must not stay in the staged ledger");
ok("the manifest no longer declares the removed feature",
  !/mod-semantic_diff/.test(manifest),
  "a feature nobody enables is a leftover");

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
