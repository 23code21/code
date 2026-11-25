// Does the `/test` arm keep the properties that made it promotable?
//
// `/test` runs the WORKSPACE'S OWN test suite through the core's runner
// (`ToolContext::execute` with `ToolCall::RunTest`). Five things can rot
// that:
//
//   * the arm stops calling the real runner — then it is a second, fake
//     "test" path that answers with something the core never ran,
//   * the arm stops binding its own chat — then it runs another tab's
//     workspace suite, formatted exactly like a correct one,
//   * the arm stops going through the workspace-write gate — then a test
//     run writes build output, fixtures and snapshots while the agent is
//     working in that chat, and the two race over the same file,
//   * the arm invents the passed/failed/ignored numbers — the counts the
//     user must see are the ones the RUNNER printed; a summary the arm
//     composed (or a hardcoded "0 failed") is a lie the real output
//     would have contradicted,
//   * the registry un-promotes it while the arm stays — then the button
//     would be grey while the handler still runs, or the reason would
//     name a gap the build no longer has.
//
// NOTE on what this arm is NOT. Unlike `/memory`, `/test` does not have
// the "writes nothing into the user's tree" property: a test suite by
// design writes `target/`, fixtures and snapshots into the workspace.
// What is true, and gated here, is that the ARM plants no file itself and
// every workspace write happens behind `guard_workspace_write` and inside
// the core runner's sandboxed subprocess (no shell, env allowlist,
// tree-kill on timeout — checked in `tools.rs`, read from the real tree).
//
// This gate is structural, not behavioural: it reads the shipped source.
// The runtime proof is the executed arm run recorded in
// `docs/verification/test-arm-run-2026-10-23.log`.
//
// Usage: node docs/verification/check-test-arm.js [main.rs] [command_registry.rs]
//
// The paths are arguments so the selftest can point this gate at a
// mutated copy: a gate that cannot be shown to fail is not a gate.
// `tools.rs` and `lib.rs` are always read from the real tree (the core
// runner wiring is what the arm depends on, and it is not what the
// selftest mutates).

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..", "..");
const mainPath = process.argv[2] || path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registryPath = process.argv[3] || path.join(root, "crates", "core", "src", "command_registry.rs");
const toolsPath = path.join(root, "crates", "core", "src", "tools.rs");
const libPath = path.join(root, "crates", "core", "src", "lib.rs");

// A Rust string continuation ("... \<newline>    rest") splits one
// sentence across two lines; joining it first means a check can look
// for the sentence the user would read.
const joinContinuations = (src) => src.replace(/\\\r?\n\s*/g, "");

const main = joinContinuations(fs.readFileSync(mainPath, "utf8"));
const registry = joinContinuations(fs.readFileSync(registryPath, "utf8"));
const tools = joinContinuations(fs.readFileSync(toolsPath, "utf8"));
const lib = joinContinuations(fs.readFileSync(libPath, "utf8"));

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

// Prose about a property must not satisfy a check about it: the arm
// says "the runner's REAL output" in a comment, and a check that looked
// for that sentence would be satisfied by the comment alone.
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

const arm = extractBlock(main, "CommandId::Test =>");
const armCode = arm ? stripComments(arm) : "";

ok("the /test arm exists", arm !== null);
if (arm) {
  ok("the /test arm is not the stub form",
    !/refusal\(CommandId::Test\)/.test(armCode));
  ok("the /test arm binds its own chat",
    /Some\(args\.chat_id\)/.test(armCode),
    "a guess would run another tab's workspace suite");
  ok("the /test arm does not fall back to the focused chat",
    !/current_chat_id/.test(armCode),
    "focus is a guess; the suite belongs to the chat that asked");
  ok("the /test arm resolves the chat's own workspace",
    /workspace_for\(&state, cid\)/.test(armCode));
  ok("the /test arm goes through the workspace-write gate",
    /guard_workspace_write\(/.test(armCode),
    "a test run writes build output, fixtures and snapshots; without the gate it races the agent");
  ok("the /test arm writes no file itself",
    !/fs::write|create_dir_all|remove_file|rename\(|OpenOptions/.test(armCode),
    "only the suite it triggers writes, and only behind the gate");
  ok("the /test arm builds the core runner",
    /ToolContext::new\(/.test(armCode));
  ok("the /test arm bounds the subprocess timeout",
    /with_command_timeout\(/.test(armCode),
    "the core default is the bound, but the arm must state it, not inherit it silently");
  ok("the /test arm calls the real runner tool",
    /ToolCall::RunTest/.test(armCode),
    "a second, fake test path would answer with something the core never ran");
  ok("the /test arm executes that call",
    /\.execute\(call\)/.test(armCode));
  ok("the /test arm passes the runner's real output through",
    /res\.output/.test(armCode),
    "the counts the user sees are the ones the runner printed");
  ok("the /test arm reports the real exit status",
    /res\.ok/.test(armCode));
  ok("the /test arm redacts what it prints",
    /redact_secrets/.test(armCode),
    "test output is operator free text and can echo a secret");
  ok("the /test arm bounds what it prints",
    /truncate_utf8/.test(armCode) && /MAX_SEARCH_OUTPUT_BYTES/.test(armCode));
}

// ---- the arm invents no numbers ---------------------------------------------
//
// The passed/failed/ignored counts must come from the runner's output,
// never from a summary the arm composed. After comments are stripped,
// the arm must not: build a regex over the output, parse a count out of
// it, or carry a literal "N passed/failed/ignored" summary of its own.
// (The two words `passed`/`FAILED` the arm prints as its header are not
// numbers and are deliberately allowed.)

if (arm) {
  ok("the /test arm parses no count out of the output",
    !/Regex::new|\.parse::<|\.parse\(\)/.test(armCode),
    "a parsed count is a second source of truth beside the runner's own");
  ok("the /test arm carries no numeric summary of its own",
    !/\d+\s*(passed|failed|ignored|tests?)/i.test(armCode),
    "a literal count is a number the arm invented, not one the runner printed");
}

// ---- the core runner wiring (real tree) -------------------------------------

ok("the core declares the tools module unconditionally",
  /pub mod tools;/.test(lib) && !/#\[cfg\(feature[^\]]*\)\]\s*pub mod tools;/.test(lib),
  "a feature-gated runner would not be in the default build");
ok("the core still dispatches RunTest to the runner",
  /ToolCall::RunTest \{ scope \} => self\.run_test\(/.test(tools),
  "the dispatch arm the /test command drives");
ok("the runner detects the suite from the manifests",
  /detect_test_command\(&self\.root\)/.test(tools),
  "the runner must still find cargo/npm/go/pytest/make/just");

// ---- the registry side ------------------------------------------------------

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
  ok("/test is listed as available",
    /\| Self::Test/.test(availableArm),
    "the Available arm does not name /test");
  ok("/test keeps no refusal reason",
    !/Self::Test => CommandStatus::Unavailable/.test(unavailableArm));
}
ok("the old stub reason is gone",
  !/the desktop drives no test runner/.test(stripComments(registry)),
  "the reason that named a gap the build no longer has must not survive as a live refusal");
ok("the registry section table exists", section !== null);
if (section) {
  // `/test` runs the suite, which makes it proof beside `/verify`.
  const at = section.indexOf("Self::Test");
  ok("/test is in the section table", at >= 0);
  if (at >= 0) {
    const armText = section.slice(at + "Self::Test".length).split("Self::")[0];
    ok("/test is a Quality command",
      /Section::Quality/.test(armText),
      "it runs the suite, which is proof beside /verify: " + armText.trim());
    ok("/test is not in the Unavailable bucket",
      !/Section::Unavailable/.test(armText));
  }
}
ok("the registry mutating set exists", mutating !== null);
if (mutating) {
  ok("/test is declared mutating",
    /Self::Test/.test(mutating),
    "it writes build output and fixtures into the workspace, so it needs the write gate");
}
ok("the registry template names a filter, not a path",
  /args: "\[filter\]"/.test(registry),
  "the runner appends the scope as a suite filter argument");
// The help is captured out of the Test spec itself, so another command's
// help that happens to mention the gate cannot satisfy this check.
const testHelp = /id: CommandId::Test,[\s\S]*?help: "([^"]*)"/.exec(registry);
ok("the /test help text exists", testHelp !== null);
if (testHelp) {
  const h = testHelp[1];
  ok("the /test help names the gate",
    /workspace-write gate/.test(h),
    "help must carry the gate it goes through: " + h);
  ok("the /test help says the filter is not a path",
    /not a path/.test(h),
    "help must say the argument is a filter, not a path: " + h);
}

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
