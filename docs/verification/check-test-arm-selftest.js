// Does the `/test` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the two shipped sources into a
// temp directory (never inside the repository), mutates one property at
// a time, and requires the gate to FAIL for each mutation and to PASS on
// the untouched copies.
//
// Usage: node docs/verification/check-test-arm-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-test-arm.js");
const mainSrc = path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registrySrc = path.join(root, "crates", "core", "src", "command_registry.rs");

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-test-gate-"));
const mainCopy = path.join(work, "main.rs");
const registryCopy = path.join(work, "command_registry.rs");

const pristineMain = fs.readFileSync(mainSrc, "utf8");
const pristineRegistry = fs.readFileSync(registrySrc, "utf8");

function runGate(mainText, registryText) {
  fs.writeFileSync(mainCopy, mainText);
  fs.writeFileSync(registryCopy, registryText);
  const res = spawnSync(process.execPath, [gate, mainCopy, registryCopy], {
    encoding: "utf8",
  });
  return { code: res.status, out: (res.stdout || "") + (res.stderr || "") };
}

function mutation(name, mainText, registryText, expect) {
  const before = runGate(pristineMain, pristineRegistry);
  if (before.code !== 0) {
    ok(name + " (baseline)", false, "the untouched sources already fail the gate");
    return;
  }
  const after = runGate(mainText, registryText);
  const changed = mainText !== pristineMain || registryText !== pristineRegistry;
  ok(name + " (the mutation changes the source)", changed);
  ok(name + " (the gate fails)", after.code !== 0,
    "the gate still passed; it does not see this regression");
  if (after.code !== 0 && expect) {
    ok(name + " (the gate names the reason)", after.out.includes(expect),
      "expected the output to mention: " + expect);
  }
}

// The arm's own text, so a mutation cannot land in a DIFFERENT arm that
// happens to contain the same call.
function armSlice(src, marker, nextMarker) {
  const start = src.indexOf(marker);
  const end = src.indexOf(nextMarker, start);
  if (start < 0 || end < 0) return null;
  return { start: start, end: end, text: src.slice(start, end) };
}

// A registry function block, so a mutation of `Self::Test` in ONE table
// (status / section / mutating) cannot silently edit the other two.
function blockSlice(src, startMarker, endMarker) {
  const start = src.indexOf(startMarker);
  const end = src.indexOf(endMarker, start);
  if (start < 0 || end < 0) return null;
  return { start: start, end: end, text: src.slice(start, end) };
}

function replaceBlock(src, block, newText) {
  return src.slice(0, block.start) + newText + src.slice(block.end);
}

// 1. The arm falls back to the stub form.
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutated = pristineMain.slice(0, arm.start)
    + "CommandId::Test => (false, milo_core::command_registry::refusal(CommandId::Test)),\n            "
    + pristineMain.slice(arm.end);
  mutation("/test becomes a stub again", mutated, pristineRegistry,
    "stub form");
}

// 2. The arm stops calling the real runner (a second, fake test path).
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutatedArm = arm.text.replace(
    "milo_core::tools::ToolCall::RunTest { scope }",
    "milo_core::tools::ToolCall::GitStatus",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm stops calling the real runner", mutated, pristineRegistry,
    "real runner tool");
}

// 3. The arm invents the passed/failed/ignored numbers.
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutatedArm = arm.text.replace(
    /out\.push_str\(&redact_secrets\(&truncate_utf8\(\s*&res\.output,\s*MAX_SEARCH_OUTPUT_BYTES,\s*\)\)\);/,
    'out.push_str("0 passed; 0 failed; 0 ignored");',
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm invents the counts", mutated, pristineRegistry,
    "real output");
}

// 4. The arm stops going through the workspace-write gate.
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutatedArm = arm.text.replace(
    "guard_workspace_write(&state, cid)",
    "Ok(())",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm drops the workspace-write gate", mutated, pristineRegistry,
    "workspace-write gate");
}

// 5. The arm stops binding its own chat.
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutatedArm = arm.text.replace(
    "let chat_id = Some(args.chat_id);",
    "let chat_id = None;",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm stops binding its own chat", mutated, pristineRegistry,
    "binds its own chat");
}

// 6. The arm stops bounding the subprocess timeout.
{
  const arm = armSlice(pristineMain, "CommandId::Test => {", "CommandId::Commit => {");
  const mutatedArm = arm.text.replace(
    /\.with_command_timeout\(\s*milo_core::tools::DEFAULT_COMMAND_TIMEOUT_SECS,?\s*\)/,
    "",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm stops bounding the timeout", mutated, pristineRegistry,
    "bounds the subprocess timeout");
}

// 7. The registry un-promotes /test (out of the Available arm).
{
  const sb = blockSlice(pristineRegistry,
    "pub const fn status(self) -> CommandStatus {",
    "pub const fn spec(self)");
  const mutatedStatus = sb.text.replace(/\s*\| Self::Test/, "");
  const mutated = replaceBlock(pristineRegistry, sb, mutatedStatus);
  mutation("the registry un-promotes /test", pristineMain, mutated,
    "listed as available");
}

// 8. The registry drops the mutating flag for /test.
{
  const mb = blockSlice(pristineRegistry,
    "pub const fn mutating(self) -> bool {",
    "pub struct CommandSpec");
  const mutatedMutating = mb.text.replace(/\s*\| Self::Test/, "");
  const mutated = replaceBlock(pristineRegistry, mb, mutatedMutating);
  mutation("the registry drops the /test mutating flag", pristineMain, mutated,
    "declared mutating");
}

// 9. The registry files /test outside Quality.
{
  const sb = blockSlice(pristineRegistry,
    "pub const fn section(self) -> Section {",
    "pub const fn status(self)");
  const mutatedSection = sb.text.replace(/\s*\| Self::Test/, "");
  const mutated = replaceBlock(pristineRegistry, sb, mutatedSection);
  mutation("the registry files /test outside Quality", pristineMain, mutated,
    "in the section table");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
