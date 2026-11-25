// Does the `/memory` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the two shipped sources into a
// temp directory, mutates one property at a time, and requires the gate
// to FAIL for each mutation and to PASS on the untouched copies.
//
// Usage: node docs/verification/check-memory-arm-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-memory-arm.js");
const mainSrc = path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registrySrc = path.join(root, "crates", "core", "src", "command_registry.rs");

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-memory-gate-"));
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
// happens to contain the same sentence.
function armSlice(src, marker, nextMarker) {
  const start = src.indexOf(marker);
  const end = src.indexOf(nextMarker, start);
  if (start < 0 || end < 0) return null;
  return { start: start, end: end, text: src.slice(start, end) };
}

// 1. The arm falls back to the stub form.
{
  const arm = armSlice(pristineMain, "CommandId::Memory => {", "CommandId::Branch => {");
  const mutated = pristineMain.slice(0, arm.start)
    + "CommandId::Memory => (false, milo_core::command_registry::refusal(CommandId::Memory)),\n            "
    + pristineMain.slice(arm.end);
  mutation("/memory becomes a stub again", mutated, pristineRegistry,
    "stub form");
}

// 2. The arm stops binding its own chat.
{
  const arm = armSlice(pristineMain, "CommandId::Memory => {", "CommandId::Branch => {");
  const mutatedArm = arm.text.replace(
    "let chat_id = Some(args.chat_id);",
    "let chat_id = None;",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm stops binding its own chat", mutated, pristineRegistry,
    "binds its own chat");
}

// 3. The arm answers with the focused chat instead of the caller's.
{
  const arm = armSlice(pristineMain, "CommandId::Memory => {", "CommandId::Branch => {");
  const mutatedArm = arm.text.replace(
    "let chat_id = Some(args.chat_id);",
    "let chat_id = state.session.lock().await.as_ref().and_then(|s| s.current_chat_id);",
  );
  const mutated = pristineMain.slice(0, arm.start) + mutatedArm + pristineMain.slice(arm.end);
  mutation("the arm guesses the chat from focus", mutated, pristineRegistry,
    "focused chat");
}

// 4. The store moves into the user's repository.
{
  const mutated = pristineMain.replace(
    ".with_persistence(memory_store_root(data_dir));",
    ".with_persistence(root.join(\".milo\"));",
  );
  mutation("the store is written into the workspace", mutated, pristineRegistry,
    "data directory");
}

// 5. The helper stops refusing an unknown scope.
{
  const mutated = pristineMain.split("unknown scope").join("bad scope");
  mutation("the helper invents its own refusal", mutated, pristineRegistry,
    "unknown scope");
}

// 6. The registry un-promotes /memory.
{
  const statusStart = pristineRegistry.indexOf("pub const fn status(self) -> CommandStatus {");
  const statusEnd = pristineRegistry.indexOf("pub const fn spec(self)");
  const statusBlock = pristineRegistry.slice(statusStart, statusEnd);
  const mutatedStatus = statusBlock.replace("            | Self::Memory\n", "");
  const mutated = pristineRegistry.replace(statusBlock, mutatedStatus);
  mutation("the registry un-promotes /memory", pristineMain, mutated,
    "available");
}

// 7. The registry puts /memory back into the Unavailable bucket.
{
  const mutated = pristineRegistry.replace(
    "            | Self::Skills\n            | Self::Memory => Section::Inventory,",
    "            | Self::Skills => Section::Inventory,",
  ).replace(
    "            | Self::Test\n",
    "            | Self::Test\n            | Self::Memory\n",
  );
  mutation("the registry files /memory under Unavailable", pristineMain, mutated,
    "Inventory");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
