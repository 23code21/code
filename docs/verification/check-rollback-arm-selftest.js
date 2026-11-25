// Does the `/rollback` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the two shipped sources into a
// temp directory, mutates one property at a time, and requires the gate
// to FAIL for each mutation and to PASS on the untouched copies.
//
// Usage: node docs/verification/check-rollback-arm-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-rollback-arm.js");
const mainSrc = path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registrySrc = path.join(root, "crates", "core", "src", "command_registry.rs");

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-rollback-gate-"));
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

// Replace text inside ONE arm, so a mutation cannot land in a
// different arm that happens to carry the same line.
function mutateInArm(src, marker, from, to) {
  const at = src.indexOf(marker);
  if (at < 0) return src;
  const open = src.indexOf("{", at);
  if (open < 0) return src;
  let depth = 0;
  let i = open;
  while (i < src.length) {
    const c = src[i];
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) break;
    }
    i++;
  }
  const block = src.slice(open, i + 1);
  return src.slice(0, open) + block.replace(from, to) + src.slice(i + 1);
}

// 1. The workspace-write gate disappears from the arm.
{
  const mutated = mutateInArm(
    pristineMain,
    "CommandId::Rollback => {",
    "if let Err(e) = guard_workspace_write(&state, cid).await {",
    "if let Err(e) = Err::<(), String>(\"never\".to_string()) {",
  );
  mutation("the workspace-write gate is removed", mutated, pristineRegistry,
    "workspace-write gate");
}

// 2. The arm falls back to the stub form.
{
  const start = pristineMain.indexOf("CommandId::Rollback => {");
  const end = pristineMain.indexOf("CommandId::Diff => {", start);
  const mutated = pristineMain.slice(0, start)
    + "CommandId::Rollback => (false, milo_core::command_registry::refusal(CommandId::Rollback)),\n            "
    + pristineMain.slice(end);
  mutation("/rollback becomes a stub again", mutated, pristineRegistry,
    "stub form");
}

// 3. The arm writes the file itself instead of letting the undo stack
//    do it — a second mechanism with different path rules.
{
  const mutated = pristineMain.replace(
    "match stack.rollback(n.min(depth)).await {",
    "match Ok(tokio::fs::write(base, b\"x\").await.map(|_| 1)) {",
  );
  mutation("the arm writes files itself", mutated, pristineRegistry,
    "does not write files itself");
}

// 4. The registry lists /rollback as unavailable again. The mutation is
//    confined to the `status()` function: the same text also appears in
//    the section table, and hitting that one would change the section
//    instead of the availability.
{
  const statusStart = pristineRegistry.indexOf("pub const fn status(self) -> CommandStatus {");
  const statusEnd = pristineRegistry.indexOf("pub const fn spec(self)");
  const statusBlock = pristineRegistry.slice(statusStart, statusEnd);
  const mutatedStatus = statusBlock.replace("            | Self::Rollback\n", "");
  const mutated = pristineRegistry.replace(statusBlock, mutatedStatus);
  mutation("the registry un-promotes /rollback", pristineMain, mutated,
    "available");
}

// 5. The registry stops calling /rollback mutating.
{
  const mutated = pristineRegistry.replace("                | Self::Rollback\n", "");
  mutation("the registry drops the mutating flag", pristineMain, mutated,
    "declared mutating");
}

// 6. The counter parser accepts a zero count.
//
// The literal below is byte-exact on purpose: a mutation that does not
// land is a mutation that proves nothing, and the selftest says so
// ("the mutation changes the source"). The message uses a plain ASCII
// hyphen - it is text somebody copies into a shell.
{
  const mutated = pristineMain.replace(
    "    if n == 0 {\n        return Err(\"usage: /rollback [n] - n must be at least 1\".into());\n    }\n",
    "",
  );
  mutation("the parser accepts a zero count", mutated, pristineRegistry,
    "zero count is refused");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
