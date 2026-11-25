// Does the `/commit` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the two shipped sources into a
// temp directory, mutates one property at a time, and requires the gate
// to FAIL for each mutation and to PASS on the untouched copies.
//
// Usage: node docs/verification/check-commit-arm-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-commit-arm.js");
const mainSrc = path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registrySrc = path.join(root, "crates", "core", "src", "command_registry.rs");

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-commit-gate-"));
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

// 1. The workspace-write gate disappears from the arm.
{
  const mutated = pristineMain.replace(
    "if let Err(e) = guard_workspace_write(&state, cid).await {",
    "if let Err(e) = Err::<(), String>(\"never\".to_string()) {",
  );
  mutation("the workspace-write gate is removed", mutated, pristineRegistry,
    "workspace-write gate");
}

// 2. The arm falls back to the stub form.
{
  const start = pristineMain.indexOf("CommandId::Commit => {");
  const end = pristineMain.indexOf("CommandId::Compare => {", start);
  const mutated = pristineMain.slice(0, start)
    + "CommandId::Commit => (false, milo_core::command_registry::refusal(CommandId::Commit)),\n            "
    + pristineMain.slice(end);
  mutation("/commit becomes a stub again", mutated, pristineRegistry,
    "stub form");
}

// 3. The arm stages the whole working tree instead of the agent's files.
{
  const mutated = pristineMain.replace(
    "let paths = b.agent.undo.lock().await.touched_paths();",
    "let paths = vec![root.join(\"everything\")];\n                                        let _ = milo_core::git::GitRepo::open(&root).map(|r| r.map(|r| { let _ = r.stage_all(); r }));",
  );
  mutation("the arm stages everything", mutated, pristineRegistry,
    "undo stack");
}

// 4. The helper invents an author instead of refusing.
{
  const mutated = pristineMain.replace(
    ".ok_or_else(|| {\n        anyhow!(\n            \"no author identity (set user.name and user.email in git config, or GIT_AUTHOR_NAME and \\\n             GIT_AUTHOR_EMAIL)\"\n        )\n    })?;",
    ".unwrap_or_else(|| (\"Milo\".to_string(), \"milo@local\".to_string()));",
  );
  mutation("the helper invents an author", mutated, pristineRegistry,
    "refuses without one");
}

// 5. The registry lists /commit as unavailable again.
{
  const statusStart = pristineRegistry.indexOf("pub const fn status(self) -> CommandStatus {");
  const statusEnd = pristineRegistry.indexOf("pub const fn spec(self)");
  const statusBlock = pristineRegistry.slice(statusStart, statusEnd);
  const mutatedStatus = statusBlock.replace("            | Self::Commit\n", "");
  const mutated = pristineRegistry.replace(statusBlock, mutatedStatus);
  mutation("the registry un-promotes /commit", pristineMain, mutated,
    "available");
}

// 6. The registry stops calling /commit mutating.
{
  const mutated = pristineRegistry.replace("                | Self::Commit\n", "");
  mutation("the registry drops the mutating flag", pristineMain, mutated,
    "declared mutating");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
