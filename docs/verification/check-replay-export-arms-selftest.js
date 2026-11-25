// Does the `/replay` + `/export` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the two shipped sources into a
// temp directory, mutates one property at a time, and requires the gate
// to FAIL for each mutation and to PASS on the untouched copies.
//
// Usage: node docs/verification/check-replay-export-arms-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-replay-export-arms.js");
const mainSrc = path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs");
const registrySrc = path.join(root, "crates", "core", "src", "command_registry.rs");

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-arm-gate-"));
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

// A mutation must (a) change the source and (b) make the gate fail. If
// the mutation did not change anything, the test would pass for the
// wrong reason.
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

// 1. The recorder's final flush disappears: the trajectory store loses
//    the tail of every run again.
{
  const mutated = pristineMain.replace(
    "if let Err(e) = r.flush().await {",
    "if let Err(e) = Ok::<(), anyhow::Error>(()) {",
  );
  mutation("the recorder flush is removed", mutated, pristineRegistry,
    "flush");
}

// 2. The export writes into the user's repository instead of Milo's own
//    data directory.
{
  const mutated = pristineMain.replace(
    'data_dir.join("exports")',
    'workspace_root.join("exports")',
  );
  mutation("the export writes into the workspace", mutated, pristineRegistry,
    "data directory");
}

// 3. `/replay` falls back to the stub form.
{
  const start = pristineMain.indexOf("CommandId::Replay => {");
  const end = pristineMain.indexOf("CommandId::Export => {", start);
  const mutated = pristineMain.slice(0, start)
    + "CommandId::Replay => (false, milo_core::command_registry::refusal(CommandId::Replay)),\n            "
    + pristineMain.slice(end);
  mutation("/replay becomes a stub again", mutated, pristineRegistry,
    "stub form");
}

// 4. The registry lists `/replay` as unavailable again.
{
  const mutated = pristineRegistry.replace(
    "            | Self::Replay\n",
    "",
  );
  mutation("the registry un-promotes /replay", pristineMain, mutated,
    "available");
}

// 5. The export stops naming the file it wrote.
{
  const mutated = pristineMain.replace("export: wrote {}", "export: done");
  mutation("the export stops naming its file", mutated, pristineRegistry,
    "path");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
