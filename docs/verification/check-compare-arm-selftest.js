// Does the `/compare` arm gate actually catch regressions?
//
// A gate that has never been seen to fail is a gate that might not be
// checking anything. This selftest copies the shipped sources into a
// temp directory, mutates one property at a time, and requires the gate
// to FAIL for each mutation and to PASS on the untouched copies.
//
// Usage: node docs/verification/check-compare-arm-selftest.js

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..", "..");
const gate = path.join(__dirname, "check-compare-arm.js");
const sources = {
  main: path.join(root, "apps", "desktop", "src-tauri", "src", "main.rs"),
  registry: path.join(root, "crates", "core", "src", "command_registry.rs"),
  lib: path.join(root, "crates", "core", "src", "lib.rs"),
  ledger: path.join(root, "crates", "core", "src", "module_registry.rs"),
  manifest: path.join(root, "crates", "core", "Cargo.toml"),
};

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log("PASS  " + name); }
  else { fails.push(name); console.log("FAIL  " + name + (detail ? " - " + detail : "")); }
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "milo-compare-gate-"));
const copies = {};
for (const [key, file] of Object.entries(sources)) {
  copies[key] = path.join(work, path.basename(file));
}
const pristine = {};
for (const [key, file] of Object.entries(sources)) {
  pristine[key] = fs.readFileSync(file, "utf8");
}

function runGate(overrides) {
  for (const [key, file] of Object.entries(copies)) {
    fs.writeFileSync(file, overrides[key] !== undefined ? overrides[key] : pristine[key]);
  }
  const res = spawnSync(process.execPath, [gate, copies.main, copies.registry,
    copies.lib, copies.ledger, copies.manifest], { encoding: "utf8" });
  return { code: res.status, out: (res.stdout || "") + (res.stderr || "") };
}

function mutation(name, overrides, expect) {
  const before = runGate({});
  if (before.code !== 0) {
    ok(name + " (baseline)", false, "the untouched sources already fail the gate");
    return;
  }
  const after = runGate(overrides);
  const changed = Object.keys(overrides).some((k) => overrides[k] !== pristine[k]);
  ok(name + " (the mutation changes the source)", changed);
  ok(name + " (the gate fails)", after.code !== 0,
    "the gate still passed; it does not see this regression");
  if (after.code !== 0 && expect) {
    ok(name + " (the gate names the reason)", after.out.includes(expect),
      "expected the output to mention: " + expect);
  }
}

// 1. The engine is gated again: nobody could reach it.
{
  const mutated = pristine.lib.replace(
    "pub mod semantic_diff;",
    '#[cfg(feature = "mod-semantic_diff")]\npub mod semantic_diff;',
  );
  mutation("the engine is gated again", { lib: mutated }, "default build");
}

// 2. The engine gets a ledger row back while it is reachable.
{
  const mutated = pristine.ledger.replace(
    "staged_modules! {\n",
    'staged_modules! {\n            semantic_diff "semantic_diff.rs" "mod-semantic_diff" "put back",\n',
  );
  mutation("the engine is staged again", { ledger: mutated }, "ledger row");
}

// 3. The removed feature comes back in the manifest.
{
  const mutated = pristine.manifest.replace(
    "[features]",
    "[features]\nmod-semantic_diff = []",
  );
  mutation("the manifest keeps the removed feature", { manifest: mutated }, "removed feature");
}

// 4. The arm falls back to the stub form.
{
  const start = pristine.main.indexOf("CommandId::Compare => {");
  const end = pristine.main.indexOf("CommandId::Diff => {", start);
  const mutated = pristine.main.slice(0, start)
    + "CommandId::Compare => (false, milo_core::command_registry::refusal(CommandId::Compare)),\n            "
    + pristine.main.slice(end);
  mutation("/compare becomes a stub again", { main: mutated }, "stub form");
}

// 5. The helper stops using the engine.
{
  const mutated = pristine.main.replace(
    "let engine = milo_core::semantic_diff::SemanticDiff::new()?;",
    "let engine = milo_core::semantic_diff::LineExtractor::new();",
  );
  mutation("the helper stops naming the engine", { main: mutated }, "engine");
}

// 6. The helper stops reading through the contained reader.
{
  const mutated = pristine.main
    .replace(
      "let before = read_workspace_file(root, a, MAX_COMPARE_FILE_BYTES).await?;",
      "let before = tokio::fs::read(a).await?;",
    )
    .replace(
      "let after = read_workspace_file(root, b, MAX_COMPARE_FILE_BYTES).await?;",
      "let after = tokio::fs::read(b).await?;",
    );
  mutation("the helper reads without containment", { main: mutated }, "contained reader");
}

// 7. The registry un-promotes /compare. The mutation is confined to
//    the `status()` function: the same text also appears in the section
//    table, and hitting that one would change the section instead of
//    the availability.
{
  const statusStart = pristine.registry.indexOf("pub const fn status(self) -> CommandStatus {");
  const statusEnd = pristine.registry.indexOf("pub const fn spec(self)");
  const statusBlock = pristine.registry.slice(statusStart, statusEnd);
  const mutatedStatus = statusBlock.replace("            | Self::Compare\n", "");
  const mutated = pristine.registry.replace(statusBlock, mutatedStatus);
  mutation("the registry un-promotes /compare", { registry: mutated }, "available");
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length) {
  console.log("failed: " + fails.join(", "));
  process.exit(1);
}
