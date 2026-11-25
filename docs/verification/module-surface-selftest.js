'use strict';

// module-surface-selftest.js — NEGATIVE CONTROL for `module-surface-check.js`.
//
// A gate that has only ever passed has shown that it can stay quiet, not that
// it can speak. This builds throwaway copies of a miniature workspace, breaks
// exactly one rule in each, and asserts that the gate fails with THAT rule's
// id — and that it passes on the unmodified copy.
//
// If any case here stops failing, the gate is decorative and CI is green for
// the wrong reason. That is the failure this file exists to catch, and it is
// invisible from the gate itself.
//
// Run: node docs/verification/module-surface-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const HERE = __dirname;
const GATE = path.join(HERE, 'module-surface-check.js');

// ---------------------------------------------------------------------------
// The miniature workspace
// ---------------------------------------------------------------------------
//
// Generated FROM a ledger, not written by hand, so the clean case is a real
// result rather than an artefact of an empty tree. It mirrors the real shape:
// a reachable module with a caller, a staged module with its gate and its
// Cargo feature, and a test-only module.
// Only the UNREACHABLE module gets a row. `live_thing` has a caller and
// therefore no ledger entry at all, which is the whole shape of the rule: the
// table records exceptions, not the healthy majority.
const LEDGER = [
  {
    name: 'parked_thing',
    file: 'parked_thing.rs',
    feature: 'mod-parked_thing',
    purpose: 'Real and tested, on no execution path, so it leaves the default public API.',
  },
];

const REGISTRY_HEAD = `// synthetic registry for the module-surface selftest
macro_rules! staged_modules {
    ($($name:literal $file:literal $feature:literal $purpose:literal,)*) => {
        mod table {
            use super::StagedModule;
            pub(super) static STAGED: &[StagedModule] = &[$(
                StagedModule { name: $name, file: $file, feature: $feature, purpose: $purpose },
            )*];
            pub(super) fn feature_enabled(name: &str) -> bool {
                match name { $($feature => cfg!(feature = $feature),)* _ => false }
            }
        }
    };
}

#[derive(Debug, Clone, Copy)]
pub struct StagedModule {
    pub name: &'static str,
    pub file: &'static str,
    pub feature: &'static str,
    pub purpose: &'static str,
}

staged_modules! {
`;

const REGISTRY_TAIL = `
}
`;

function registryRs(ledger) {
  const rows = (ledger || LEDGER)
    .map((m) => `    ${m.name} "${m.file}" "${m.feature}" "${m.purpose}",`)
    .join('\n');
  return `${REGISTRY_HEAD}${rows}${REGISTRY_TAIL}`;
}

function writeWorkspace(root, { lib, manifest, files }, ledger) {
  const src = path.join(root, 'crates', 'core', 'src');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(root, 'crates', 'core', 'Cargo.toml'), manifest);
  fs.writeFileSync(path.join(src, 'lib.rs'), lib);
  fs.writeFileSync(path.join(src, 'module_registry.rs'), registryRs(ledger));
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(src, name), body);
  }
}

function buildWorkspace(overrides = {}) {
  const lib = overrides.lib || [
    'pub mod live_thing;',
    '#[cfg(feature = "mod-parked_thing")]',
    'pub mod parked_thing;',
    '#[cfg(test)]',
    'mod only_in_tests;',
    '',
  ].join('\n');
  const manifest = overrides.manifest || [
    '[package]',
    'name = "milo-core"',
    '',
    '[features]',
    'mod-parked_thing = []',
    '',
  ].join('\n');
  const files = overrides.files || {
    'live_thing.rs': 'pub fn go() {}\n',
    'parked_thing.rs': 'pub fn go() {}\n',
    'consumer.rs': 'pub fn drive() { live_thing::go(); }\n',
    'only_in_tests.rs': '#[test]\nfn t() { live_thing::go(); }\n',
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'module-surface-'));
  writeWorkspace(dir, { lib, manifest, files }, overrides.ledger);
  return dir;
}

// ---------------------------------------------------------------------------
// Run the gate
// ---------------------------------------------------------------------------
function runGate(root) {
  try {
    const out = execFileSync(process.execPath, [GATE, root], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, out, err: '' };
  } catch (e) {
    return {
      code: typeof e.status === 'number' ? e.status : 1,
      out: e.stdout || '',
      err: e.stderr || '',
    };
  }
}

function rulesReported(res) {
  return new Set((res.err.match(/^\[(\w+)\]/gm) || []).map((s) => s.slice(1, -1)));
}

let failures = 0;
function assert(label, cond, detail) {
  if (cond) {
    console.log(`  ok    ${label}`);
  } else {
    failures++;
    console.log(`  FAIL  ${label}${detail ? `\n        ${detail}` : ''}`);
  }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------
console.log('module-surface-selftest');

{
  const dir = buildWorkspace();
  const res = runGate(dir);
  assert('a clean workspace passes', res.code === 0,
    `exit ${res.code}\n${res.err.slice(0, 400)}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  fs.writeFileSync(path.join(dir, 'crates', 'core', 'src', 'brand_new.rs'), 'pub fn x() {}\n');
  fs.appendFileSync(path.join(dir, 'crates', 'core', 'src', 'lib.rs'), 'pub mod brand_new;\n');
  const res = runGate(dir);
  assert('R5: a new unreferenced `pub mod` fails', res.code !== 0 && rulesReported(res).has('R5'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  assert('R5: the failing module is named', /brand_new/.test(res.err));
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  const libPath = path.join(dir, 'crates', 'core', 'src', 'lib.rs');
  fs.writeFileSync(libPath, fs.readFileSync(libPath, 'utf8')
    .replace('#[cfg(feature = "mod-parked_thing")]\n', ''));
  const res = runGate(dir);
  assert('R6: dropping a staged module\'s gate fails', res.code !== 0 && rulesReported(res).has('R6'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace({
    manifest: '[package]\nname = "milo-core"\n\n[features]\n',
  });
  const res = runGate(dir);
  assert('R4: removing the Cargo feature fails', res.code !== 0 && rulesReported(res).has('R4'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  fs.rmSync(path.join(dir, 'crates', 'core', 'src', 'parked_thing.rs'));
  const res = runGate(dir);
  assert('R2: deleting a staged module file fails', res.code !== 0 && rulesReported(res).has('R2'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  const libPath = path.join(dir, 'crates', 'core', 'src', 'lib.rs');
  fs.writeFileSync(libPath, fs.readFileSync(libPath, 'utf8')
    .replace('pub mod parked_thing;', 'pub mod renamed_thing;'));
  fs.writeFileSync(path.join(dir, 'crates', 'core', 'src', 'renamed_thing.rs'), 'pub fn go() {}\n');
  const res = runGate(dir);
  assert('R7: renaming a staged module fails', res.code !== 0 && rulesReported(res).has('R7'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  fs.writeFileSync(
    path.join(dir, 'crates', 'core', 'src', 'consumer.rs'),
    'pub fn drive() { live_thing::go(); parked_thing::go(); }\n',
  );
  const res = runGate(dir);
  assert('R8: wiring a staged module fails on the stale row',
    res.code !== 0 && rulesReported(res).has('R8'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  // A ledger row with no purpose is a row nobody can review, which is how
  // ~1,600 unexplained public items accumulated in the first place.
  const dir = buildWorkspace();
  const regPath = path.join(dir, 'crates', 'core', 'src', 'module_registry.rs');
  fs.writeFileSync(regPath, fs.readFileSync(regPath, 'utf8')
    .replace(/"Real and tested, on no execution path, so it leaves the default public API\."/, '"x"'));
  const res = runGate(dir);
  assert('R3: a purposeless ledger row fails', res.code !== 0 && rulesReported(res).has('R3'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  const regPath = path.join(dir, 'crates', 'core', 'src', 'module_registry.rs');
  fs.writeFileSync(regPath, fs.readFileSync(regPath, 'utf8')
    .replace(/"mod-parked_thing"/, '"mod parked thing"'));
  const res = runGate(dir);
  assert('R4: a feature name with whitespace fails (the padding bug)',
    res.code !== 0 && rulesReported(res).has('R4'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  // R1 - the ledger itself. Every other rule reads the ledger first, so a
  // checker that never proved R1 could pass every R2..R8 case against a
  // table it never validated, and fail all of them against one it cannot
  // parse. Renaming the macro's name so the block is not found is the
  // bluntest version of that: the gate has to say so, not fall through
  // to "no staged modules, nothing wrong".
  const dir = buildWorkspace();
  const regPath = path.join(dir, 'crates', 'core', 'src', 'module_registry.rs');
  fs.writeFileSync(regPath, fs.readFileSync(regPath, 'utf8')
    .replace(/staged_modules! \{/, 'staged_modules_TYPO! {'));
  const res = runGate(dir);
  assert('R1: a missing ledger block fails',
    res.code !== 0 && rulesReported(res).has('R1'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  // R1 - the malformed-row arm. Same rule, different trigger: a row the
  // parser cannot read must be reported by name, not skipped. A skipped
  // malformed row is the worst outcome available here - the module stays
  // declared, stays ungated, and the gate reports the tree as clean.
  const dir = buildWorkspace();
  const regPath = path.join(dir, 'crates', 'core', 'src', 'module_registry.rs');
  fs.writeFileSync(regPath, fs.readFileSync(regPath, 'utf8')
    .replace(/^\s*parked_thing "parked_thing\.rs".*$/m, '    parked_thing'));
  const res = runGate(dir);
  assert('R1: an unreadable ledger row fails',
    res.code !== 0 && rulesReported(res).has('R1'),
    `exit ${res.code}, rules ${[...rulesReported(res)]}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = buildWorkspace();
  fs.rmSync(path.join(dir, 'crates'), { recursive: true, force: true });
  const res = runGate(dir);
  assert('an unreadable tree fails closed, never passes',
    res.code !== 0 && res.code !== 1,
    `exit ${res.code} — a missing crate must not be reported as clean`);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  // The reachability scanner's blind spots are where this gate could
  // silently stop policing. Each of these was a real false negative at some
  // point during the work this gate was written for.
  const cases = [
    ['a mention in a comment does not count', '// live_thing::go()\npub fn drive() {}\n', false],
    ['a mention in a string literal does not count', 'pub const S: &str = "live_thing::go()";\n', false],
    ['a longer identifier is not a reference', 'pub fn drive() { live_thingy::go(); }\n', false],
    ['a real qualified path counts', 'pub fn drive() { live_thing::go(); }\n', true],
    ['a crate-qualified path counts', 'pub fn drive() { crate::live_thing::go(); }\n', true],
    ['a use-with-alias that is then used counts',
      'use live_thing as lt;\npub fn drive() { lt::go(); }\n', true],
    ['a dead use-with-alias does not count',
      'use live_thing as lt;\npub fn drive() {}\n', false],
    ['a field access is not a reference', 'pub fn drive() { self.live_thing::go(); }\n', false],
  ];
  for (const [label, probe, expectReachable] of cases) {
    // The probe lives in a `#[cfg(test)]` module: that declaration is exempt
    // from R5, so the only thing this case can fail on is whether `live_thing`
    // was judged reachable from the probe's PRODUCTION text. A helper module
    // that is itself unaccounted for would add a second, unrelated violation
    // and hide the one under test.
    const dir = buildWorkspace({
      lib: 'pub mod live_thing;\n#[cfg(test)]\nmod probe;\n',
      ledger: [],
      files: {
        'live_thing.rs': 'pub fn go() {}\n',
        'probe.rs': probe,
      },
    });
    const res = runGate(dir);
    const reported = /^\s+live_thing$/m.test(res.err);
    const ok = expectReachable ? !reported : reported;
    assert(label, ok, `exit ${res.code}\n${res.err.slice(0, 300)}`);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

console.log(failures === 0 ? '\nselftest OK' : `\nselftest FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);