// Does the mojibake gate actually go red?
//
// A gate that has only ever passed has shown that it can stay quiet, not
// that it can speak. This selftest plants each damage shape in a throwaway
// tree in the OS temp directory (never inside the repository), requires the
// gate to fail, to name the RIGHT shape and the right line - and then
// repairs the plant and requires green again.
//
// It also plants what must NOT be reported, because a gate that screams at
// the German product strings the desktop really ships would be deleted
// within a week, and the damage would walk straight back in.
//
// Usage: node docs/verification/check-mojibake-selftest.js

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const gate = path.join(__dirname, 'check-mojibake.js');

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
};

function runGate(repoRoot) {
  const res = spawnSync(process.execPath, [gate], {
    encoding: 'utf8',
    env: Object.assign({}, process.env, { MILO_REPO_ROOT: repoRoot }),
  });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

// ---- 0. the real repository has to be green first -------------------------
// A negative control measured against a red baseline means nothing: every
// plant below would "pass" whether the gate saw it or not.
const before = runGate(root);
ok('the real repository is green before any of this',
  before.code === 0,
  'run the gate and repair the tree first; it said: ' + before.out.trim().split('\n').slice(-1)[0]);

// ---- the throwaway tree ---------------------------------------------------
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-mojibake-'));
const crates = path.join(work, 'crates', 'demo');
const apps = path.join(work, 'apps', 'demo');
fs.mkdirSync(crates, { recursive: true });
fs.mkdirSync(apps, { recursive: true });

// Five shapes, one file each. Each plant is a line whose number the gate
// has to name, so the assertion can be about the right line and not merely
// about a non-zero exit.
const PLANTS = [
  {
    shape: 'cp1252-decoded three-byte character',
    file: 'three_byte.rs',
    line: 4,
    code: ['fn a() {}', '', '// a comment', 'let s = "usage: /rollback [n] \u00E2\u20AC n must be at least 1";'],
  },
  {
    shape: 'cp1252-decoded two-byte character (C3 xx)',
    file: 'umlaut_c3.rs',
    line: 3,
    code: ['fn b() {}', '', 'let s = "f\u00C3\u00BCr die mappe";'],
  },
  {
    shape: 'cp1252-decoded two-byte character (C2 xx)',
    file: 'degree_c2.rs',
    line: 3,
    code: ['fn c() {}', '', 'let s = "20\u00C2\u00B0C";'],
  },
  {
    shape: 're-encoded replacement character',
    file: 'replacement.js',
    line: 3,
    code: ['function d() {}', '', 'const s = "broken \u00EF\u00BF\u00BD here";'],
  },
  {
    shape: 'non-breaking hyphen',
    file: 'hyphen.rs',
    line: 5,
    code: ['fn e() {}', '', '', '', '// version one\u2011two'],
  },
];

for (const p of PLANTS) {
  fs.writeFileSync(path.join(crates, p.file), p.code.join('\n') + '\n', 'utf8');
}

// What must stay quiet, in the same tree:
//   * a legitimate German product string (the desktop really ships one)
//   * the em-dash, arrows, ellipsis, the Japanese fixtures
//   * the same damage OUTSIDE the source scope (a document, a build dir)
const innocent = [
  'fn f() {}',
  '// Milo speichert Medien lokal \u2014 der Anbieter verlangt eine f\u00F6ffentliche URL.',
  '// \u65E5\u672C\u8A9E \u2192 fixture \u2026 \u00B7 \u00D7 \u2713',
];
fs.writeFileSync(path.join(crates, 'german.rs'), innocent.join('\n') + '\n', 'utf8');
fs.mkdirSync(path.join(work, 'docs'), { recursive: true });
fs.writeFileSync(path.join(work, 'docs', 'notes.md'), 'a \u00E2\u20AC b in a document\n', 'utf8');
fs.mkdirSync(path.join(work, 'crates', 'demo', 'target'), { recursive: true });
fs.writeFileSync(path.join(work, 'crates', 'demo', 'target', 'built.rs'), 'let s = "\u00E2\u20AC";\n', 'utf8');

// ---- 1. every plant is reported, with its own shape and line --------------
for (const p of PLANTS) {
  const res = runGate(work);
  const named = res.out.includes(p.shape);
  const atLine = res.out.includes('line ' + p.line);
  const inFile = res.out.includes(p.file);
  ok(`the gate reports ${p.file} at line ${p.line}`,
    res.code !== 0 && named && inFile && atLine,
    `exit=${res.code} shape=${named} file=${inFile} line=${atLine}`);
}

// ---- 2. and it does not scream at what belongs ----------------------------
{
  const res = runGate(work);
  ok('the legitimate German string is not a finding',
    !res.out.includes('german.rs'),
    'the gate reported a file that carries only chosen characters');
  ok('a document is out of scope',
    !res.out.includes('notes.md'),
    'the gate reads documents; it must read source');
  ok('a build directory is out of scope',
    !res.out.includes('target/built.rs') && !res.out.includes('target\\built.rs'),
    'the gate reads a build directory; build directories hold anything');
}

// ---- 3. repair one plant, the rest still reported -------------------------
{
  const p = PLANTS[0];
  const file = path.join(crates, p.file);
  fs.writeFileSync(file, 'fn a() {}\n\n// a comment\nlet s = "usage: /rollback [n] - n must be at least 1";\n', 'utf8');
  const res = runGate(work);
  ok('repairing one file removes only that finding',
    res.code !== 0 && !res.out.includes(p.shape) && res.out.includes(PLANTS[1].shape),
    'exit=' + res.code);
}

// ---- 4. repair everything, the tree is green again ------------------------
for (const p of PLANTS) fs.rmSync(path.join(crates, p.file), { force: true });
{
  const res = runGate(work);
  ok('a repaired tree is green', res.code === 0, 'exit=' + res.code + '\n' + res.out.split('\n').slice(-2).join('\n'));
}

// ---- 5. and the real repository is still green ----------------------------
{
  const res = runGate(root);
  ok('and the real repository was never touched', res.code === 0, 'exit=' + res.code);
}

fs.rmSync(work, { recursive: true, force: true });

console.log(`\n${pass} passed, ${fails.length} failed`);
if (fails.length > 0) {
  console.log('failed: ' + fails.join(', '));
  process.exit(1);
}
console.log('the mojibake gate can go red: PROVEN');
process.exit(0);
