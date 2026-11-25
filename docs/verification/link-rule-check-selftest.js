#!/usr/bin/env node
/*
 * link-rule-check-selftest (18.10.2026) - negative controls for
 * `link-rule-check.js`.
 *
 * A gate that cannot go red is a gate that proves nothing, and this one
 * was written by the same consolidation it guards, so the question "does
 * it actually fire?" has to be answered before its green result means
 * anything. Each case builds a throwaway fixture tree, runs the gate
 * against it (`argv[2]`, the same override convention as
 * `identifier-class-check.js`), and asserts the verdict.
 *
 * The fixture lives under the system temp dir. Nothing in the repository
 * is planted or mutated - the alternative, planting a probe into the
 * real tree and reverting it, is the method the project already uses
 * elsewhere and it is the one that can leave a stray file behind if the
 * run dies.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.join(__dirname, 'link-rule-check.js');

const CANON = (extra) => `pub fn canonical_arm_placeholder() {}
${extra}
`;

function fixture(name, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'link-rule-' + name + '-'));
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  return dir;
}

function run(root) {
  let out = '';
  let code = 0;
  try {
    out = execFileSync(process.execPath, [GATE, root], { encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
    code = e.status === undefined ? -1 : e.status;
  }
  return { code, out };
}

// A canonical checkpoint.rs with both arms, plus a fixture body.
function canon(extra) {
  return (
    '// ' + 'x'.repeat(120) + '\n' +
    '#[cfg(windows)]\n' +
    'pub fn is_link_like(m: &std::fs::Metadata) -> bool {\n' +
    '    m.file_attributes() & 0x400 != 0\n' +
    '}\n' +
    '#[cfg(not(windows))]\n' +
    'pub fn is_link_like(m: &std::fs::Metadata) -> bool {\n' +
    '    m.file_type().is_symlink()\n' +
    '}\n' + (extra || '')
  );
}

const cases = [];

// 1. clean fixture -> green
{
  const root = fixture('clean', {
    'crates/core/src/checkpoint.rs': canon(),
    'crates/core/src/mem.rs': 'pub fn f(m: &std::fs::Metadata) -> bool { crate::checkpoint::is_link_like(m) }\n',
  });
  const r = run(root);
  cases.push({ name: 'clean fixture stays green', pass: r.code === 0, got: r.code });
}

// 2. one private copy -> red, and it names the file and line
{
  const root = fixture('copy', {
    'crates/core/src/checkpoint.rs': canon(),
    'crates/core/src/mem.rs': 'pub fn f(m: &std::fs::Metadata) -> bool {\n    m.file_type().is_symlink()\n}\n',
  });
  const r = run(root);
  const names = /mem\.rs:2/.test(r.out);
  cases.push({ name: 'a private copy is caught and located', pass: r.code === 1 && names, got: r.code });
}

// 3. the canonical arms themselves are not a finding
{
  const root = fixture('arms', { 'crates/core/src/checkpoint.rs': canon() });
  const r = run(root);
  cases.push({ name: "the canonical predicate's own arms are not a copy", pass: r.code === 0, got: r.code });
}

// 4. a copy inside #[cfg(test)] is reported, not failed
{
  const root = fixture('inttest', {
    'crates/core/src/checkpoint.rs': canon(),
    'crates/core/src/mem.rs':
      '#[cfg(test)]\nmod tests {\n    #[test]\n    fn premise() {\n        let m = m();\n        assert!(m.file_type().is_symlink());\n    }\n}\n',
  });
  const r = run(root);
  const listed = /test-premise|reported-not-counted/.test(r.out);
  cases.push({ name: 'a test premise is listed but not failed', pass: r.code === 0 && listed, got: r.code });
}

// 5. the canonical predicate missing -> the gate says so, loudly.
//    The file must still clear the gate's own "did I read anything?"
//    floor, or it would be refused before the rule under test runs.
{
  const root = fixture('nocanon', {
    'crates/core/src/checkpoint.rs':
      '// ' + 'y'.repeat(120) + '\npub fn something_else() {}\n',
  });
  const r = run(root);
  const says = /canonical-predicate-present/.test(r.out);
  cases.push({ name: 'a vanished canonical predicate is reported', pass: r.code === 1 && says, got: r.code });
}

// 6. an empty source must not read as "clean" - and must be
//    distinguishable from a real finding, so the answer is its own
//    exit code (2 = could-not-look), not 1
{
  const root = fixture('empty', {
    'crates/core/src/checkpoint.rs': canon(),
    'crates/core/src/empty.rs': '',
  });
  const r = run(root);
  const fatal = /could-not-look/.test(r.out);
  cases.push({
    name: 'an empty source refuses to produce a verdict, and says so in its own code',
    pass: r.code === 2 && fatal,
    got: r.code,
  });
}

// 7. a FileType-shaped guard is listed, never failed - consolidating it
//    would need a FileType API, which does not exist
{
  const root = fixture('ftype', {
    'crates/core/src/checkpoint.rs': canon(),
    'apps/desktop/src-tauri/src/main.rs': 'fn w(entries: Vec<E>) {\n    for e in entries {\n        if e.file_type().map(|t| t.is_symlink()).unwrap_or(false) { return; }\n    }\n}\n',
  });
  const r = run(root);
  const listed = /filetype-shape/.test(r.out);
  cases.push({ name: 'a FileType-shaped guard is listed, not failed', pass: r.code === 0 && listed, got: r.code });
}

let failed = 0;
for (const c of cases) {
  console.log((c.pass ? '  ok   ' : '  FAIL ') + c.name + '   (exit ' + c.got + ')');
  if (!c.pass) failed++;
}
// The "empty source" case is SUPPOSED to make the gate refuse, so the
// note below is part of the assertion, not a leftover.
console.log('  (the "empty source" case expects exit 2 = could-not-look, neither clean nor broken)');
console.log(cases.length + ' cases, ' + failed + ' failed');
console.log(JSON.stringify({ selftest: true, cases: cases.length, failures: failed }));
process.exit(failed === 0 ? 0 : 1);