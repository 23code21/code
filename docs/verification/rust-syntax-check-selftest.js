// rust-syntax-check-selftest.js — negative control for `rust-syntax-check.js`.
//
// A gate that has only ever reported green has shown that it can stay quiet,
// not that it can speak. This drives the gate and its tokenizer into every
// state that must produce a different verdict:
//
//   1. a CRLF source with a multi-line string literal is NOT a finding
//      (rustc normalizes CRLF to LF while reading the source),
//   2. a LONE CR inside a string literal IS a finding
//      (`error: bare CR not allowed in string, use \r`),
//   3. the same two cases end-to-end, by running the real gate script with
//      MILO_REPO_ROOT pointed at a throwaway tree,
//   4. the real repository is green BEFORE any of the above is asserted —
//      a negative control measured against a red baseline is meaningless.
//
// It never writes inside the repository: the throwaway trees are created in
// the OS temp directory and removed afterwards.
//
// Run: node docs/verification/rust-syntax-check-selftest.js
// Exit: 0 when every expectation held, 1 otherwise.

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { crInPlainString } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

let failures = 0;

function check(name, ok, detail) {
  console.log(
    JSON.stringify({ check: name, ok: !!ok, detail: detail === undefined ? null : detail })
  );
  if (!ok) failures++;
}

// ---------------------------------------------------------------------------
// 1. Baseline: the real tree must be green, or nothing below means anything.
// ---------------------------------------------------------------------------
function runGate(repoRoot) {
  const res = spawnSync(
    process.execPath,
    [path.join(__dirname, 'rust-syntax-check.js')],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, MILO_REPO_ROOT: repoRoot },
    }
  );
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

const baseline = runGate(ROOT);
if (baseline.code !== 0) {
  console.log('');
  console.log('The real repository does not pass `rust-syntax-check.js`.');
  console.log('A negative control measured against a red baseline proves nothing,');
  console.log('so this self-test refuses to run.');
  console.log('');
  console.log(baseline.out.split('\n').slice(0, 20).join('\n'));
  process.exit(1);
}
check('baseline:real-tree-is-green', true, null);

// ---------------------------------------------------------------------------
// 2. Tokenizer: CRLF in a multi-line literal is NOT a finding.
// ---------------------------------------------------------------------------
const crlfSrc = [
  'fn main() {',
  '    let s = "SELECT id',
  'FROM chats',
  'WHERE id = ?";',
  '    println!("{}", s);',
  '}',
  '',
].join('\r\n');

const crlfHits = crInPlainString(crlfSrc);
check('tokenizer:crlf-multiline-literal-is-clean', crlfHits.length === 0, crlfHits);

// ---------------------------------------------------------------------------
// 3. Tokenizer: a LONE CR in a string literal IS a finding.
//    (`\r` NOT followed by `\n` — the exact byte rustc rejects.)
// ---------------------------------------------------------------------------
const loneCrSrc = 'fn main() {\n    let s = "a\rb";\n    println!("{}", s);\n}\n';

const loneCrHits = crInPlainString(loneCrSrc);
check(
  'tokenizer:lone-cr-in-literal-is-found',
  loneCrHits.length === 1,
  { hits: loneCrHits.length }
);

// A control on the control: the same source WITHOUT the lone CR is clean, so
// case 3 is not passing because the tokenizer flags every string literal.
const noCrSrc = 'fn main() {\n    let s = "a b";\n    println!("{}", s);\n}\n';
check(
  'tokenizer:no-cr-is-clean',
  crInPlainString(noCrSrc).length === 0,
  { hits: crInPlainString(noCrSrc).length }
);

// ---------------------------------------------------------------------------
// 4. End-to-end: build a throwaway repo and run the real gate against it.
// ---------------------------------------------------------------------------

// The gate scans `<root>/crates` and `<root>/apps/desktop/src-tauri/src`.
function makeRepo(tag, contents) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `milo-rustcr-${tag}-`));
  const srcDir = path.join(dir, 'crates', 'core', 'src');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'Cargo.toml'), '[workspace]\nmembers = []\n');
  fs.writeFileSync(path.join(srcDir, 'probe.rs'), contents);
  return dir;
}

const repoCrlf = makeRepo('crlf', crlfSrc);
const repoLoneCr = makeRepo('lonecr', loneCrSrc);
const repoClean = makeRepo('clean', 'fn main() { let s = "a\nb"; println!("{}", s); }\n');

let e2e;
try {
  e2e = runGate(repoCrlf);
  check('gate:crlf-tree-exits-0', e2e.code === 0, { exit: e2e.code });

  e2e = runGate(repoLoneCr);
  check('gate:lone-cr-tree-exits-1', e2e.code === 1, { exit: e2e.code });
  check(
    'gate:lone-cr-tree-names-the-file',
    /probe\.rs/.test(e2e.out),
    { mentionsProbe: /probe\.rs/.test(e2e.out) }
  );

  e2e = runGate(repoClean);
  check('gate:clean-tree-exits-0', e2e.code === 0, { exit: e2e.code });
} finally {
  for (const d of [repoCrlf, repoLoneCr, repoClean]) {
    try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}

// ---------------------------------------------------------------------------
console.log(JSON.stringify({ summary: true, failures }));
process.exit(failures === 0 ? 0 : 1);
