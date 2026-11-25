// Measure what `ipc-response-check.js` covered BEFORE the Studios surface
// was in scope, so the number is a measurement and not a claim.
//
// The "before" version is reconstructed by reverting the two changes in a
// copy: the UI module list and the Rust source. Everything else is the
// shipped gate, so the difference is exactly the coverage that was added.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const src = fs.readFileSync('docs/verification/ipc-response-check.js', 'utf8');

const before = src
  .replace(
    /const UI_MODULES = \[[\s\S]*?\];/,
    "const UI_MODULES = ['ide.js', 'ide-engineering.js', 'video-studio.js', 'video-generator.js'];"
  )
  .replace(
    /const beRaw = cliPaths\[1\][\s\S]*?\.join\('\\n'\);/,
    [
      'const beRaw = fs.readFileSync(',
      "  cliPaths[1] || path.join(root, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs'),",
      "  'utf8'",
      ');',
    ].join('\n')
  );

if (before === src) { console.error('the reconstruction did not change anything'); process.exit(2); }

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-resp-before-'));
// The gate resolves the tree from `__dirname/../..`, so the copy has to sit
// at the SAME depth it occupies in the repository. Beside the scratch tree it
// resolved up to the temp dir and scanned nothing.
const gateDir = path.join(DIR, 'docs', 'verification');
fs.mkdirSync(gateDir, { recursive: true });
const p = path.join(gateDir, 'ipc-response-check.js');
fs.writeFileSync(p, before);
// The tree it will resolve to is <scratch>/. Point it at the real repo by
// putting the scratch INSIDE the repo is not possible, so instead the
// scratch tree gets a link to the repo's crates and apps.
fs.symlinkSync(path.join(process.cwd(), 'crates'), path.join(DIR, 'crates'), 'junction');
fs.symlinkSync(path.join(process.cwd(), 'apps'), path.join(DIR, 'apps'), 'junction');

function run(file) {
  try {
    const out = execFileSync(process.execPath, [file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const b = run(p);
const a = run('docs/verification/ipc-response-check.js');

function stat(r, label) {
  const line = r.out.split('\n').find((l) => l.startsWith('{'));
  let j = {};
  try { j = JSON.parse(line); } catch (_) { j = {}; }
  console.log(label);
  console.log('  exit                        : ' + r.code);
  console.log('  ui modules scanned          : ' + (j.ui_modules || []).length);
  console.log('  ui_dir_unscanned            : ' + JSON.stringify(j.ui_dir_unscanned));
  console.log('  structs parsed              : ' + j.structs_parsed);
  console.log('  response struct checks      : ' + j.response_struct_checks);
  const t1 = (r.out.split('\n').find((l) => l.includes('t1-response-field-reads')) || '');
  console.log('  t1                          : ' + t1.replace(/\[\[|\]\]/g, ''));
  console.log('');
}

stat(b, 'BEFORE (main.rs only, window unscanned)');
stat(a, 'AFTER  (every shell file, window in scope)');

fs.rmSync(DIR, { recursive: true, force: true });