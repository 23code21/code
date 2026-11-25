// Negative controls for `check-studio-chain.js`.
//
// A gate nobody has tried to break is a gate nobody knows is working. This
// plants each defect class in a scratch copy of the tree, runs the REAL gate
// against it, and asserts the gate reports it.
//
// The scratch tree is built once and each control edits it in place, rather
// than being rebuilt per control: the gate reads nine files and one
// directory, and copying them eight times turns a sub-second gate into a
// suite nobody runs.
//
// The gate copy must sit at `<scratch>/docs/verification/gate.js` - the SAME
// depth it occupies in the repository - because it resolves the tree from
// `__dirname/../..`. Beside the scratch tree it would resolve up to `<tmp>`
// and every control would fail on a missing file rather than on the
// behaviour under test.
//
// Run: node docs/verification/check-studio-chain-selftest.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'check-studio-chain.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-studio-chain-selftest-'));
const P = (...parts) => path.join(DIR, ...parts);

function copy(rel) {
  const src = path.join(REPO, rel);
  const dst = P(...rel.split('/'));
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

const FILES = [
  'apps/desktop/ui/ide.html',
  'apps/desktop/ui/ide.js',
  'apps/desktop/ui/milo-studios-launch.js',
  'apps/desktop/ui/milo-studios-rail.css',
  'apps/desktop/ui/milo-studios.html',
  'apps/desktop/ui/milo-studios.js',
  'apps/desktop/ui/milo-studios.css',
  'apps/desktop/src-tauri/src/main.rs',
  'apps/desktop/src-tauri/src/studio.rs',
  'crates/core/src/lib.rs',
  'crates/core/src/video_studio/capabilities.rs',
];
FILES.forEach(copy);

// The real `milo_studio` tree has to be in the scratch too. The gate counts
// the film trees present in `crates/core/src`, so a scratch that held only
// the planted tree would count ONE and pass - the control would then be
// testing the arithmetic of a tree that does not exist.
function copyDir(rel) {
  const src = path.join(REPO, rel);
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    if (!e.isFile()) continue;
    const dst = P(...rel.split('/'), e.name);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(path.join(src, e.name), dst);
  }
}
copyDir('crates/core/src/milo_studio');

// The gate's own file, at the depth it expects.
const GATE_COPY = P('docs', 'verification', 'gate.js');
fs.mkdirSync(path.dirname(GATE_COPY), { recursive: true });
fs.copyFileSync(GATE, GATE_COPY);

// A pristine copy of every file a control may edit, so each control starts
// from the same tree.
const PRISTINE = {};
for (const rel of FILES) PRISTINE[rel] = fs.readFileSync(P(...rel.split('/')), 'utf8');

function restore() {
  for (const rel of FILES) fs.writeFileSync(P(...rel.split('/')), PRISTINE[rel]);
  fs.rmSync(P('crates/core/src/autofilm'), { recursive: true, force: true });
  fs.rmSync(P('apps/desktop/src-tauri/src/milo_studios_ipc.rs'), { force: true });
}

function edit(rel, fn) {
  const p = P(...rel.split('/'));
  const before = fs.readFileSync(p, 'utf8');
  const after = fn(before);
  if (after === before) { console.error('control edited nothing in ' + rel); process.exit(2); }
  fs.writeFileSync(p, after);
}

function run() {
  try {
    const out = execFileSync(process.execPath, [GATE_COPY], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

// ---- 0. the unplanted tree is green -----------------------------------------
{
  restore();
  const r = run();
  check('control: the real tree is green',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. the rail button is no longer mounted -------------------------------
{
  restore();
  edit('apps/desktop/ui/ide.js', (t) =>
    t.replace(/state\.films = installStudiosLauncher/, 'state.films = null'));
  const r = run();
  check('a launcher that is never mounted is caught',
    r.code === 1 && /FAIL\s+launcher actually mounted/.test(r.out), 'exit=' + r.code);
}

// ---- 2. the window command is not registered -------------------------------
{
  restore();
  edit('apps/desktop/src-tauri/src/main.rs', (t) =>
    t.replace(/^\s+open_studio_window,\s*$/m, ''));
  const r = run();
  check('an unregistered window command is caught',
    r.code === 1 && /FAIL\s+open_studio_window registered/.test(r.out), 'exit=' + r.code);
}

// ---- 3. the window calls a command nobody answers --------------------------
//
// The direction that was MISSING until this selftest existed: the window
// named `milo_studio_*` and the backend spoke a different name, so every
// call rejected at runtime while the gate was green.
{
  restore();
  edit('apps/desktop/ui/milo-studios.js', (t) =>
    t.replace(/(['"`])(milo_studio_overview)\1/, "$1$2$1,\n    'milo_studio_not_a_real_command'"));
  const r = run();
  check('a command the window calls and nobody registers is caught',
    r.code === 1 && /DANGLING\s+milo_studio_not_a_real_command/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 4. a registered command nothing calls ---------------------------------
{
  restore();
  edit('apps/desktop/src-tauri/src/main.rs', (t) =>
    t.replace(/^\s+(studio::milo_studio_overview),\s*$/m,
      '    studio::milo_studio_overview,\n    studio::milo_studio_orphan_command,'));
  const r = run();
  check('a registered command no window calls is caught',
    r.code === 1 && /UNCALLED\s+studio::milo_studio_orphan_command/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 5. a second film tree enters the default build ------------------------
{
  restore();
  fs.mkdirSync(P('crates/core/src/autofilm'), { recursive: true });
  fs.writeFileSync(P('crates/core/src/autofilm/mod.rs'), 'pub fn go() {}\n');
  edit('crates/core/src/lib.rs', (t) => t + '\npub mod autofilm;\n');
  const r = run();
  check('a second film tree in the default build is caught',
    r.code === 1 && /FAIL\s+at most one film tree/.test(r.out), 'exit=' + r.code);
}

// ---- 6. the second reAPI identity constructor returns ----------------------
{
  restore();
  edit('crates/core/src/video_studio/capabilities.rs', (t) =>
    t + '\nfn reapi_identity() -> ProviderIdentity { ProviderIdentity::default() }\n');
  const r = run();
  check('a second reAPI identity constructor is caught',
    r.code === 1 && /FAIL\s+no second, unreachable reAPI identity constructor/.test(r.out),
    'exit=' + r.code);
}

// ---- 7. the duplicate IPC surface comes back -------------------------------
{
  restore();
  fs.writeFileSync(P('apps/desktop/src-tauri/src/milo_studios_ipc.rs'), '// resurrected\n');
  const r = run();
  check('a duplicate studio IPC surface is caught',
    r.code === 1 && /FAIL\s+no duplicate studio IPC surface/.test(r.out), 'exit=' + r.code);
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);