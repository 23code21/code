// Negative controls for `check-module-trees.js`.
//
// The gate asks the question nothing else asked: how many directories under
// crates/core/src are the SAME product, which of them are in the default
// build, and which of them can a user reach. It exists because five trees
// for one product existed at once, and the compile error that would have
// caught it took forty minutes to arrive.
//
// A gate nobody has tried to break is a gate nobody knows is working. Each
// control builds a SMALL scratch tree - the gate only needs lib.rs, the film
// directories, and something outside them that names them - and asserts the
// gate's verdict.
//
// The gate resolves its tree from `__dirname/../..`, so the copy has to sit
// at the same depth it occupies in the repository.
//
// Run: node docs/verification/check-module-trees-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'check-module-trees.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-module-trees-selftest-'));
const P = (...parts) => path.join(DIR, ...parts);

const GATE_COPY = P('docs', 'verification', 'gate.js');
fs.mkdirSync(path.dirname(GATE_COPY), { recursive: true });
fs.copyFileSync(GATE, GATE_COPY);

/** Build a scratch tree: one compiled, reachable film tree by default. */
function build({ extraDeclared = [], extraDirs = [], libExtra = '' } = {}) {
  fs.rmSync(path.join(DIR, 'crates'), { recursive: true, force: true });
  fs.rmSync(path.join(DIR, 'apps'), { recursive: true, force: true });

  const SRC = P('crates', 'core', 'src');
  fs.mkdirSync(path.join(SRC, 'milo_studio'), { recursive: true });
  fs.writeFileSync(path.join(SRC, 'milo_studio', 'mod.rs'), 'pub fn go() {}\n');
  for (const d of extraDirs) {
    fs.mkdirSync(path.join(SRC, d), { recursive: true });
    fs.writeFileSync(path.join(SRC, d, 'mod.rs'), 'pub fn go() {}\n');
  }

  const decls = ['pub mod milo_studio;', ...extraDeclared].join('\n');
  fs.writeFileSync(path.join(SRC, 'lib.rs'), 'pub mod other;\n' + decls + '\n' + libExtra + '\n');

  // A consumer OUTSIDE the film tree, so it counts as reachable.
  const other = P('crates', 'core', 'src', 'other');
  fs.mkdirSync(other, { recursive: true });
  fs.writeFileSync(path.join(other, 'mod.rs'), 'pub fn use_it() { let _ = crate::milo_studio::go(); }\n');

  // And one in the desktop shell.
  const app = P('apps', 'desktop', 'src-tauri', 'src');
  fs.mkdirSync(app, { recursive: true });
  fs.writeFileSync(path.join(app, 'main.rs'), 'fn main() { let _ = milo_core::milo_studio::go(); }\n');
}

function run() {
  try {
    const out = execFileSync(process.execPath, [GATE_COPY], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

// ---- 0. one compiled, reachable tree is green ------------------------------
{
  build();
  const r = run();
  check('control: one compiled and reachable tree is green',
    r.code === 0 && /one tree in the default build/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. a second compiled film tree is caught ------------------------------
//
// The exact situation the gate was written for: five trees for one product,
// all in the default build.
{
  build({ extraDirs: ['film_studio'], extraDeclared: ['pub mod film_studio;'] });
  const r = run();
  check('a second film tree in the default build is caught',
    r.code === 1 && /of these trees are in the default build at once/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 2. a compiled tree nothing outside names is caught --------------------
//
// A draft, not a surface: it compiles, and no user can reach it.
{
  build();
  // Drop the external consumers, leaving the tree declared but unreachable.
  fs.writeFileSync(P('crates', 'core', 'src', 'other', 'mod.rs'), 'pub fn nothing() {}\n');
  fs.writeFileSync(P('apps', 'desktop', 'src-tauri', 'src', 'main.rs'), 'fn main() {}\n');
  const r = run();
  check('a compiled tree with no external consumer is caught',
    r.code === 1 && /compiled but nothing outside it names it/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 3. a tree that is NOT declared is not a false positive ----------------
//
// A directory on disk is not a surface. Only what lib.rs declares compiles.
{
  build({ extraDirs: ['autofilm'] });
  const r = run();
  check('an undeclared directory is NOT reported',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 4. a FEATURE-GATED tree is not a false positive -----------------------
//
// A staged tree is unreachable in a default build, so it is not a second
// surface in the default build. Reporting it as one would put a permanent
// red on the gate for code nobody compiles.
{
  build({
    extraDirs: ['autofilm'],
    extraDeclared: ['pub mod autofilm;'],
    libExtra: '// staged\n#[cfg(feature = "mod-autofilm")]',
  });
  // The gate reads the cfg as belonging to the declaration AFTER it, so the
  // attribute has to sit on the line before the `pub mod`.
  const libPath = P('crates', 'core', 'src', 'lib.rs');
  const lib = fs.readFileSync(libPath, 'utf8');
  fs.writeFileSync(libPath, lib.replace(
    'pub mod autofilm;',
    'pub mod autofilm;'
  ).replace(
    '// staged\n#[cfg(feature = "mod-autofilm")]',
    '#[cfg(feature = "mod-autofilm")]'
  ));
  // Put the attribute directly above the declaration, which is what the
  // gate's regex looks for.
  const t = fs.readFileSync(libPath, 'utf8');
  fs.writeFileSync(libPath, t.split('\n').filter((l) => l !== '#[cfg(feature = "mod-autofilm")]').join('\n')
    .replace('pub mod autofilm;', '#[cfg(feature = "mod-autofilm")]\npub mod autofilm;'));
  const r = run();
  check('a feature-gated tree is NOT reported as a second compiled surface',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 5. a consumer in the ATTIC does not count -----------------------------
//
// `crates/core/attic/` holds the superseded trees. Nothing in it is declared
// in lib.rs, so nothing in it compiles - but the files still say
// `crate::milo_studio::`, and they were counted as consumers. A tree whose
// only namesakes were archived code was reported as REACHABLE.
{
  build();
  const attic = P('crates', 'core', 'attic', 'milo_studio_superseded');
  fs.mkdirSync(attic, { recursive: true });
  fs.writeFileSync(path.join(attic, 'agents.rs'), 'pub fn go() { let _ = crate::milo_studio::go(); }\n');
  // No other consumer.
  fs.writeFileSync(P('crates', 'core', 'src', 'other', 'mod.rs'), 'pub fn nothing() {}\n');
  fs.writeFileSync(P('apps', 'desktop', 'src-tauri', 'src', 'main.rs'), 'fn main() {}\n');
  const r = run();
  check('a consumer in the attic does NOT make a tree reachable',
    r.code === 1 && /compiled but nothing outside it names it/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);