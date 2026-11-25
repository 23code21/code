// Builds `registry-wire-harness-main.rs` — the standalone harness for the
// wire form of the command registry.
//
// WHAT THIS SCRIPT IS FOR
// -----------------------
// The harness compiles the REAL `crates/core/src/command_registry.rs` with
// `rustc`, against the rlibs that already exist in one of the
// workspace's target directories, and then runs the REAL front end
// (`apps/desktop/ui/ide.js`) over the bytes that come out.
//
// Cargo is NOT used: the workspace build lock belongs to another session
// and the machine is memory limited. That also means the rlib hashes
// change whenever the workspace is rebuilt, so the rustc command cannot
// be copied out of an old log — it has to be assembled. This script
// assembles it, so nobody has to type it by hand.
//
// It also checks that the sources the harness needs still exist: the
// registry module and the front end's script. If either is renamed or
// moved, the build fails here with a clear message instead of quietly
// compiling a harness that no longer covers what it claims to cover.
//
// THE NEGATIVE CONTROL
// --------------------
// A harness that has never been seen red is not a harness. So
// `--negative-control` builds a THROWAWAY COPY of the harness in the
// temp directory, sets one row's `needsArg` to the opposite of what its
// own argument template says, and runs it. The copy must go RED.
//
// The copy writes its wire file into the temp directory, so the
// repository's `target/command-registry-wire.json` — the file the
// JavaScript contract check reads — is left exactly as it was.
//
// Run:
//   node docs/verification/build-registry-wire-harness.js [--run]
//   node docs/verification/build-registry-wire-harness.js --negative-control
//
//   --run                build, then run the harness and report its exit code.
//   --negative-control   build the throwaway copy, run it, and require it
//                        to FAIL.
//
// Exit codes of THIS script:
//   0  the harness built (and, with --run, the harness passed; with
//      --negative-control, the copy failed as it must)
//   1  the harness did not build, or (with --run) it did not pass, or
//      (with --negative-control) it did not go red
//   2  the script was called with an argument it does not know

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const harnessRel = path.join('docs', 'verification', 'registry-wire-harness-main.rs');
const harness = path.join(root, harnessRel);
const outDir = path.join(os.tmpdir(), 'opencode');
const outExe = path.join(outDir, 'registry_wire_harness.exe');

// The sources the harness needs. Named here so that a move is a loud
// failure and not a silently smaller proof.
const SOURCES = [
  path.join('crates', 'core', 'src', 'command_registry.rs'),
  path.join('apps', 'desktop', 'ui', 'ide.js'),
  path.join('docs', 'verification', 'lib', 'ui-commands.js'),
];

// The crates the harness links against.
const CRATES = ['serde', 'serde_json'];

// Where the prebuilt rlibs live. The first lane that has every crate
// wins; within a lane the newest rlib of each crate is tried first.
const DEP_DIRS = [
  path.join('target-verify', 'debug', 'deps'),
  path.join('target-i2pr', 'debug', 'deps'),
  path.join('target', 'debug', 'deps'),
];

// How many generations of rlibs to try before giving up on a lane.
const RANKS = 4;

function fail(message, code) {
  console.error('build-registry-wire-harness: ' + message);
  process.exit(code === undefined ? 1 : code);
}

function rlibCandidates(depDir, crateName) {
  const dir = path.join(root, depDir);
  if (!fs.existsSync(dir)) return [];
  const prefix = 'lib' + crateName + '-';
  return fs
    .readdirSync(dir)
    .filter((f) => f.startsWith(prefix) && f.endsWith('.rlib'))
    .map((f) => {
      const full = path.join(dir, f);
      return { full, mtime: fs.statSync(full).mtimeMs };
    })
    .sort((a, b) => b.mtime - a.mtime)
    .map((c) => c.full);
}

function rustcArgs(depDir, externs, sourceRel, outPath) {
  const args = ['--edition', '2021', sourceRel];
  for (const name of Object.keys(externs).sort()) {
    args.push('--extern', name + '=' + path.relative(root, externs[name]));
  }
  args.push('-L', 'dependency=' + depDir);
  args.push('-o', outPath);
  return args;
}

/// The first lane that has every crate, and the newest rlib of each.
function resolveLane() {
  for (const depDir of DEP_DIRS) {
    const externs = {};
    let complete = true;
    for (const crateName of CRATES) {
      const list = rlibCandidates(depDir, crateName);
      if (!list.length) {
        complete = false;
        break;
      }
      externs[crateName] = list[0];
    }
    if (complete) return { depDir: depDir, externs: externs };
    console.log('lane ' + depDir + ': does not hold every crate, skipped');
  }
  return null;
}

/// Build the harness, trying older rlibs when the newest do not fit
/// each other.
function build(depDir, externs, sourceRel, outPath) {
  const candidates = {};
  for (const crateName of CRATES) {
    candidates[crateName] = rlibCandidates(depDir, crateName);
  }
  const depth = Math.min(
    RANKS,
    Math.max.apply(null, CRATES.map((c) => candidates[c].length)),
  );
  for (let rank = 0; rank < depth; rank++) {
    const chosen = {};
    for (const crateName of CRATES) {
      const list = candidates[crateName];
      chosen[crateName] = list[Math.min(rank, list.length - 1)];
    }
    const args = rustcArgs(depDir, chosen, sourceRel, outPath);
    console.log('');
    console.log('rustc ' + args.join(' '));
    const result = spawnSync('rustc', args, { cwd: root, stdio: 'inherit' });
    if (result.status === 0) {
      console.log('rustc exit 0 -> ' + outPath);
      return true;
    }
    console.log('rustc exit ' + result.status + ' with lane ' + depDir + ', rank ' + rank);
  }
  return false;
}

/// The throwaway copy: the harness with a violation built into the
/// subject it checks.
///
/// One row's `needsArg` is set to the opposite of what its own argument
/// template says. The rule "needsArg follows the backend's argument
/// template" has to notice, and the front end's own `needsArgs` has to
/// disagree with the row it was given.
function writeNegativeControl() {
  const negDir = path.join(outDir, 'negctl');
  fs.mkdirSync(negDir, { recursive: true });
  const negSrc = path.join(negDir, 'registry-wire-harness-main.rs');
  const negExe = path.join(negDir, 'registry_wire_harness_negative.exe');
  const negWire = path.join(negDir, 'registry-wire-negative.json');

  let src = fs.readFileSync(harness, 'utf8');

  // The `#[path]` attribute is relative to the harness file, and the
  // copy lives in a temp directory: point it at the real source.
  const absCore = path.join(root, 'crates', 'core', 'src').split(path.sep).join('/');
  src = src.replace(
    /#\[path = "\.\.\/\.\.\/crates\/core\/src\//g,
    '#[path = "' + absCore + '/',
  );

  const anchor = '    let wire_text = serde_json::to_string_pretty(&rows).expect("the rows serialise");\n';
  if (!src.includes(anchor)) {
    fail('the negative control could not find its anchor in the harness');
  }
  // The copy has to be able to change a row, so the binding is mutable
  // here. The harness in the tree keeps the binding it needs and no
  // more.
  const mutable = '    let rows: Vec<Value> = match serde_json::to_value(entries()) {';
  if (!src.includes(mutable)) {
    fail('the negative control could not find the rows binding in the harness');
  }
  src = src.replace(mutable, mutable.replace('let rows:', 'let mut rows:'));
  const inject = [
    '    // NEGATIVE CONTROL — throwaway copy, not the harness in the tree.',
    '    //',
    '    // One row claims the opposite of what its own argument template',
    '    // says. The rule check has to notice, and the front end has to',
    '    // disagree with the row it was handed.',
    '    if let Some(row) = rows.first_mut() {',
    '        let args = row["args"].as_str().unwrap_or("").to_string();',
    '        row["needsArg"] = Value::Bool(!needs_arg_from_template(&args));',
    '    }',
    '',
  ].join('\n');
  src = src.replace(anchor, inject + anchor);

  fs.writeFileSync(negSrc, src);
  console.log('wrote the throwaway copy: ' + negSrc);
  return { negSrc: negSrc, negExe: negExe, negWire: negWire };
}

function main() {
  const argv = process.argv.slice(2);
  const run = argv.includes('--run');
  const negative = argv.includes('--negative-control');
  for (const arg of argv) {
    if (arg !== '--run' && arg !== '--negative-control') {
      fail('unknown argument: ' + arg, 2);
    }
  }
  if (run && negative) {
    fail('--run and --negative-control are separate proofs; run them one at a time', 2);
  }

  if (!fs.existsSync(harness)) fail('the harness source is missing: ' + harness);
  for (const rel of SOURCES) {
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      fail('the source the harness needs is missing: ' + rel);
    }
    const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/).length;
    console.log('source: ' + rel + ' (' + lines + ' lines)');
  }

  fs.mkdirSync(outDir, { recursive: true });

  const lane = resolveLane();
  if (!lane) fail('no lane holds every crate the harness needs');

  if (negative) {
    const neg = writeNegativeControl();
    if (!build(lane.depDir, lane.externs, neg.negSrc, neg.negExe)) {
      fail('the throwaway copy did not build');
    }
    console.log('');
    console.log('run: ' + neg.negExe + ' --wire ' + neg.negWire);
    const result = spawnSync(neg.negExe, ['--wire', neg.negWire], {
      cwd: root,
      stdio: 'inherit',
    });
    console.log('the throwaway copy exited with ' + result.status);
    if (result.status === 0) {
      fail(
        'the throwaway copy PASSED — the harness cannot tell a row whose ' +
          'needsArg contradicts its own template from a correct one, so the ' +
          'harness proves nothing',
      );
    }
    console.log('');
    console.log('the negative control behaved: the harness went red.');
    return;
  }

  if (!build(lane.depDir, lane.externs, harnessRel, outExe)) {
    fail('the harness did not build');
  }

  if (!run) {
    console.log('');
    console.log('built. run it with:');
    console.log('  ' + outExe);
    return;
  }

  console.log('');
  console.log('run: ' + outExe);
  const runResult = spawnSync(outExe, [], { cwd: root, stdio: 'inherit' });
  console.log('harness exit ' + runResult.status);
  if (runResult.status !== 0) fail('the harness did not pass', 1);
}

main();
