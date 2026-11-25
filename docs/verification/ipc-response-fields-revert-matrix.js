// Revert matrix for ipc-response-fields-check.js.
//
// Each mutation removes exactly one fix and the selftest must notice. A guard
// that does not fail when its fix is reverted is not a guard - it is a
// comment - and this file's history is four checks that looked right and
// reported nothing.
//
// Run:  node docs/verification/ipc-response-fields-revert-matrix.js
//
// Exits non-zero if any mutation is NOT caught, or if any anchor is missing
// (a missing anchor means the mutation was never applied, which would make
// the whole matrix vacuous - so that is a failure here, not a skip).

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const TARGET = path.join(__dirname, 'ipc-response-fields-check.js');
const SELFTEST = path.join(__dirname, 'ipc-response-fields-selftest.js');
const original = fs.readFileSync(TARGET, 'utf8');

// A COPY is mutated, never the real checker.
//
// The first version of this wrote the mutation into the real file and
// restored it in a `finally`. That is correct until the process is killed -
// and a matrix that runs twelve selftests is exactly the kind of thing a
// command timeout kills. It did: an interrupted run left `rename_all` read
// with `[a-z_]+` and the file-wide line mapping off by one, and the next
// clean run reported twenty findings against `bench_overview` that had been
// false for hours.
//
// A guard that verifies other guards must not be able to break them.
// In the temp directory, and NEVER in docs/verification.
//
// It was in docs/verification first, and that directory is not just storage:
// 131 scripts live there and some of them enumerate or load their siblings.
// A killed run left the copy behind, and the next gate to walk the directory
// picked up a mutated copy of the checker as if it were a real script and
// died trying to run it - reported as that gate's failure, which had nothing
// to do with it. Scratch files go where scratch files do not get collected.
const WORK = require('os').tmpdir() + require('path').sep
  + 'ipc-revert-work-' + process.pid + '.js';

// Built rather than written, because the anchors contain a backtick and a
// template literal cannot contain one unescaped.
const TICK = String.fromCharCode(96);

const MUTATIONS = [
  {
    name: 'doc comments are stripped before the field regex',
    from: String.raw`raw.replace(/^[ \t]*\/\/[^\n]*/gm, ' ')`,
    to: 'raw',
  },
  {
    name: 'splitTopLevel does not split on a comma inside a comment',
    from: String.raw`if (c === '/' && body[i + 1] === '/') {`,
    to: 'if (false) {',
  },
  {
    name: 'splitTopLevel keeps the newline after a comment',
    from: 'if (i < body.length) cur += body[i++];',
    to: 'i++;',
  },
  {
    name: 'rename_all reads a value with a capital in it',
    from: String.raw`([A-Za-z_]+)`,
    to: String.raw`([a-z_]+)`,
  },
  {
    name: 'a projection into a holder is not a hand-off',
    from: 'if (projected.test(m[2])) continue;',
    to: '// removed',
  },
  {
    name: 'a holder call matches without a leading dot',
    from: String.raw`const argRe = new RegExp('(?:^|\\.)\\s*state`,
    to: String.raw`const argRe = new RegExp('\\.\\s*state`,
  },
  {
    name: 'an optional field is reported before a wire hit',
    from: 'if (optional.has(field)) {',
    to: 'if (false) {',
  },
  {
    name: 'readsOf honours an explicit region',
    from: 'const tail = region',
    to: 'const tail = (false && region)',
  },
  {
    name: 'an alias is not read file-wide',
    from: 'for (const f of readsOf(src, m[1], line)) out.add(f);',
    to: 'for (const f of readsOf(src, m[1], line, true)) out.add(f);',
  },
  {
    name: 'the file-wide region maps offsets to 1-based lines',
    from: 'lineAt: (o) => countLines(src, 0, o) + 1 };',
    to: 'lineAt: (o) => countLines(src, 0, o) };',
  },
  {
    name: 'an apostrophe in a comment does not swallow the rest of the file',
    from: `if (c === '"' || c === "'" || c === '${TICK}') {`,
    to: `if (c === '${TICK}') {`,
  },
  {
    name: 'a line comment ends the line for the brace walk',
    from: "  if (c === '/' && text[i + 1] === '/') {",
    to: '  if (false) {',
  },
  {
    name: 'a duplicated struct name is marked ambiguous',
    from: 'if (structs.has(m[1])) { ambiguousStruct.add(m[1]); }',
    to: 'if (false) { ambiguousStruct.add(m[1]); }',
  },
  {
    name: 'the import statement settles a duplicated name',
    from: 'const picked = pickByModule(target);',
    to: 'const picked = null;',
  },
  {
    name: 'commands outside main.rs are enumerated',
    from: 'for (const f of rustFiles(path.dirname(MAIN))) tauriSources.set(f, read(f));',
    to: '// removed',
  },
  {
    name: 'a key-indexing helper is a field read',
    from: "if (new RegExp('\\\\b' + p0 + '\\\\s*\\\\[').test(body)) out.add(m[1]);",
    to: 'if (false) out.add(m[1]);',
  },
  {
    name: 'one hop from a plain local is followed',
    from: 'for (const f of localHopReads(b.local, b.file, b.line, r.isList)) fields.add(f);',
    to: '// removed',
  },
];

function runSelftestOnce() {
  try {
    const out = execFileSync(process.execPath, [SELFTEST], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: Object.assign({}, process.env, { MILO_CHECKER: WORK }),
    });
    return { code: 0, out };
  } catch (e) {
    // A killed or crashed child has no exit status. `-1` is not a verdict -
    // it is the absence of one - and counting it as "caught" would let a
    // flaky run prove that a fix is load-bearing.
    const code = (e.status === undefined || e.status === null) ? -1 : e.status;
    return { code, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

function runSelftest() {
  let r = runSelftestOnce();
  if (r.code !== -1) return r;
  // One retry: the matrix runs the selftest thirteen times and the machine
  // is shared, so a single interrupted run says nothing.
  return runSelftestOnce();
}

// Copies from a killed run are removed, and only those: a copy belonging to
// a PID that is still running is another matrix's business.
function sweepWorkCopies() {
  const dir = require('path').dirname(WORK);
  let n = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const m = /^ipc-revert-work-(\d+)\.js$/.exec(e.name);
    if (!m) continue;
    let alive = true;
    try { process.kill(parseInt(m[1], 10), 0); } catch (err) { alive = err.code === 'EPERM'; }
    if (alive) continue;
    try { fs.rmSync(require('path').join(dir, e.name), { force: true }); n++; } catch (_) { /* gone */ }
  }
  return n;
}

const swept = sweepWorkCopies();
if (swept) console.log('  removed ' + swept + ' work copy/copies from a killed run');
if (fs.existsSync(WORK)) {
  console.log('  STALE COPY at ' + WORK + ' - removed');
  fs.rmSync(WORK, { force: true });
}

/**
 * Writes the work copy and waits until it reads back what was written.
 *
 * `writeFileSync` returns when the syscall returns, not when the file is
 * readable by another process. On Windows a newly created `.js` is routinely
 * held for a moment by the defender's scanner, and a child that opens it
 * during that window dies in `node:internal/modules/cjs/loader` before it
 * runs a line. The symptom was indistinguishable from a real verdict: a red
 * baseline, and one mutation that "passed" because the checker it ran was
 * never loaded. Three different wrong conclusions from one race.
 *
 * Read-back-until-it-matches is the cheapest honest answer.
 */
function writeWork(content) {
  for (let attempt = 1; attempt <= 10; attempt++) {
    fs.writeFileSync(WORK, content, 'utf8');
    for (let tries = 0; tries < 10; tries++) {
      let back = null;
      try { back = fs.readFileSync(WORK, 'utf8'); } catch (_) { back = null; }
      if (back === content) return true;
    }
  }
  console.log('  WORK COPY NEVER READ BACK the content written; the matrix cannot');
  console.log('  trust any result from it.');
  return false;
}

console.log('IPC response fields - revert matrix');
console.log('  mutating a copy: ' + path.basename(WORK));

// The baseline runs against the copy too, so it is written unmutated first.
// Without that the baseline reports the selftest's exit for "checker not
// found", which is 1, and a matrix whose baseline is red reads as if the
// whole run were broken.
const baselineOk = writeWork(original);
let baseline;
try { baseline = runSelftest(); } finally { fs.rmSync(WORK, { force: true }); }
console.log('  baseline selftest exit: ' + baseline.code);
if (!baselineOk || baseline.code !== 0) {
  console.log('  BASELINE RED - the mutations below would all "fail", so the');
  console.log('  matrix proves nothing. Fix the baseline first. What it said:');
  for (const line of String(baseline.out).split(/\r?\n/)) {
    if (line.trim()) console.log('    ' + line.trim().slice(0, 160));
  }
}

const missed = [];
let inconclusiveCount = 0;
try {
  for (const m of MUTATIONS) {
    if (!original.includes(m.from)) {
      console.log('  ANCHOR MISS  ' + m.name);
      missed.push(m.name + ' (anchor missing - never applied)');
      continue;
    }
    const mutated = original.replace(m.from, m.to);
    if (mutated === original) {
      console.log('  NO-OP        ' + m.name);
      missed.push(m.name + ' (mutation was a no-op)');
      continue;
    }
    const landed = writeWork(mutated);
    if (!landed) {
      console.log('  MUTATION DID NOT LAND  ' + m.name + ' (the copy never read back)');
      missed.push(m.name + ' (mutation did not land)');
      fs.rmSync(WORK, { force: true });
      continue;
    }
    let r;
    try { r = runSelftest(); } finally { fs.rmSync(WORK, { force: true }); }
    const code = r.code;
    const caught = code !== 0;
    const inconclusive = code === -1;
    console.log('  ' + (inconclusive ? 'NO VERDICT ' : (caught ? 'caught    ' : 'MISSED    '))
      + m.name + '  (selftest exit ' + code + ')');
    if (!caught) {
      missed.push(m.name);
      for (const line of String(r.out).split(/\r?\n/)) {
        if (/^\s+FAIL /.test(line)) console.log('        ' + line.trim().slice(0, 150));
      }
    }
    if (inconclusive) inconclusiveCount++;
  }
} finally {
  // The real file is never written, but the copy is removed even if this
  // process is the thing that dies - which the `finally` cannot help with.
  // The stale-copy check below catches that case instead.
  try { fs.rmSync(WORK, { force: true }); } catch (_) { /* nothing to remove */ }
}

if (fs.existsSync(WORK)) {
  console.log('  STALE COPY LEFT at ' + WORK + ' - the real checker was never touched');
}

console.log('');
console.log('  ' + (MUTATIONS.length - missed.length) + ' of ' + MUTATIONS.length
  + ' mutations caught');
for (const m of missed) console.log('  MISSED ' + m);
if (inconclusiveCount) {
  console.log('');
  console.log('  ' + inconclusiveCount + ' run(s) produced NO verdict - the selftest child was');
  console.log('  killed rather than failing. Those count as MISSED above, because an absent');
  console.log('  result is not evidence that the fix is load-bearing. Re-run before');
  console.log('  reading anything into this matrix.');
}
process.exit(missed.length ? 1 : 0);