// Self-test for threat-mitigation-reachability.js.
//
// The tool reports "FINDINGS: 0" on the real threat model. A gate that has
// only ever reported zero has demonstrated exactly one thing: that it can
// stay quiet. Nothing in its output shows the FINDING path works at all.
//
// So this drives it into every state that must produce a different verdict,
// using a fixture model written to a temp directory. The fixture is a
// throwaway tree; the repository is never written to.
//
// The third test is the one that matters most, and it is the mistake this
// tool actually made once already: a mitigation naming BOTH a reachable and
// an unreachable module is NOT unbacked, and the first version counted it as
// a finding. If that test regresses, four false positives come back.
//
// Run: node docs/verification/threat-mitigation-reachability-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const gate = path.join(__dirname, 'threat-mitigation-reachability.js');
const repoRoot = path.join(__dirname, '..', '..');

// Which modules are unreachable, according to the gate this one reads.
let unreachable = [];
try {
  const out = execFileSync(process.execPath, [path.join(__dirname, 'reachability-check.js')], {
    encoding: 'utf8',
    maxBuffer: 1 << 24,
  });
  const m = /unreachable at any depth \(\d+\):\s*\n\s*([^\n]+)/.exec(out);
  if (m) unreachable = m[1].split(',').map((s) => s.trim()).filter(Boolean);
} catch (e) {
  const m = /unreachable at any depth \(\d+\):\s*\n\s*([^\n]+)/.exec((e.stdout || ''));
  if (m) unreachable = m[1].split(',').map((s) => s.trim()).filter(Boolean);
}
if (unreachable.length < 2) {
  console.error('could not read the unreachable set from reachability-check.js');
  process.exit(2);
}

const DIRTY = unreachable[0];
const DIRTY2 = unreachable[1];

// A module that reachability-check reports as REACHABLE. Taken from the
// tool's own list of named modules minus the unreachable set, so this cannot
// silently rot into a name that later becomes unreachable.
let live = null;
{
  const model = fs.readFileSync(
    path.join(repoRoot, 'crates', 'core', 'src', 'threat_model.rs'), 'utf8');
  const re = /with_mitigation\("([^"]*)"\)/g;
  let m;
  while ((m = re.exec(model)) !== null) {
    for (const tok of m[1].split(/[;,]/)) {
      const mm = /^\s*([A-Za-z_][A-Za-z0-9_]*)::/.exec(tok);
      if (mm && !unreachable.includes(mm[1])) { live = mm[1]; break; }
    }
    if (live) break;
  }
}
if (!live) {
  console.error('could not find a reachable module named by the real threat model');
  process.exit(2);
}

let failures = 0;
function say(name, ok, note) {
  if (ok) console.log(`  ok    ${name}${note ? '  — ' + note : ''}`);
  else { failures++; console.log(`  FAIL  ${name}${note ? '  — ' + note : ''}`); }
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-tmr-'));
const fixture = path.join(tmp, 'threat_model.rs');

function run(body) {
  fs.writeFileSync(fixture, body, 'utf8');
  try {
    return execFileSync(process.execPath, [gate], {
      encoding: 'utf8',
      env: { ...process.env, MILO_THREAT_MODEL: fixture },
    });
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
}

console.log('threat-mitigation-reachability-selftest');
console.log(`  unreachable module used: ${DIRTY} (and ${DIRTY2})`);
console.log(`  reachable module used  : ${live}`);
console.log('');

// 1. Baseline: a claim naming only reachable modules must stay quiet.
{
  const out = run(`fn build() -> Threat {\n  Threat::new("t").with_mitigation("${live}::thing")\n}\n`);
  say('a fully reachable mitigation is not a finding', /FINDINGS: 0/.test(out),
    /FINDINGS: \d+/.exec(out)?.[0] || 'no FINDINGS line');
}

// 2. THE FINDING PATH. A claim naming only unreachable modules MUST be
//    reported. Without this the tool has never been shown to speak.
{
  const out = run(
    `fn build() -> Threat {\n  Threat::new("t").with_mitigation("${DIRTY}::only")\n}\n`);
  const n = /FINDINGS: (\d+)/.exec(out);
  say('an unbacked mitigation IS reported', n !== null && Number(n[1]) === 1,
    n ? `FINDINGS: ${n[1]}` : 'no FINDINGS line — the finding path never ran');
  say('  and it names the module', out.includes(DIRTY));
}

// 3. The overstatement this tool actually made. A mixed claim names one
//    reachable and one unreachable module: the control may well be enforced
//    at runtime, so this must NOT be a finding.
{
  const out = run(
    `fn build() -> Threat {\n  Threat::new("t").with_mitigation("${live}::a; ${DIRTY}::b")\n}\n`);
  say('a MIXED claim is not a finding', /FINDINGS: 0/.test(out),
    /FINDINGS: \d+/.exec(out)?.[0] || 'no FINDINGS line');
  say('  and it is shown as informational', /INFORMATIONAL/.test(out));
}

// 4. Two unbacked claims must be counted as two, not collapsed into one.
{
  const out = run(
    `fn build() -> Threat {\n` +
    `  Threat::new("a").with_mitigation("${DIRTY}::one")\n` +
    `  Threat::new("b").with_mitigation("${DIRTY2}::two")\n}\n`);
  const n = /FINDINGS: (\d+)/.exec(out);
  say('two unbacked claims count as two', n !== null && Number(n[1]) === 2,
    n ? `FINDINGS: ${n[1]}` : 'no FINDINGS line');
}

fs.rmSync(tmp, { recursive: true, force: true });

console.log(`\n${failures === 0 ? 'all selftests pass' : failures + ' failure(s)'}`);
process.exit(failures === 0 ? 0 : 1);