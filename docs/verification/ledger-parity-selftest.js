// Negative control for the ledger parity harness.
//
// A test that cannot fail is not a test. This plants a drifted state list in
// a COPY of the harness and asserts the harness reports it - so the green run
// above means something.
//
// Three plants, three different ways to be wrong:
//   1. a terminal state moved out of TERMINAL_STATES  (list too small)
//   2. a reserving state added to TERMINAL_STATES    (lists overlap)
//   3. a typo in a wire name                         (name that no job carries)
//
// The copy is made by text substitution on the generated harness, so the
// predicate under test is the shipped one, not a retyped one.

const fs = require('fs');
const { execFileSync } = require('child_process');

const src = 'target-milo-studio/ledger-parity-harness.rs';

const plants = [
  {
    name: 'terminal state removed from TERMINAL_STATES',
    from: "'completed','failed','cancelled'",
    to: "'failed','cancelled'",
    expect: 'TERMINAL_STATES has drifted',
  },
  {
    name: 'a reserving state added to TERMINAL_STATES',
    from: "'completed','failed','cancelled'",
    to: "'completed','failed','cancelled','queued'",
    expect: 'TERMINAL_STATES has drifted',
  },
  {
    name: 'a typo in a wire name',
    from: "'completed','failed','cancelled'",
    to: "'completed','failed','complete'",
    expect: 'TERMINAL_STATES has drifted',
  },
];

const original = fs.readFileSync(src, 'utf8');
let failures = 0;

for (const [i, p] of plants.entries()) {
  if (!original.includes(p.from)) {
    console.error('plant ' + i + ': anchor not found - ' + p.name);
    failures++;
    continue;
  }
  const mutated = original.split(p.from).join(p.to);
  const file = 'target-milo-studio/ledger-parity-plant' + i + '.rs';
  fs.writeFileSync(file, mutated);

  let out = '';
  let code = 0;
  try {
    execFileSync('rustc', ['--test', '--edition', '2021', '-o',
      'target-milo-studio/plant' + i + '.exe', file],
      { stdio: 'pipe', encoding: 'utf8' });
    out = execFileSync('target-milo-studio/plant' + i + '.exe', [],
      { stdio: 'pipe', encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
    code = e.status === undefined ? -1 : e.status;
  }

  const red = code !== 0 && out.includes(p.expect);
  console.log((red ? 'ok   ' : 'FAIL ') + 'plant ' + i + ': ' + p.name +
    '  [exit=' + code + (red ? ', reported the drift' : ', DID NOT report it') + ']');
  if (!red) {
    failures++;
    console.log('---- output ----\n' + out.split('\n').slice(0, 14).join('\n'));
  }
}

if (failures) {
  console.error(failures + ' plant(s) did not produce the expected red');
  process.exit(1);
}
console.log('all ' + plants.length + ' plants went red as they must');