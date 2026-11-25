// Counts the UI contract harness assertions instead of trusting a number
// written in a ledger by hand.
//
// MIN-48 recorded "17 of 29 assertions fail". Recounting from the harness
// output gives 20 of 32. The ledger number was wrong, and it was wrong in
// the direction that makes the work look smaller. A hand-counted figure in
// a document that argues for measuring things is exactly the habit being
// argued against — so this file removes the need for it.
//
// Run: node docs/verification/ui-harness-tally.js

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const dir = path.join(__dirname);
const harnesses = fs.readdirSync(dir)
  .filter((f) => /^ui-.*-harness\.js$/.test(f))
  .sort();

let total = 0;
let failing = 0;
const rows = [];

for (const h of harnesses) {
  let out = '';
  try {
    out = execFileSync(process.execPath, [path.join(dir, h)], { encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
  }
  // Each harness prints its results as a JSON array of [name, pass] pairs
  // before the failure line.
  const m = /\[\[.*\]\]/s.exec(out);
  if (!m) {
    rows.push({ h, total: 0, failing: 0, note: 'no result array printed' });
    continue;
  }
  let pairs;
  try {
    pairs = JSON.parse(m[0]);
  } catch {
    rows.push({ h, total: 0, failing: 0, note: 'result array is not parseable JSON' });
    continue;
  }
  const bad = pairs.filter(([, ok]) => !ok);
  rows.push({ h, total: pairs.length, failing: bad.length, names: bad.map(([n]) => n) });
  total += pairs.length;
  failing += bad.length;
}

const pad = (s, n) => String(s).padEnd(n);
console.log('ui-harness-tally');
console.log('  harnesses :', harnesses.length);
console.log('');
console.log('  ' + pad('harness', 26) + pad('assertions', 12) + pad('failing', 9) + 'names');
console.log('  ' + '-'.repeat(96));
for (const r of rows) {
  console.log('  ' + pad(r.h, 26) + pad(r.total, 12) + pad(r.failing, 9) +
    (r.names ? r.names.join(', ') : r.note || ''));
}
console.log('');
console.log(`  TOTAL ${failing} failing of ${total} assertions`);
console.log('');
console.log('  Every number here is counted from the harnesses themselves. If a');
console.log('  ledger somewhere states a different figure, the ledger is wrong —');
console.log('  this file is the one that counts.');
process.exit(0);