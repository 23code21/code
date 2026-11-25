// Compare two Rust functions by name across two specific files, rule by
// rule. `fn-diff` picks its reference alphabetically, which is not always
// the interesting one.
//
// Run: node docs/verification/fn-pair.js <fnName> <fileA> <fileB>

const fs = require('fs');
const path = require('path');
const { productionSection, fnBody, normalizeForCompare } = require('./lib/rustsrc.js');

const ROOT = path.join(__dirname, '..', '..');
const [name, a, b] = process.argv.slice(2);

// `gate-invocations.js` argues that a script run with the wrong arguments
// "dies with EISDIR before its first assertion", which from the exit code
// alone is indistinguishable from a gate reporting a finding. This one died
// the same way one class over: `path.join(ROOT, undefined)` threw
// ERR_INVALID_ARG_TYPE with a stack trace instead of a sentence. The usage
// line above has been in this file's header all along; what was missing was
// the check that prints it. `probe-literals.js` and `fn-diff.js` already do.
if (!name || !a || !b) {
  console.error('usage: node docs/verification/fn-pair.js <fnName> <fileA> <fileB>');
  process.exit(2);
}

function bodyOf(rel) {
  const src = productionSection(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
  return fnBody(src, name);
}

function rules(body) {
  return normalizeForCompare(body)
    .replace(/\{/g, '\n').replace(/\}/g, '\n')
    .split('\n').map((s) => s.trim()).filter(Boolean);
}

const ba = bodyOf(a);
const bb = bodyOf(b);
if (!ba || !bb) {
  console.log('missing:', !ba ? a : b);
  process.exit(0);
}

const ra = rules(ba);
const rb = rules(bb);

console.log(`${name}: ${a} (${ba.length} B) vs ${b} (${bb.length} B)`);
if (ba === bb) { console.log('  BYTE-IDENTICAL'); process.exit(0); }

// Rule-level: strip string literals and error wording, compare the CHECKS.
function checks(rules) {
  return rules
    .map((l) => l.replace(/Err\([^)]*\)/g, 'Err(_)').replace(/"[^"]*"/g, '"_"'))
    .filter((l) => l.includes('if ') || l.includes('return') || l.includes('let '));
}
const ca = checks(ra);
const cb = checks(rb);

const onlyA = ca.filter((l) => !cb.includes(l));
const onlyB = cb.filter((l) => !ca.includes(l));

console.log(`  checks only in ${a}:`);
onlyA.forEach((l) => console.log(`     + ${l}`));
console.log(`  checks only in ${b}:`);
onlyB.forEach((l) => console.log(`     - ${l}`));
if (!onlyA.length && !onlyB.length) {
  console.log('  => SAME CHECK SET, different only in error wording');
}