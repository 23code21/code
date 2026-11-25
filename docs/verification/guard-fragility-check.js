// guard-fragility-check.js
//
// WHY THIS EXISTS
//
// A guard that compares a *single line* of source to a string literal
// reports a defect when someone runs `rustfmt` - the code did not change and
// the guard went red. It happened here: fix-integrity-check.js asserted
//
//     be.includes('(TaskState::Planning, "prompt"), (TaskState::Executing, "model")')
//
// and a concurrent session reformatted those two transitions from one line
// into a two-line array. The correct implementation was reported as the
// defect the guard exists to prevent.
//
// That is the same failure as the substring match on a negated sentence, one
// layer up: **assert the structure, not the typography.** This check finds
// the remaining instances of it, so it cannot recur silently.
//
// WHAT IT FLAGS
//
// A string literal passed to `.includes(...)` or `.test(...)` that contains
// a run of formatting a reflow could change: two or more spaces, a
// comma-space, a semicolon-space, or a space before a closing bracket. Those
// are exactly the shapes that disappear when a line is wrapped.
//
// It does NOT flag literals used for output, for fixture text, or regexes -
// only ones being compared against something. Output strings are already
// arbitrary and cannot fail a gate.
//
// SCOPE
//
// An explicit file list, not a glob. "Every guard in this directory" is not
// a responsibility; the files this session owns are.
//
// Run:  node docs/verification/guard-fragility-check.js

const fs = require('fs');
const path = require('path');

const HERE = __dirname;

// The guards this session wrote or edited. Each one has been read closely
// enough that a finding here is actionable rather than archaeological.
const GUARDS = [
  'fix-integrity-check.js',
  'ipc-response-fields-check.js',
  'command-bar-check.js',
  'event-payload-check.js',
  'reachability-check.js',
  'check-engineering-mount.js',
];

// Why each shape is fragile, checked in this order so the message can say
// which one it was.
//
// The comma rule has a length floor, and the floor is the difference between
// a check and noise. `rustfmt` does not break inside `(a, b)` or inside a
// closure header's `|a, b|` unless the construct is long enough to need it,
// so a 26-character call is stable in practice and flagging it buries the
// findings that matter. Two or more spaces and a semicolon-space are always
// fragile and carry no floor.
const WRAP_FLOOR = 45;

const SHAPES = [
  [/ {2,}/, 'two or more spaces (an indent-sensitive column)', 0],
  [/; /, 'semicolon-space, which a wrapped statement replaces with a newline', 0],
  [/, /, 'comma-space, and long enough that rustfmt would wrap it', WRAP_FLOOR],
  [/ \(/, 'space before an open bracket, which a wrapped argument list removes', WRAP_FLOOR],
  [/ \)/, 'space before a closing bracket, which a wrapped argument list removes', WRAP_FLOOR],
];

let pass = 0;
let fail = 0;
const found = [];

for (const g of GUARDS) {
  const p = path.join(HERE, g);
  if (!fs.existsSync(p)) {
    console.log('  MISSING ' + g);
    fail++;
    continue;
  }
  const src = fs.readFileSync(p, 'utf8');
  // `.includes('...')` / `.test('...')` with a plain single-quoted literal,
// capturing the receiver AND an optional trailing normaliser. Both matter:
//
//   receiver flat, literal plain      -> correct, a reflow cannot break it
//   receiver flat, literal normalised -> correct, and redundant
//   receiver raw,  literal plain      -> fragile if the literal is
//   receiver raw,  literal normalised -> ALWAYS fragile, and silently so
//
// The last row is the one a shape-only scan misses. `.replace(/\s+/g, ' ')`
// on the literal while the source is raw looks like the fix and is a
// different bug: the two sides no longer share a whitespace model, so the
// guard goes red the first time either side is reflowed differently. An
// earlier version of this regex required `'` immediately before `)`, so it
// did not match that shape AT ALL - a literal skipped by the scanner is
// indistinguishable from a clean one, which is the failure this whole file
// exists to prevent.
// CAPTURING, deliberately. As a non-capturing group this pattern matches
// perfectly and `m[3]` is always `undefined` - so `literalFlat` is always
// false, the mismatched-normalisation rule below never runs, and the check
// reports zero for the wrong reason. It looked correct and was silent, which
// is the third time in this pass that has happened and the reason every one
// of these gets a mutation test.
const NORMALISER = String.raw`(\.replace\(\s*[/]\s*\\s\+\s*[/]\s*g\s*,\s*' '\s*\))?`;
const re = new RegExp(
  String.raw`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:includes|test)\(\s*'((?:\\.|[^'\\\r\n])*)'\s*`
  + NORMALISER + String.raw`\s*\)`, 'g');

for (const m of src.matchAll(re)) {
  const lit = m[2];
  if (lit.length < 12) continue;
  const receiverFlat = /flat$/i.test(m[1]);
  const literalFlat = !!m[3];
  const line = src.slice(0, m.index).split('\n').length;

  if (literalFlat && !receiverFlat) {
    found.push({
      g, line, lit,
      why: 'the literal is whitespace-normalised but `' + m[1]
        + '` is not - the two sides no longer share a whitespace model',
    });
    continue;
  }
  if (receiverFlat) continue;

  const why = SHAPES.find(([rx, , floor]) => rx.test(lit) && lit.length >= floor);
  if (!why) continue;
  found.push({ g, line, lit, why: why[1] });
}
}

console.log('guard fragility');
console.log('  ' + GUARDS.length + ' guards, ' + found.length + ' formatting-sensitive comparison literal(s)');

for (const f of found) {
  fail++;
  console.log('  FAIL ' + f.g + ':' + f.line + ' - ' + f.why);
  console.log('       ' + JSON.stringify(f.lit.length > 110 ? f.lit.slice(0, 110) + '...' : f.lit));
}

// The check has to be able to fail, or it is a comment.
if (found.length === 0) {
  const probe = "a literal with, a comma-space";
  if (!SHAPES.some(([rx]) => rx.test(probe))) {
    console.log('  FAIL the shape table does not recognise its own probe');
    fail++;
  } else {
    pass++;
    console.log('  ok   the shape table recognises its own probe, so an empty result means an empty result');
  }
}

console.log('');
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('');
console.log('  NOTE  a literal listed here is only a risk, not a defect: if it');
console.log('  spans a line break already it is stable under reflow. The fix is');
console.log('  to normalise whitespace on BOTH sides before comparing -');
console.log('  `src.replace(/\\s+/g, \' \')` and the same for the literal - or');
console.log('  to assert the parts separately and drop the adjacency claim.');
process.exit(fail ? 1 : 0);