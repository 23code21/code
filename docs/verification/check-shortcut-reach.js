// Does every keyboard shortcut the surface binds name something real?
//
// Three separate guarantees live here, and all three were false at some point
// today or earlier in this directory's history:
//
//  1. A digit that selects a destination must index a REAL one. `VIEWS` held
//     eight entries, the pattern was /^[1-9]$/, and `VIEW_KEY_MAX` is 9 - so
//     Strg+9 called `setView(undefined)`, which returns on its first line,
//     after `preventDefault()` had already eaten whatever else Ctrl+9 meant.
//  2. An out-of-range digit must not be CLAIMED. The engineering add-on's own
//     rule is "no digit, no claim in the tooltip", and it follows it: six
//     views past the eighth bound digit get `viewShortcut() === 0` and their
//     titles carry no shortcut at all.
//  3. The hint text and the titles must agree with `VIEWS` about how many
//     destinations there are. A hint that says "Strg+1-8" next to a ninth
//     destination is a claim about a count.
//
// Run: node docs/verification/check-shortcut-reach.js
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');
const js = fs.readFileSync(path.join(UI, 'ide.js'), 'utf8');
const eng = fs.readFileSync(path.join(UI, 'ide-engineering.js'), 'utf8');
const html = fs.readFileSync(path.join(UI, 'ide.html'), 'utf8');

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
};

const viewsDecl = (js.match(/const VIEWS = \[([^\]]*)\]/) || [])[1] || '';
const baseViews = [...viewsDecl.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
const extras = [...eng.matchAll(/\{ id: '([a-z_]+)', label: '([^']+)'/g)].map((m) => m[1]);
const max = Number((js.match(/const VIEW_KEY_MAX = (\d+)/) || [])[1]);
const digits = (js.match(/\/\^\[([0-9\-]+)\]\$\//) || [])[1];

console.log('VIEWS: ' + baseViews.length + ' base + ' + extras.length + ' add-on = ' + (baseViews.length + extras.length));
console.log('VIEW_KEY_MAX: ' + max + '   key pattern: ^[' + digits + ']$\n');

// ---- 1. a bound digit must reach a destination ------------------------------
ok('VIEW_KEY_MAX is declared', Number.isFinite(max) && max > 0);
const highest = Math.max(...[...(digits || '')].filter((c) => /\d/.test(c)).map(Number));
ok('the key pattern is known', !!digits);
ok('the highest accepted digit is never past VIEW_KEY_MAX',
  highest <= max, 'pattern allows ' + highest + ', VIEW_KEY_MAX is ' + max);
// The lookup must be INDEXED BY THE KEY. `branch.indexOf('VIEWS[')` is not
// enough: replacing `VIEWS[Number(e.key) - 1]` with `VIEWS[0]` keeps the
// token `VIEWS[` and passed that assertion while every digit opened Chat.
const lookup = /VIEWS\[\s*Number\(\s*e\.key\s*\)\s*-\s*1\s*\]/;

// The digit a title claims, read as the WHOLE number.
// `/Strg\+(\d)/` on "Benchmarks (Strg+19)" returns 1, so the title reads as
// "Strg+1" and passes as a correct claim for Chat. Anchoring on the closing
// parenthesis is what makes a two-digit claim a two-digit claim.
//
// BOTH keyboard words are accepted. The surface speaks English now, so its
// titles say "Ctrl+4" - but a gate that only knew the German word would
// read NO claims at all, and every assertion below would pass vacuously.
// That is the failure mode this gate exists to prevent, so the marker
// accepts either word and the check keeps its teeth either way.
const claimOf = (title) => {
  const m = /((?:Strg|Ctrl)\+)(\d+)\s*\)/.exec(title);
  return m ? Number(m[2]) : null;
};

const branch = (js.match(/if \(mod && !e\.shiftKey && \/\^\[[^\]]+\]\$\/\.test\(e\.key\)\) \{[\s\S]{0,400}/) || [''])[0];
const idxAt = branch.indexOf('VIEWS[');
const guardAt = branch.indexOf('if (!target)');
const preventAt = branch.indexOf('preventDefault');

// `VIEW_KEY_MAX` is 9 while VIEWS held 8, and that is deliberate: the
// constant is the ceiling the add-on grows into, not the count today. So the
// guard in the keydown branch - not a constant comparison - is what makes the
// ninth digit harmless. The first version of this assertion read
// `highest > n || highest <= n`, true for every input including NaN: a check
// that cannot fail, in a file whose subject is checks that can.
//
// The surface now has NINE base destinations and nine digits - MYLO
// Studios became a view - so every digit selects a real destination and
// the guard is the safety net for the tenth. The property that matters is
// unchanged and is asserted in two parts: the pattern covers every
// destination (so none is unreachable by digit), and the guard still lives
// in the branch (checked below, and proven by the selftest that removes
// it).
ok('the digits reach every destination, so no destination is digit-dead',
  highest >= baseViews.length,
  'pattern allows up to ' + highest + ', VIEWS has ' + baseViews.length
  + ' - if this ever fails, update the assertion, do not delete it');
ok('and it is this branch that carries the refusal', branch.length > 0 && guardAt >= 0);
ok('the digit branch looks the target up in VIEWS', idxAt >= 0);
ok('indexed by the key pressed, not by a constant', lookup.test(branch),
  'found: ' + JSON.stringify(branch.slice(idxAt, idxAt + 50)));
ok('and refuses a digit with no destination',
  guardAt >= 0, 'branch: ' + JSON.stringify(branch.slice(0, 120)));
ok('the refusal comes BEFORE preventDefault',
  guardAt >= 0 && preventAt >= 0 && guardAt < preventAt,
  guardAt >= 0 && preventAt >= 0
    ? 'guard at ' + guardAt + ', preventDefault at ' + preventAt
    : 'one of them is missing');

// ---- 2. nothing advertises a digit it does not have -----------------------
const aside = html.slice(html.indexOf('<aside'), html.indexOf('</aside>'));
const rail = [...aside.matchAll(/data-view="([^"]+)"[^>]*title="([^"]*)"/g)];
const claimed = rail.map(([, v, t]) => ({ view: v, digit: claimOf(t) }))
  .filter((c) => c.digit !== null);
ok('no rail title advertises a digit beyond the destinations',
  claimed.every((c) => c.digit <= baseViews.length),
  'offending: ' + JSON.stringify(claimed.filter((c) => c.digit > baseViews.length)));
// Digits must be distinct, or two destinations claim the same key.
const dupes = claimed.map((c) => c.digit).filter((d, i, a) => a.indexOf(d) !== i);
ok('no two rail destinations claim the same digit',
  dupes.length === 0, 'duplicated: ' + JSON.stringify(dupes));
// And they must agree with viewShortcut, which is index+1.
ok('the digits agree with viewShortcut (index + 1)',
  claimed.every((c) => c.digit === baseViews.indexOf(c.view) + 1),
  JSON.stringify(claimed));

// ---- 3. the hint agrees about the count -------------------------------------
// The hint uses a GEV IERTSTRICH (U+2013), not an ASCII hyphen: "Ctrl+1–9".
// The first version searched for `Strg\+1-(\d+)` and reported the hint as
// absent, which is the shape of a gate that cannot read its own product. The
// surface sets that text in a string and uses typographic punctuation
// throughout - the composer placeholder says `MYLO is working …`, not `...`.
// Matching `[\u2010-\u2015-]` is the difference between reading the string and
// guessing at it.
//
// Both keyboard words are accepted, for the reason given above: a gate that
// only knew the German word would report the hint as absent and fail a
// surface that has it.
const hint = js.match(/(?:Strg|Ctrl)\+1[\u2010-\u2015-](\d+)/);
ok('the setup hint states a range', !!hint,
  'no "Ctrl+1<dash>N" hint found - check for a typographic dash, not U+002D');
if (hint) {
  ok('and the range matches the base destination count',
    Number(hint[1]) === baseViews.length,
    'hint says Ctrl+1' + hint[0][7] + hint[1] + ', VIEWS has ' + baseViews.length);
}

console.log('\n' + pass + ' passed, ' + fails.length + ' failed');
if (fails.length) process.exit(1);