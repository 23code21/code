// Can a command become unreachable without anyone noticing?
//
// THE QUESTION, THEN AND NOW
// --------------------------
// `SECTION_ORDER` in main.rs is a release-gate-tested list of the eight
// button sections. `ide-engineering.js` carried a second copy of it, in
// the same order, with nothing keeping the two in step - and it used that
// copy to *filter*. A section added on the Rust side (which the Rust
// test permits, as long as SECTION_ORDER there is updated) produced
// commands that appeared in no bar, in no palette entry, and in no
// error.
//
// The bars are gone now. The commands live in the palette (Ctrl+K) and
// in the slash menu ("/" in the composer), and BOTH list the registry.
// So the property this file proves is the same property with a new
// home: every command the registry knows is reachable from the surface,
// an unavailable one says so in the backend's words, and every row says
// what the command does.
//
// Both sides are spliced out of the real file and run. A test that
// asserts about the source is a test that can be satisfied by a
// comment; a test that RUNS the source cannot.
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ui = process.argv[2] || 'C:/SYSTEME/MYLO/apps/desktop/ui';
const src = fs.readFileSync(path.join(ui, 'ide.js'), 'utf8');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}

// --- splice the two functions out ---------------------------------------
// The end markers have to match the real indentation: both functions
// live at module scope and close with no indent, so anchoring on `\n}`
// is right for them.
const blurbFn = src.match(/function commandBlurb\(c\) \{[\s\S]*?\n\}/);
const itemsFn = src.match(/function slashItems\(\) \{[\s\S]*?\n\}/);

ok('commandBlurb exists', !!blurbFn);
ok('slashItems exists', !!itemsFn);

if (!blurbFn || !itemsFn) {
  console.log('');
  console.log('FAILED: could not splice, so nothing below was tested');
  process.exit(1);
}

// The stub: the composer holds the query, the registry holds the rows.
const registry = [
  { name: '/status', label: 'Status', help: 'Show the state of the run', section: 'run', ok: true },
  { name: '/diff', label: 'Diff', help: 'Show the working tree diff', section: 'run', ok: true },
  { name: '/replay', label: 'Replay', help: '', section: 'run', ok: true, args: '<session>' },
  {
    name: '/cancel',
    label: 'Cancel',
    help: 'Not available in this build',
    section: 'run',
    ok: false,
    reason: 'the run cannot be cancelled from here',
  },
];

const sandbox = {
  console,
  els: { input: { value: '/' } },
  state: { commands: registry },
};
vm.createContext(sandbox);
vm.runInContext(blurbFn[0] + '\n' + itemsFn[0] + '\nthis.slashItems = slashItems;', sandbox);

const items = sandbox.slashItems();

ok('every command in the registry is listed', items.length === registry.length,
  'listed ' + items.length + ' of ' + registry.length);
for (const c of registry) {
  const name = c.name.startsWith('/') ? c.name : '/' + c.name;
  ok('reachable: ' + name, items.some((it) => it.name === name));
}

// The unavailable one is LISTED, not hidden. Hiding it would make the
// surface look complete when it is not - and the slash menu is the one
// place a person can see that the command exists and cannot run.
const cancel = items.find((it) => it.name === '/cancel');
ok('an unavailable command is still listed', !!cancel);
ok('an unavailable command is marked unavailable', !!cancel && cancel.ok === false);
ok('the refusal sentence comes from the backend',
  !!cancel && cancel.reason === 'the run cannot be cancelled from here',
  cancel ? cancel.reason : '(missing)');

// Every row says what the command DOES, and the sentence is the
// backend's own.
const status = items.find((it) => it.name === '/status');
ok('the description is the backend help', !!status && status.help === 'Show the state of the run',
  status ? status.help : '(missing)');
ok('a command with no help says so rather than inventing one',
  (items.find((it) => it.name === '/replay') || {}).help === 'No description.');
ok('a command that needs an argument is marked as one',
  (items.find((it) => it.name === '/replay') || {}).needsArgs === true);

// The query filters, and it filters on the name AND on the label.
sandbox.els.input.value = '/dif';
ok('the query filters by name', sandbox.slashItems().length === 1);
sandbox.els.input.value = '/Status';
ok('the query filters by label', sandbox.slashItems().length === 1);
sandbox.els.input.value = '/nothing-matches-this';
ok('a query that matches nothing lists nothing', sandbox.slashItems().length === 0);

console.log('');
if (fails.length) {
  console.log(fails.length + ' failed, ' + pass + ' passed');
  process.exit(1);
}
console.log(pass + ' passed');
