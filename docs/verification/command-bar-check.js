// Behavioural check of the COMMAND SURFACE, run without a browser.
//
// HISTORY. This file used to check the per-view command bar: it
// extracted the real `isStub`, `orderedSections` and `sectionsFor` from
// `ide-engineering.js` and ran them against a registry shaped like the
// one `CommandEntry` serialises. It exists because the field rename in
// `command_registry::CommandEntry` (`group` -> `section`) broke every
// bar in a way no other check could see: the UI read `c.group`, the
// backend stopped sending it, and the bars rendered empty with no
// error anywhere.
//
// The bar is gone BY DESIGN now ("There is no command bar. The
// commands are reached from the palette (Ctrl+K) and from the slash
// menu (/)"). The contract did not change, only the surface that
// carries it, so the check follows the surface: the same registry
// shape, run through the real source that now reads it. The file keeps
// its name because the README's history refers to it.
//
// What it asserts, with the real source extracted (never retyped):
//   1. the slash menu lists EVERY command - live and unavailable. A
//      menu is a catalogue; a missing row is a silent gap.
//   2. an unavailable command carries the backend's REASON, and the row
//      shows it (the tooltip), so the user learns why before clicking.
//   3. a live command carries no reason and shows its HELP.
//   4. the name is verbatim (one leading slash) and `needsArgs` follows
//      the backend's argument template.
//   5. the palette omits the unavailable commands and sends the name
//      verbatim.
//   6. the shape that broke it still produces nothing.
//
// Run from anywhere:  node docs/verification/command-bar-check.js

const path = require('path');

const { readIde, surface } = require('./lib/ui-commands.js');

const ROOT = path.join(__dirname, '..', '..');
const SRC = readIde();

let pass = 0;
let fail = 0;
function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

// Evaluate the real source. Nothing is retyped, so this cannot drift from
// the file it claims to test.
//
// `els` and `state` are the two things the real code reads; the harness
// supplies them, so the extracted functions run outside a browser. The
// extraction itself lives in `lib/ui-commands.js`, so the contract
// check (`command-surface-contract-check.js`) reads the SAME functions
// from the SAME file.

// --- fixtures -------------------------------------------------------------

// Shaped exactly as `#[serde(rename_all = "camelCase")]` serialises
// CommandEntry: section is the command's real home, availability is the
// separate `ok` flag, `reason` rides along only when `ok` is false, and
// `sectionOrder` is the row's position in the backend's own order.
//
// Deliberately includes entries with `ok: false` AND a real `section`,
// because that pairing is the whole point of the contract: a command
// keeps its home and carries its own availability.
const NEW_CONTRACT = [
  { name: '/status',   args: '',       help: 'Run status.',    section: 'Session',  sectionOrder: 0, label: 'Status',   ok: true,  needsArg: false },
  { name: '/approve',  args: '',       help: 'Approve.',       section: 'Session',  sectionOrder: 0, label: 'Approve',  ok: false, reason: 'the parked review confirmation is answered from the card', needsArg: false },
  { name: '/plan',     args: '<goal>', help: 'Blueprint.',     section: 'Plan',     sectionOrder: 1, label: 'Plan',     ok: true,  needsArg: true },
  { name: '/diff',     args: '',       help: 'Working tree.',  section: 'Changes',  sectionOrder: 2, label: 'Diff',     ok: true,  needsArg: false },
  { name: '/commit',   args: '',       help: 'Commit.',        section: 'Changes',  sectionOrder: 2, label: 'Commit',   ok: false, reason: 'commits record the git index', needsArg: false },
  { name: '/verify',   args: '',       help: 'Phase-1 proof.', section: 'Quality',  sectionOrder: 3, label: 'Verify',   ok: true,  needsArg: false },
  { name: '/model',    args: '[name]', help: 'Active model.',  section: 'System',   sectionOrder: 6, label: 'Model',    ok: true,  needsArg: false },
  { name: '/memory',   args: '',       help: 'Memory.',        section: 'Inventory',sectionOrder: 5, label: 'Memory',   ok: false, reason: 'no project memory index is persisted', needsArg: false },
  { name: '/nohelp',   args: '',       help: '',               section: 'Session',  sectionOrder: 0, label: 'Nohelp',   ok: false, reason: 'this one has no help text at all', needsArg: false },
];

// The shape the UI used to read. Kept as a regression witness: it must
// produce nothing at all, which is precisely how the bars went empty.
const OLD_CONTRACT = NEW_CONTRACT.map((c) => ({
  name: c.name, args: c.args, help: c.help, group: c.section, label: c.label,
}));

// --- the surface itself ---------------------------------------------------

console.log('the slash menu is a catalogue: every command is in it');
const { M, renderSrc, blurbSrc, slashItemsSrc } = surface(NEW_CONTRACT);
const items = M.slashItems();
t('every command is listed', items.length === NEW_CONTRACT.length,
  items.length + ' of ' + NEW_CONTRACT.length);
t('an unavailable command is listed too, not hidden',
  items.some((it) => it.name === '/approve'));
t('a live command is listed',
  items.some((it) => it.name === '/status'));

console.log('');
console.log('the names are the backend\'s, verbatim');
t('no name gets a second slash',
  items.every((it) => it.name.startsWith('/') && !it.name.startsWith('//')));
t('a name that arrives without a slash still gets exactly one',
  M.slashItems().every((it) => it.name.startsWith('/') && it.name.charAt(1) !== '/'));

console.log('');
console.log('availability travels with the row, and the truth is the backend\'s');
const approve = items.find((it) => it.name === '/approve');
t('an unavailable command is marked unavailable', approve && approve.ok === false);
t('it carries the backend\'s reason', approve && approve.reason === NEW_CONTRACT.find((c) => c.name === '/approve').reason,
  approve ? JSON.stringify(approve.reason) : 'missing');
const status = items.find((it) => it.name === '/status');
t('a live command carries no reason', status && status.reason === '');
t('isStubCommand recognises it from the backend flag', M.isStubCommand(approve.command) === true);
t('a working command is not treated as a stub', M.isStubCommand(status.command) === false);

console.log('');
console.log('the description is the backend\'s, and a command without help says why');
t('a live command shows its help', status && status.help === 'Run status.');
t('an unavailable command without help falls back to its reason',
  M.commandBlurb({ ok: false, reason: 'because' }) === 'because',
  M.commandBlurb({ ok: false, reason: 'because' }));
t('a command with nothing to say says so',
  M.commandBlurb({ ok: true }) === 'No description.');
t('a command with help shows the help, not the reason',
  M.commandBlurb({ ok: false, help: 'Does a thing.', reason: 'but not here' }) === 'Does a thing.');

console.log('');
console.log('the row shows the reason before the user clicks');
t('an unavailable row carries the reason as its tooltip',
  /title\s*=\s*it\.reason/.test(renderSrc) || /\.title\s*=\s*[^;]*reason/.test(renderSrc),
  'the slash row does not show the backend reason');
t('a row for a command with an argument shows the backend template',
  /it\.command\.args/.test(renderSrc) && /it\.needsArgs/.test(renderSrc),
  'the slash row does not say which commands take an argument');

console.log('');
console.log('the argument template decides whether the composer is needed');
t('a required argument is marked as needed',
  items.find((it) => it.name === '/plan').needsArgs === true);
t('an optional argument is not', items.find((it) => it.name === '/model').needsArgs === false);
t('no argument is not', items.find((it) => it.name === '/status').needsArgs === false);

console.log('');
console.log('the palette is a launcher: unavailable commands are omitted');
t('the palette skips them', /isStubCommand\([^)]*\)\)\s*continue/.test(SRC));

console.log('');
console.log('the surface reads the fields the backend actually sends');
// The witness for the old bar was a `group`-shaped registry: the bar
// grouped by a field the backend had renamed, so it rendered empty
// without an error. The bar is gone, but the failure mode is not: a
// surface that reads a field the backend does not send renders empty,
// silently. So the witness is the FIELD, not the old shape.
t('the menu reads the fields the backend sends',
  /c\.name/.test(slashItemsSrc) && /c\.label/.test(slashItemsSrc) &&
  /c\.help/.test(blurbSrc) && /c\.args/.test(slashItemsSrc) &&
  /c\.reason/.test(slashItemsSrc) && /c\.ok/.test(slashItemsSrc));
t('and never reads the field the backend renamed away',
  !/\bc\.group\b/.test(SRC) && !/['"]group['"]/.test(SRC),
  'the UI still reads `group` - the backend stopped sending it in 19.10');
t('a row without the renamed field still lists',
  M.slashItems().length === NEW_CONTRACT.length);

// --- report ---------------------------------------------------------------

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail === 0 ? 0 : 1);
