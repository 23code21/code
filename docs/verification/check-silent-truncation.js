// Does any list in the surface truncate without saying so?
//
// The file's own header states the rule: "Nothing in this file simulates
// progress, invents a status or renders a placeholder". A cap that hides
// rows breaks the same promise in the other direction - the panel looks
// complete when it is not. Four of the five caps in this surface already
// report what they hid:
//
//   chat list   '… 40 von 63 Sitzungen.'
//   file tree   `if (capped)` under the 600-row limit
//   warnings    '… 10 von 24 Hinweisen.'
//   bench       '… 10 von 31 Reports.'
//
// The palette did not: `out.slice(0, 60)` and no message. At the time of
// writing it held 48 of 60 (14 views + 9 actions + 25 live registry
// entries), so it was latent rather than active - which is exactly why it
// was worth fixing, because a cap that starts lying once two commands are
// added is a cap that ships.
//
// This gate is not "the palette has a message". It is: EVERY capped list
// discloses, so a fifth silent cap fails here even if nobody remembers this
// one.
const fs = require('fs');
const path = require('path');

const UI = process.argv[2] || path.resolve(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const js = fs.readFileSync(path.join(UI, 'ide.js'), 'utf8');

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
};

// Comments stripped, so prose about a cap cannot satisfy a check about one.
const code = js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^[ \t]*\/\/.*$/gm, '');

// ---- the palette, specifically ---------------------------------------------
ok('the palette cap is a named constant, not a literal in the slice',
  /const paletteCap = \d+;/.test(code) && /out\.slice\(0, paletteCap\)/.test(code),
  'a literal `slice(0, 60)` cannot be checked against the message');
ok('the uncapped count is kept',
  /let paletteTotal = \d+;/.test(code) && /paletteTotal = out\.length;/.test(code));
ok('the message names how many are shown and how many matched',
  /paletteTotal > (state\.)?paletteItems\.length/.test(code)
  && /paletteItems\.length \+ ' of ' \+ paletteTotal/.test(code));
// The message must appear AFTER the rows, or it pushes the list the user was
// about to click out of view.
const rp = code.slice(code.indexOf('function renderPalette()'), code.indexOf('function openPalette('));
const rowsAt = rp.indexOf('state.paletteItems.forEach');
const msgAt = rp.indexOf('paletteTotal >');
ok('and it is rendered after the rows, not before',
  rowsAt > -1 && msgAt > rowsAt);

// The count must come from the same pass that produced the slice. A separate
// recomputation could disagree with what was actually rendered.
ok('the count and the slice come from one call',
  /state\.paletteItems = buildPalette\(\);/.test(code)
  && /paletteTotal = out\.length;\s*\n\s*return out\.slice\(0, paletteCap\);/.test(code),
  'if these can drift, the message describes a different list than the one shown');

// ---- the disclosure row has to be a valid child of a listbox ---------------
// `#palette-list` is `role="listbox"`, so every child must be an `option`.
// The item rows say so; the disclosure row is the one that can be forgotten,
// because it is not selectable and looks like the empty state. The empty state
// gets away with it - zero options, nothing to miscount - but this row sits
// between sixty of them, where a screen reader counts options and then meets a
// child it cannot classify.
//
// It must also be unselectable, and it already is by construction:
// `paletteSel` stays below `paletteItems.length` and the arrow keys index
// `children` by that same index, so index 60 is out of reach. That is stated
// in the comment; what is pinned is the ARIA, which is the part that can
// regress silently.
ok('the disclosure row is an option inside the listbox',
  /more\.setAttribute\('role', 'option'\)/.test(code));
ok('and it is marked unselectable',
  /more\.setAttribute\('aria-disabled', 'true'\)/.test(code));
// It must not claim a selection state, or it becomes a second "active" node.
ok('and it never claims a selection',
  !/more\.setAttribute\('aria-selected'/.test(code));

// ---- every capped list discloses -------------------------------------------
// A disclosure is identified by its SHAPE - a count of what is shown next to
// the count of what exists - not by a word.
//
// This matters, and the first version got it wrong in a way that only showed
// up when the defect was planted: `/Sitzungen\.'/` also matches "Noch keine
// Sitzungen.", which is the EMPTY state. Deleting the disclosure left the
// empty-state string behind, the check stayed green, and a capped list would
// have gone silent with the gate passing. Word-shaped markers cannot tell an
// empty list from a shortened one; `N of M` can, because an empty list has
// no N at all.
const CAPS = [
  {
    what: 'chat list (60)',
    cap: /state\.chats\.slice\(0, 60\)/,
    // '… 40 von 63 Sitzungen.' -> shown.length then total.length
    disclosed: /sessions\.length \+ ' of ' \+ state\.chats\.length/,
  },
  {
    what: 'file tree (600)',
    cap: /all\.slice\(0, 600\)/,
    disclosed: /const capped = all\.length > \d+;/,
  },
  {
    what: 'warnings (10)',
    cap: /warn\.slice\(0, 10\)/,
    disclosed: /\b10\b[^;]*\+ warn\.length|warn\.length[^;]*\+ warn\.length/,
  },
  {
    what: 'bench orphans (10)',
    cap: /orphans\.slice\(0, 10\)/,
    disclosed: /\b10\b[^;]*\+ orphans\.length|orphans\.length[^;]*\+ orphans\.length/,
  },
  // The tools list reports three cases (UI cap, backend truncation, both).
  // It is the reference implementation of this rule, so it is in the gate.
  {
    what: 'tool list (TOOL_ROWS)',
    cap: /data\.tools\.slice\(0, TOOL_ROWS\)/,
    disclosed: /data\.tools\.length > TOOL_ROWS[\s\S]{0,400}?TOOL_ROWS \+ ' of ' \+ total/,
  },
  {
    what: 'palette (paletteCap)',
    cap: /out\.slice\(0, paletteCap\)/,
    disclosed: /paletteTotal > [\s\S]{0,200}?paletteItems\.length \+ ' of ' \+ paletteTotal/,
  },
  // The slash menu. It is capped like the others, so it says what it hid
  // in the same shape: "N of M commands".
  {
    what: 'slash menu (SLASH_MAX)',
    cap: /items\.slice\(0, SLASH_MAX\)/,
    disclosed: /shown\.length \+ ' of ' \+ items\.length/,
  },
];
for (const c of CAPS) {
  ok('capped: ' + c.what + ' discloses what it hid',
    c.cap.test(code) && c.disclosed.test(code),
    'cap present=' + c.cap.test(code) + ' disclosure present=' + c.disclosed.test(code));
}

// A word that merely ends in the right suffix is not a disclosure. Guard the
// exact trap that was found: if the empty-state string is all that remains,
// the check below must fail.
ok('the chat-list check is not satisfied by the empty-state string alone',
  /No chats yet\./.test(js) && !/^[^;]*No chats yet\.[^;]*sessions\.length/s.test(code),
  'the marker and the empty state overlap - use the N-von-M shape instead');

// ---- and nothing else slices a list without a marker -----------------------
// The catalogued caps, keyed by the EXACT source text of the slice - not by a
// substring of the variable name. The first version matched on
// `name.indexOf('state.chats')` while the receiver it actually captured was
// `chats`, so the chat list came out as an uncatalogued candidate and this
// check was red on correct code. Matching the whole expression removes that
// class of false accusation entirely.
//
// Not caps: `clipped()` (marks its own cut), `text.slice(0, max)` inside it,
// and `from.lastIndexOf('/')` (a path split, not a list head).
//
// The tts 2000-char cut IS listed rather than excused, because "the backend
// enforces the same limit" is an argument in a comment, and an argument in a
// comment is not a disposition. It is catalogued as EXPECTED-NOT-DISCLOSED with
// the reason, so a reader sees a deliberate decision rather than an omission -
// and if someone changes the limit the check notices.
const CATALOGUED = [
  'state.chats.slice(0, 60)',
  'all.slice(0, 600)',
  'warn.slice(0, 10)',
  'orphans.slice(0, 10)',
  'data.tools.slice(0, TOOL_ROWS)',
  'out.slice(0, paletteCap)',
  'items.slice(0, SLASH_MAX)',
  'clean.slice(0, 2000)',
];
const EXPECTED_NOT_DISCLOSED = {
  // The backend caps `tts_speak` at the same 2000 characters, so the surface
  // imposes no stricter rule of its own; speech is a lossy channel and the
  // full text is in the transcript. Documented at the call site.
  'clean.slice(0, 2000)': /The backend already caps speech at 2000 characters/,
};
const candidates = [];
for (const m of code.matchAll(/[A-Za-z_$][\w$.]*\.slice\(\s*0\s*,\s*(?:\d+|[A-Z_][A-Z0-9_]*)\s*\)/g)) {
  if (!CATALOGUED.includes(m[0])) candidates.push(m[0]);
}
ok('every capped list is catalogued above, and all of them disclose',
  candidates.length === 0, 'uncatalogued: ' + candidates.join(', '));

// Each exception must still carry its reason, or it has stopped being an
// exception and become an oversight.
for (const [expr, why] of Object.entries(EXPECTED_NOT_DISCLOSED)) {
  ok('the disclosed-by-exception cap has its reason written down: ' + expr,
    CATALOGUED.includes(expr) && why.test(js),
    'reason missing from the source next to the cut');
}

// The catalogue must not drift away from the code: a name that has been
// renamed would silently leave the list stale.
const stale = CATALOGUED.filter((expr) => !code.includes(expr));
ok('the catalogue matches the code it describes',
  stale.length === 0, 'gone: ' + stale.join(', '));

console.log('\n' + pass + ' passed, ' + fails.length + ' failed');
if (fails.length) process.exit(1);