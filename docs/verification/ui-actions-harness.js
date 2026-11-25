// Minimal-surface contract for the current ide.js/ide.html.
//
// Supersedes the AAA-9 "button surface" harness, which pinned a
// generated rail of ~25 per-command buttons in the sidebar. That rail
// contradicted the standing requirement ("extremely minimal, few
// buttons, nothing packed"), so it was removed; this file pins the
// invariants that replace it:
//
//   1. No permanent per-command rail in the sidebar markup.
//   2. No sidebar code path that fetches or renders that rail.
//   3. Command coverage is preserved through the palette, which is
//      built from `list_commands`.
//   4. The palette sends the registry name verbatim (the name already
//      carries its slash) — no second slash, no `undefined`.
//   5. An unavailable command is never a silent gap: the palette omits it
//      (its list is a launcher, not an inventory) and the slash menu keeps
//      it visible with the backend's reason.
//   6. Every `data-nav` target resolves in `navAction`.
//   7. No sidebar target duplicates a footer button (the Theme /
//      Workspace pairs that existed twice).
//   8. The sidebar stays small: one tab per view, plus controls that are
//      not destinations.
//   9. The command menu is GROUPED by the backend's sections, in the
//      backend's own order - and that order comes off the rows, not out
//      of a list the front end keeps.
//
// The first eight are static (they read the source); the ninth RUNS the
// real functions - the real `slashItems`, the real `commandOrder` and
// the real `renderSlashMenu`, spliced out of `ide.js` - over rows shaped
// like the ones the backend sends.
//
// Run separately:
//   node docs/verification/ui-actions-harness.js
const fs = require('fs');
const path = require('path');

const { decl } = require('./lib/ui-commands.js');

const uiDir = path.join(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const js = fs.readFileSync(path.join(uiDir, 'ide.js'), 'utf8');
const html = fs.readFileSync(path.join(uiDir, 'ide.html'), 'utf8');
// The command bars moved to the engineering add-on. Unavailability is
// labelled there, so the harness has to read the module that renders it.
const engineering = fs.readFileSync(path.join(uiDir, 'ide-engineering.js'), 'utf8');

const out = [];
const jhas = (s) => js.includes(s);

// Sidebar slice, so footer/modal buttons cannot satisfy a nav check.
const asideStart = html.indexOf('<aside');
const asideEnd = html.indexOf('</aside>');
const sidebar = asideStart >= 0 && asideEnd > asideStart
  ? html.slice(asideStart, asideEnd)
  : '';

// 1. No generated per-command host in the sidebar.
out.push([
  't1-no-action-rail-markup',
  !/<div id="actions"/.test(sidebar) && !/data-action=/.test(sidebar),
]);

// 2. No sidebar code path builds that rail.
out.push([
  't2-no-action-rail-code',
  !jhas('list_actions') && !jhas('loadActions') && !jhas('renderActions'),
]);

// 3. Command coverage still comes from the command registry.
out.push(['t3-palette-reads-registry', jhas("invoke('list_commands')")]);

// 4. Registry names are sent verbatim, with exactly one slash.
//
// The guard IS the assertion: `c.name.startsWith('/')` means a name that
// already carries the slash is not prefixed a second time. The old check
// banned `'/' + c.name` outright, which now appears only inside that
// three-way guard - banning the substring banned the fix.
out.push([
  't4-name-verbatim-no-double-slash',
  jhas("const name = c.name.startsWith('/') ? c.name : '/' + c.name;") &&
    jhas('text: name,') &&
    !jhas('text: `/${c.name}'),
]);

// 5. Unavailable commands are never a silent gap.
//
// Split by surface, because the rule is not the same on both:
//   * palette  - omitted (a launcher that lists dead entries is noise);
//   * slash menu - present, dimmed, and carrying the backend's REASON.
//
// The second surface used to be a per-view command bar. The bar is
// gone by design ("There is no command bar. The commands are reached
// from the palette (Ctrl+K) and from the slash menu (/)"), so the
// check follows the RULE, not the old code shape: a surface that
// renders commands must either omit the stubs or show them as
// unavailable with the reason the backend sent. A surface that does
// not render commands at all is not a surface.
const slashMenu = js.slice(
  js.indexOf('function slashItems()'),
  js.indexOf('function applySlashItem') > 0
    ? js.indexOf('function applySlashItem')
    : js.indexOf('function renderSlashMenu()') + 4000,
);
const paletteOmitsStubs = /isStubCommand\([^)]*\)\)\s*continue/.test(js);
const slashMenuHonest = /reason/.test(slashMenu) && /\bok\b/.test(slashMenu);
out.push([
  't5-unavailable-honest',
  paletteOmitsStubs && slashMenuHonest,
]);

// 6. Every data-nav target has a navAction arm.
const navIds = new Set();
const navRe = /data-nav="([^"]+)"/g;
let m;
while ((m = navRe.exec(sidebar)) !== null) navIds.add(m[1]);
const actionRe = /case\s+'([a-z]+)'\s*:/g;
const arms = new Set();
while ((m = actionRe.exec(js)) !== null) arms.add(m[1]);
const orphanNav = [...navIds].filter((id) => !arms.has(id));
out.push(['t6-no-orphan-nav', orphanNav.length === 0]);

// 7. No sidebar target duplicates a footer button.
const footIds = new Set();
const footRe = /<button[^>]*id="(btn-[a-z-]+)"[^>]*class="foot"/g;
while ((m = footRe.exec(sidebar)) !== null) footIds.add(m[1]);
const navForFoot = [...navIds].filter((id) => footIds.has('btn-' + id));
out.push(['t7-no-nav-foot-duplicate', navForFoot.length === 0]);

// 8. The sidebar stays small: one tab per view.
//
// Counting every <button> counted the theme toggle against the view budget
// and turned "the app gained a Setup view" into a minimalist-surface
// regression. The invariant that matters is that no view is reachable from
// two sidebar entries, and that the tab count does not exceed the number
// of views the app actually has.
//
// The bound is DERIVED from the markup, not written down: the app grows
// views (the studios view arrived after this harness was written), and a
// hardcoded number turns a legitimate view into a red gate — a gate that
// cries wolf is a gate nobody reads.
const sidebarTabs = (sidebar.match(/<button[^>]*data-view="/g) || []).length;
const sidebarButtons = (sidebar.match(/<button/g) || []).length;
const viewPanels = (html.match(/id="view-[a-z-]+"/g) || []).length;
out.push([
  't8-sidebar-stays-small',
  sidebarTabs > 0 && viewPanels > 0 && sidebarTabs <= viewPanels,
]);

// 9. The command menu is grouped by the backend's sections, in the
//    backend's order.
//
// The registry ships two fields the surface used to ignore: `section`
// (the heading a command belongs under) and `sectionOrder` (the rank of
// that heading in the registry's own order). Every row carries both, so
// the menu can be grouped by the registry's own sections without the
// front end keeping a list of sections - a second list is a second truth,
// and the only thing a second truth can do is drift.
//
// The checks below RUN the real code. The functions are spliced out of
// `ide.js` by brace matching (never retyped, never a copy), and they run
// over rows shaped like the ones the backend sends.
//
// Nothing about the expected result is written down here. The number of
// headings is the number of DISTINCT sections in the rows; the order is
// the order the rows carry; the membership is the membership the rows
// state. A number written down here would drift the day the registry
// grows a command - and a gate that cries wolf is a gate nobody reads.

// --- a DOM that is not a browser ------------------------------------------
//
// The handful of calls the renderer makes, so the tree it builds can be
// read back. This is not a layout engine and does not pretend to be: the
// claim under test is which rows exist, under which heading, and with
// which tooltip.
function fakeEl(tag, cls, text) {
  const node = {
    tag: String(tag),
    className: cls ? String(cls) : '',
    title: '',
    attrs: {},
    children: [],
    listeners: {},
    appendChild(child) { node.children.push(child); return child; },
    setAttribute(k, v) { node.attrs[k] = String(v); },
    getAttribute(k) { return node.attrs[k] === undefined ? null : node.attrs[k]; },
    addEventListener(type, fn) {
      (node.listeners[type] = node.listeners[type] || []).push(fn);
    },
    get textContent() { return node._text; },
    set textContent(v) {
      node._text = (v === undefined || v === null) ? '' : String(v);
      node.children = [];
    },
  };
  node._text = '';
  if (text !== undefined && text !== null) node._text = String(text);
  return node;
}

// The real functions, spliced out of the real file. `decl` matches the
// braces, so a function is never cut short by a `}` inside it.
//
// The palette is in here too: it is the second surface that walks the
// commands, and a claim about "the order" that only holds on one of the
// two is half a claim.
const surfaceParts = ['commandBlurb', 'slashItems', 'isStubCommand',
  'sectionOrderKnown', 'commandOrder', 'renderSlashMenu',
  'viewItems', 'actionItems', 'buildPalette']
  .map((n) => decl(js, 'function', n));
const constParts = ['SLASH_MAX', 'paletteCap', 'extraViewItems']
  .map((n) => decl(js, 'const', n));
const totalPart = decl(js, 'let', 'paletteTotal');
// The palette's action items name their handlers as values (`run: newChat`),
// so those names have to exist when the list is built. They are not what
// is under test - the order is - so they are stubs. A palette item that
// starts naming a handler this harness does not know would fail loudly
// here rather than quietly.
const HANDLERS = ['newChat', 'pickFolder', 'openCloneDialog', 'dictate',
  'toggleVoiceOut', 'toggleTheme'];
const surfaceFactory = new Function('els', 'state', 'el', ...HANDLERS,
  constParts.join('\n') + '\n' + totalPart + '\n' + surfaceParts.join('\n')
  + '\nreturn { slashItems, renderSlashMenu, commandOrder, sectionOrderKnown, buildPalette };');

// The drawn menu: the headings, and the rows under them.
//
// The heading is a sibling of the rows - the shape the model popup uses
// for its own groups - so a row belongs to the heading that came before
// it.
function readMenu(list) {
  const headings = [];
  const commands = [];
  let open = null;
  for (const child of list.children) {
    if (child.className.indexOf('pop-group') >= 0) {
      open = { label: child.textContent, rows: [] };
      headings.push(open);
      continue;
    }
    commands.push(child);
    if (open) open.rows.push(child);
  }
  return { headings, commands };
}

// The name a drawn row shows.
function drawnName(row) {
  const head = row.children[0];
  const name = head && head.children[0];
  return name ? name.textContent : '';
}

// Run the real surface over rows and read the menu it drew.
function drawMenu(rows) {
  const list = fakeEl('div', 'slash-list');
  const els = {
    input: { value: '' },
    slashList: list,
    slashHint: fakeEl('span', 'pop-note'),
    paletteInput: { value: '' },
  };
  const state = { commands: rows, slashSel: 0 };
  const M = surfaceFactory(els, state, fakeEl, ...HANDLERS.map(() => () => {}));
  const items = M.slashItems();
  M.renderSlashMenu();
  return { items, menu: readMenu(list), palette: M.buildPalette() };
}

// The commands in the palette, in the order the palette lists them.
//
// The palette is a launcher: it lists the views and the actions first and
// then the commands, and it omits the commands that cannot run. The
// fixture's labels are picked so that no view or action shares one with
// a command, so the command part can be told apart by its label.
function paletteCommands(palette, rows) {
  const labels = new Set(rows.map((r) => r.label));
  return palette.filter((it) => labels.has(it.label)).map((it) => it.label);
}

// The order the rows carry: the distinct sections, by the rank the rows
// give them. Derived from the rows, never written down.
function sectionsByRank(rows) {
  const rank = new Map();
  for (const r of rows) {
    const cur = rank.get(r.section);
    if (cur === undefined || r.sectionOrder < cur) rank.set(r.section, r.sectionOrder);
  }
  return [...rank.entries()].sort((a, b) => a[1] - b[1]).map((e) => e[0]);
}

// The rows a backend sends: every row carries its section and the rank
// of that section.
//
// The REGISTRY order of these rows is deliberately not the section order
// (the last row belongs to the first section), so a surface that grouped
// by the registry - or by the alphabet - would come out different.
const ROWS = [
  { name: '/status', args: '', help: 'Where the run stands.', section: 'Session', sectionOrder: 0, label: 'Status', ok: true, needsArg: false },
  { name: '/approve', args: '', help: 'Answer the parked review.', section: 'Session', sectionOrder: 0, label: 'Approve', ok: false, reason: 'the parked review is answered from the card', needsArg: false },
  { name: '/model', args: '[name]', help: 'The active model.', section: 'System', sectionOrder: 6, label: 'Model', ok: true, needsArg: false },
  { name: '/plan', args: '<goal>', help: 'Turn the intent into a plan.', section: 'Plan', sectionOrder: 1, label: 'Plan', ok: true, needsArg: true },
  { name: '/diff', args: '', help: 'What changed on disk.', section: 'Changes', sectionOrder: 2, label: 'Diff', ok: true, needsArg: false },
  { name: '/verify', args: '', help: 'The phase-1 proof.', section: 'Quality', sectionOrder: 3, label: 'Verify', ok: true, needsArg: false },
  { name: '/memory', args: '', help: 'The project memory.', section: 'Inventory', sectionOrder: 5, label: 'Memory', ok: false, reason: 'no project memory index is persisted', needsArg: false },
];

const wantedOrder = sectionsByRank(ROWS);
const drawn = drawMenu(ROWS);
const menu = drawn.menu;
const drawnOrder = menu.headings.map((h) => h.label);

// One heading per section of the payload, and no more.
out.push([
  't9-one-heading-per-distinct-section',
  menu.headings.length === new Set(ROWS.map((r) => r.section)).size,
]);

// The headings come in the order the rows carry, not in the order the
// rows arrive.
out.push([
  't10-the-headings-follow-the-backends-section-order',
  drawnOrder.join('|') === wantedOrder.join('|'),
]);

// Each heading holds exactly the commands of its own section.
let membership = true;
const membershipDetail = [];
for (const h of menu.headings) {
  const want = ROWS.filter((r) => r.section === h.label).map((r) => r.name).sort().join(',');
  const got = h.rows.map(drawnName).sort().join(',');
  if (want !== got) {
    membership = false;
    membershipDetail.push(h.label + ': [' + got + '] should be [' + want + ']');
  }
}
out.push(['t11-each-heading-holds-exactly-its-own-commands', membership]);

// Every command is still in the menu, and every section's commands are
// together.
out.push([
  't12-every-command-is-still-in-the-menu',
  menu.commands.length === ROWS.length
    && menu.commands.map(drawnName).sort().join(',')
      === ROWS.map((r) => r.name).sort().join(','),
]);

// An unavailable command stays visible, under its own heading, dimmed,
// and carries the backend's reason as its tooltip.
const stubs = ROWS.filter((r) => r.ok === false);
let stubOk = true;
const stubDetail = [];
for (const s of stubs) {
  const heading = menu.headings.find((h) => h.label === s.section);
  const row = menu.commands.find((r) => drawnName(r) === s.name);
  if (!heading || !heading.rows.some((r) => drawnName(r) === s.name)) {
    stubOk = false;
    stubDetail.push(s.name + ' is not under ' + s.section);
  }
  if (!row || !/(^|\s)off(\s|$)/.test(row.className)) {
    stubOk = false;
    stubDetail.push(s.name + ' is not dimmed');
  }
  if (!row || row.title !== s.reason) {
    stubOk = false;
    stubDetail.push(s.name + ' does not carry its reason');
  }
}
out.push(['t13-a-stub-sits-in-its-section-dimmed-with-its-reason', stubOk]);

// A command that takes an argument shows the backend's template.
const withArg = ROWS.find((r) => /<[^>]+>/.test(r.args));
const argRow = withArg ? menu.commands.find((r) => drawnName(r) === withArg.name) : null;
out.push([
  't14-a-command-with-an-argument-shows-the-template',
  !!argRow && argRow.title.indexOf(withArg.args) >= 0,
]);

// The order comes from the ROWS. The same commands in the same sections,
// with the ranks turned around: the menu has to follow the rows.
const turned = ROWS.map((r) => Object.assign({}, r, {
  sectionOrder: wantedOrder.length - 1 - wantedOrder.indexOf(r.section),
}));
const turnedMenu = drawMenu(turned).menu;
out.push([
  't15-the-order-comes-from-the-rows-not-from-a-list',
  turnedMenu.headings.map((h) => h.label).join('|') === sectionsByRank(turned).join('|')
    && turnedMenu.headings.map((h) => h.label).join('|') !== wantedOrder.join('|'),
]);

// Sections the surface has never heard of. If it kept a list of its own,
// these would land under the wrong heading, or nowhere at all.
const renamed = (function () {
  const names = wantedOrder.map((s, i) => 'Fictional ' + (i + 1));
  const map = new Map(wantedOrder.map((s, i) => [s, names[i]]));
  return ROWS.map((r) => Object.assign({}, r, { section: map.get(r.section) }));
})();
const renamedMenu = drawMenu(renamed).menu;
out.push([
  't16-a-section-the-surface-never-heard-of-still-shows',
  renamedMenu.headings.map((h) => h.label).join('|') === sectionsByRank(renamed).join('|')
    && renamedMenu.headings.length === new Set(renamed.map((r) => r.section)).size,
]);

// An older backend: the rows carry the section but not the rank. The
// menu must still show every command, and it must not show an order
// nobody sent - so it stays the flat list it has always been.
const noRank = ROWS.map((r) => {
  const c = Object.assign({}, r);
  delete c.sectionOrder;
  return c;
});
const noRankMenu = drawMenu(noRank).menu;
out.push([
  't17-a-payload-without-the-rank-keeps-every-command',
  noRankMenu.commands.length === noRank.length
    && noRankMenu.commands.map(drawnName).sort().join(',')
      === noRank.map((r) => r.name).sort().join(','),
]);
out.push(['t18-a-payload-without-the-rank-is-not-grouped', noRankMenu.headings.length === 0]);
// The fallback is the flat list the menu has always been: the rows in
// the order they came in, not sorted by anything.
out.push([
  't19-the-fallback-keeps-the-order-the-rows-came-in',
  noRankMenu.commands.map(drawnName).join(',') === noRank.map((r) => r.name).join(','),
]);

// One row lost the field on the way. The menu must not fall over, and it
// must not invent an order it was not given.
const oneLost = ROWS.map((r, i) => (i === 0 ? Object.assign({}, r, { sectionOrder: undefined }) : r));
const oneLostMenu = drawMenu(oneLost).menu;
out.push([
  't20-one-row-without-the-rank-does-not-break-the-menu',
  oneLostMenu.commands.length === oneLost.length
    && oneLostMenu.commands.map(drawnName).sort().join(',')
      === oneLost.map((r) => r.name).sort().join(','),
]);
out.push(['t21-one-row-without-the-rank-does-not-invent-an-order', oneLostMenu.headings.length === 0]);
out.push([
  't22-one-row-without-the-rank-keeps-the-order-the-rows-came-in',
  oneLostMenu.commands.map(drawnName).join(',') === oneLost.map((r) => r.name).join(','),
]);

// The palette is the second surface that walks the commands. It keeps a
// flat list - it is a launcher, not an inventory - but the ORDER is the
// backend's, so both surfaces walk the commands the same way.
function liveInSectionOrder(rows) {
  const out = [];
  for (const s of sectionsByRank(rows)) {
    for (const r of rows) if (r.section === s && r.ok !== false) out.push(r);
  }
  return out;
}
out.push([
  't23-the-palette-walks-the-commands-in-the-backends-order',
  paletteCommands(drawn.palette, ROWS).join('|')
    === liveInSectionOrder(ROWS).map((r) => r.label).join('|'),
]);
// The unavailable ones are still the palette's to omit, and it omits
// exactly them.
out.push([
  't24-the-palette-omits-the-unavailable-commands',
  paletteCommands(drawn.palette, ROWS).length === ROWS.filter((r) => r.ok !== false).length,
]);
// And the palette falls back with the menu: no rank, no reordering.
const noRankPalette = drawMenu(noRank).palette;
out.push([
  't25-the-palette-falls-back-with-the-menu',
  paletteCommands(noRankPalette, noRank).join('|')
    === noRank.filter((r) => r.ok !== false).map((r) => r.label).join('|'),
]);

console.log(JSON.stringify(out));
if (out.some((pair) => !pair[1])) {
  console.error('HARNESS-FAIL minimal surface: ' + JSON.stringify(
    out.filter((p) => !p[1]).map((p) => p[0])
  ));
  if (orphanNav.length) console.error('orphan data-nav: ' + JSON.stringify(orphanNav));
  if (navForFoot.length) console.error('nav/foot duplicate: ' + JSON.stringify(navForFoot));
  console.error('sidebar buttons: ' + sidebarButtons);
  if (membershipDetail.length) {
    console.error('heading membership: ' + JSON.stringify(membershipDetail));
  }
  if (stubDetail.length) {
    console.error('stub rows: ' + JSON.stringify(stubDetail));
  }
  console.error('headings drawn: ' + JSON.stringify(drawnOrder));
  console.error('headings wanted: ' + JSON.stringify(wantedOrder));
  process.exit(1);
}
