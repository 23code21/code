// The contract between the backend's command registry and the frontend's
// command surface.
//
// The other checks each look at one side: the registry's own tests prove
// the table is consistent, the UI harnesses prove the surface behaves.
// Neither proves the two FIT each other — and that is where a product
// actually breaks: a command the backend ships but the frontend never
// shows is a command the user cannot reach, and a field the frontend
// reads but the backend stopped sending renders the surface empty.
//
// So this check does the join. It reads the backend's single source of
// truth — `crates/core/src/command_registry.rs` — reconstructs the wire
// rows exactly as `CommandEntry` serialises them (camelCase, `ok` as
// the availability flag, `reason` only when `ok` is false, `name` with
// one leading slash, `needsArg` from the argument template), and then
// runs the REAL frontend code over those rows.
//
// The registry is parsed from the source, not copied: a second table in
// this file would be a second truth, and a second truth is exactly what
// this check exists to prevent. The parse mirrors the backend's own
// structures (the `SPECS` table, the `bare()`, `section()` and
// `status()` matches, `Section::ORDER`).
//
// Run from anywhere:  node docs/verification/command-surface-contract-check.js

'use strict';

const fs = require('fs');
const path = require('path');

const { matchArms, balancedBlock, stripComments, bodyAfter } = require('./command-registry-check.js');
const { surface, readIde } = require('./lib/ui-commands.js');

const ROOT = path.join(__dirname, '..', '..');
const REGISTRY = path.join(ROOT, 'crates', 'core', 'src', 'command_registry.rs');

let pass = 0;
let fail = 0;
function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

// --- the backend's table, read out of the source --------------------------

const raw = fs.readFileSync(REGISTRY, 'utf8');
const src = stripComments(raw);

// The names: `bare()` spells every one out, so parse that match.
const bareArms = matchArms(bodyAfter(src, 'pub const fn bare')) || [];
const bare = new Map();
for (const a of bareArms) {
  if (a.kind !== 'variant') continue;
  const m = /"([^"]+)"/.exec(a.value || '');
  if (m) bare.set(a.name, m[1]);
}

// The prose: the `SPECS` table.
const specsAt = src.indexOf('pub const SPECS');
const arrAnchor = src.indexOf('= &[', specsAt);
const arrStart = src.indexOf('[', arrAnchor);
const specsBlock = balancedBlock(src, arrStart, '[', ']');
const specs = new Map();
const entryRe = /CommandSpec\s*\{([\s\S]*?)\}/g;
let m;
while ((m = entryRe.exec(specsBlock)) !== null) {
  const body = m[1];
  const id = /id:\s*CommandId::([A-Za-z0-9]+)/.exec(body);
  if (!id) continue;
  const str = (re) => {
    const hit = re.exec(body);
    return hit ? hit[1] : '';
  };
  specs.set(id[1], {
    args: str(/args:\s*"((?:[^"\\]|\\.)*)"/),
    help: str(/help:\s*"((?:[^"\\]|\\.)*)"/),
    label: str(/label:\s*"((?:[^"\\]|\\.)*)"/),
  });
}

// The section: the `section()` match.
const sectionOf = new Map();
for (const a of matchArms(bodyAfter(src, 'pub const fn section')) || []) {
  if (a.kind !== 'variant') continue;
  const hit = /Section::([A-Za-z]+)/.exec(a.value || '');
  if (hit) sectionOf.set(a.name, hit[1]);
}

// The section order: `Section::ORDER`.
//
// The `= &[` anchor matters: the `[` of `&[Self]` is NOT the start of
// the array, and taking it yields a one-element "order" that makes
// every section look unknown.
const order = [];
const orderAnchor = src.indexOf('= &[', src.indexOf('pub const ORDER'));
if (orderAnchor !== -1) {
  const orderStart = src.indexOf('[', orderAnchor);
  const orderBlock = balancedBlock(src, orderStart, '[', ']');
  if (orderBlock) {
    for (const hit of orderBlock.matchAll(/Self::([A-Za-z]+)/g)) order.push(hit[1]);
  }
}

// The availability and the reason: the `status()` match.
const statusArms = matchArms(bodyAfter(src, 'pub const fn status')) || [];
const live = new Set();
const reasonOf = new Map();
for (const a of statusArms) {
  if (a.kind !== 'variant') continue;
  if (/CommandStatus::Available/.test(a.value || '')) {
    live.add(a.name);
  } else if (/CommandStatus::Unavailable/.test(a.value || '')) {
    // The reason is a string literal, possibly continued over lines with
    // a trailing backslash. Join the continuation before unescaping.
    const hit = /reason:\s*"((?:[^"\\]|\\.)*)"/.exec(a.value || '');
    if (hit) {
      const text = hit[1].replace(/\\\s*/g, '').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      reasonOf.set(a.name, text);
    }
  }
}

// --- the wire rows, exactly as `CommandEntry` serialises them -------------

const rows = [];
for (const [id, spec] of specs) {
  const name = bare.get(id);
  if (!name) continue;
  const section = sectionOf.get(id) || '';
  const ok = live.has(id);
  const row = {
    name: '/' + name,
    args: spec.args,
    help: spec.help,
    label: spec.label,
    section,
    sectionOrder: order.indexOf(section),
    ok,
    needsArg: /<[^>]+>/.test(spec.args),
  };
  if (!ok) row.reason = reasonOf.get(id) || '';
  rows.push(row);
}

console.log('the backend table, read from the source');
t('every command in SPECS has a name, a section and a prose row',
  rows.length === specs.size,
  rows.length + ' of ' + specs.size + ' commands could be reconstructed');
t('every live command carries a help text',
  rows.filter((r) => r.ok).every((r) => r.help && r.help.length > 0),
  rows.filter((r) => r.ok && !r.help).map((r) => r.name).join(', '));
t('every unavailable command carries a reason',
  rows.filter((r) => !r.ok).every((r) => r.reason && r.reason.length > 0),
  rows.filter((r) => !r.ok && !r.reason).map((r) => r.name).join(', '));
t('every command has a section the app knows',
  rows.every((r) => order.includes(r.section)),
  rows.filter((r) => !order.includes(r.section)).map((r) => r.name + '->' + r.section).join(', '));

// --- the frontend, run over those rows -----------------------------------

console.log('');
console.log('the frontend surface, run over the backend rows');
const { M, renderSrc, src: ideSrc, blurbSrc, slashItemsSrc, isStubSrc } = surface(rows);
const items = M.slashItems();

t('the slash menu lists EVERY command the backend ships',
  items.length === rows.length,
  items.length + ' of ' + rows.length + ' rows are listed');
t('no command is invisible in the frontend',
  rows.every((r) => items.some((it) => it.name === r.name)),
  rows.filter((r) => !items.some((it) => it.name === r.name)).map((r) => r.name).join(', '));
t('every name arrives with exactly one leading slash',
  items.every((it) => it.name.startsWith('/') && !it.name.startsWith('//')));
t('the name is the backend\'s, verbatim',
  items.every((it) => rows.some((r) => r.name === it.name)),
  'the frontend rewrote a name');
t('needsArgs follows the backend\'s argument template',
  items.every((it) => {
    const r = rows.find((x) => x.name === it.name);
    return r ? it.needsArgs === /<[^>]+>/.test(r.args) : false;
  }));
t('an unavailable command is marked unavailable and keeps its reason',
  items.filter((it) => {
    const r = rows.find((x) => x.name === it.name);
    return r && !r.ok;
  }).every((it) => it.ok === false && it.reason && it.reason.length > 0));
t('a live command carries no reason',
  items.filter((it) => {
    const r = rows.find((x) => x.name === it.name);
    return r && r.ok;
  }).every((it) => it.reason === '' || it.reason === undefined));
t('the row shows the reason before the user clicks',
  /title\s*=\s*it\.reason/.test(renderSrc) || /\.title\s*=\s*[^;]*reason/.test(renderSrc),
  'the slash row does not show the backend reason');
t('the row shows the argument template for a command that needs one',
  /it\.command\.args/.test(renderSrc) && /it\.needsArgs/.test(renderSrc),
  'the slash row does not say which commands take an argument');

// --- the REAL serialisation, when the backend has produced it ------------
//
// The rows above are reconstructed from the Rust source. The desktop
// test `the_registry_wire_shape_is_pinned` serialises the very same
// table and drops it into `target/command-registry-wire.json`. When
// that file is there, the front end is run over the *real* bytes as
// well — and the reconstruction is compared against them, so the two
// can no longer drift apart unnoticed.
//
// The file is optional: the gate must also work on a fresh checkout
// where no Rust test has run yet. In that case this section says so
// instead of pretending.

console.log('');
console.log('the real serialisation, if the backend has produced it');
const WIRE = path.join(ROOT, 'target', 'command-registry-wire.json');
let realRows = null;
if (fs.existsSync(WIRE)) {
  try {
    const parsed = JSON.parse(fs.readFileSync(WIRE, 'utf8'));
    if (Array.isArray(parsed) && parsed.length > 0) realRows = parsed;
  } catch (e) {
    t('the wire file is readable JSON', false, String(e));
  }
}

if (!realRows) {
  console.log('  --   target/command-registry-wire.json is absent');
  console.log('       (run `cargo test -p milo-desktop` to produce it;');
  console.log('        the reconstruction above is checked either way)');
} else {
  t('the real serialisation has the same commands as the table',
    realRows.length === rows.length,
    realRows.length + ' serialised vs ' + rows.length + ' reconstructed');
  t('the real serialisation uses the names the table holds',
    realRows.every((r) => rows.some((x) => x.name === r.name)),
    realRows.filter((r) => !rows.some((x) => x.name === r.name)).map((r) => r.name).join(', '));
  t('the real serialisation agrees with the table on availability',
    realRows.every((r) => {
      const x = rows.find((y) => y.name === r.name);
      return x ? x.ok === r.ok : false;
    }));
  t('the real serialisation agrees with the table on the reason',
    realRows.every((r) => {
      const x = rows.find((y) => y.name === r.name);
      if (!x) return false;
      return (r.reason || '') === (x.reason || '');
    }));
  t('the real serialisation agrees with the table on the argument template',
    realRows.every((r) => {
      const x = rows.find((y) => y.name === r.name);
      return x ? x.args === r.args && x.needsArg === r.needsArg : false;
    }));
  t('a refused command carries a non-empty reason on the wire',
    realRows.filter((r) => r.ok === false)
      .every((r) => typeof r.reason === 'string' && r.reason.trim().length > 0));
  t('a live command carries no reason on the wire',
    realRows.filter((r) => r.ok !== false)
      .every((r) => r.reason === undefined || r.reason === null || r.reason === ''));

  // The front end, over the real bytes.
  const real = surface(realRows);
  const realItems = real.M.slashItems();
  t('the slash menu lists EVERY real row',
    realItems.length === realRows.length,
    realItems.length + ' of ' + realRows.length + ' real rows are listed');
  t('no real command is invisible in the frontend',
    realRows.every((r) => realItems.some((it) => it.name === r.name)));
  t('needsArgs follows the real argument template',
    realItems.every((it) => {
      const r = realRows.find((x) => x.name === it.name);
      return r ? it.needsArgs === /<[^>]+>/.test(r.args) : false;
    }));
  t('an unavailable real command keeps its reason in the row',
    realItems.filter((it) => {
      const r = realRows.find((x) => x.name === it.name);
      return r && r.ok === false;
    }).every((it) => it.ok === false && it.reason && it.reason.length > 0));
}

console.log('');
console.log('the palette is a launcher: it omits exactly the unavailable ones');
t('the palette skips the unavailable commands',
  /isStubCommand\([^)]*\)\)\s*continue/.test(ideSrc));
t('and isStubCommand reads the backend flag, not a section name',
  /c\.ok === false/.test(readIde()) || /ok === false/.test(readIde()),
  'the frontend decides availability some other way');

// --- every field the front end reads must be a field the backend sends --
//
// The list above is derived from the source, so a new field in the
// front end cannot slip through unnoticed: if the front end starts
// reading `c.sectionOrder` and the backend stops sending it, this
// fails. The allowed keys come from the backend's own rows, not from
// a list written here — a second list would be a second truth.

console.log('');
console.log('the field contract, in both directions');
const backendKeys = new Set();
for (const r of rows) for (const k of Object.keys(r)) backendKeys.add(k);

const readFields = new Set();
for (const src of [blurbSrc, slashItemsSrc, isStubSrc, renderSrc]) {
  const clean = stripComments(src);
  // `c.<field>` — a command row.
  for (const m of clean.matchAll(/\bc\.([A-Za-z_][A-Za-z0-9_]*)/g)) readFields.add(m[1]);
  // `it.command.<field>` — the row the menu item carries.
  for (const m of clean.matchAll(/\.command\.([A-Za-z_][A-Za-z0-9_]*)/g)) readFields.add(m[1]);
}
const unknown = [...readFields].filter((f) => !backendKeys.has(f));
t('every field the front end reads is a field the backend sends',
  unknown.length === 0,
  'the front end reads: ' + unknown.join(', '));
console.log('  the front end reads: ' + [...readFields].sort().join(', '));
console.log('  the backend sends:  ' + [...backendKeys].sort().join(', '));

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail === 0 ? 0 : 1);
