// The order of the command sections comes from the BACKEND. The frontend
// keeps no list of section names.
//
// THE HISTORY, because the reason this file exists is not visible in the
// code it checks.
//
// `command_registry.rs` ships `sectionOrder` on every row precisely so a
// front end can group its commands "in the canonical order without keeping
// its own copy of the section list". The JavaScript side did keep one:
// `KNOWN_SECTION_ORDER` in `ide-engineering.js`, a second copy of
// `Section::ORDER`. Two lists of section names are two things to forget, and
// the JavaScript one could only be checked by a script that re-parsed both
// sides - a script that did not exist.
//
// The second list is gone. The surface that renders the commands (the slash
// menu in the composer and the palette behind Ctrl+K) reads the rank off
// each row and puts the rows in that order.
//
// WHAT WAS MISSING. The removal was real, but nothing kept it removed.
// `test-sections.js` used to assert that the order hint was "a named
// constant"; when the constant was deleted, that assertion was rewritten to
// ask about reachability instead, and the property "the frontend keeps no
// list" was left with no owner. A second list could have come back the next
// day and every gate in the repository would have stayed green - the
// commands would have been grouped by a stale order again, silently, which
// is the failure mode this file was written for.
//
// So this file owns that property and nothing else:
//
//   1. the sections come out in the order the backend ships (`sectionOrder`),
//   2. the order follows the DATA - a payload that ranks the sections
//      differently is rendered differently. This is the load-bearing check:
//      a gate that only asserted (1) would pass against a frontend that
//      kept the list AND read the row, because the list would win and the
//      output would still be in canonical order.
//   3. a section nobody has heard of, and a row without a usable
//      `sectionOrder`, do not crash and do not invent an order of their own.
//   4. the frontend contains no list of section names.
//
// The backend's truth is PARSED out of `crates/core/src/command_registry.rs`
// (`Section::ORDER`, `Section::label()`, `Section::rank()`, `SPECS`) and
// never retyped here: a table written in this file would be the second truth
// this gate exists to prevent. The frontend's truth is the REAL source,
// extracted by brace matching and executed - a check that asserts about the
// source can be satisfied by a comment.
//
// Run from anywhere:  node docs/verification/check-section-order-check.js
// Negative control:    node docs/verification/check-section-order-check.js --selftest
// MILO_REPO_ROOT pins the tree, so the proof can run against a copy.

'use strict';

const fs = require('fs');
const path = require('path');

const { matchArms, balancedBlock, stripComments, bodyAfter } = require('./command-registry-check.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps', 'desktop', 'ui');
const REGISTRY = path.join(ROOT, 'crates', 'core', 'src', 'command_registry.rs');

let pass = 0;
let fail = 0;
function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

// ===========================================================================
// THE LEXER
// ===========================================================================
//
// Two views of a JavaScript file, with the SAME offsets and the SAME line
// count:
//
//   code - comments removed, string contents kept.
//   bare - comments removed, string contents blanked to spaces.
//
// The STRUCTURE (which bracket closes which) is asked of `bare`: a `]` inside
// a string must not close an array, and a `}` inside a string must not close
// a function. The CONTENT (what the strings say) is read from `code`, at the
// same offsets.
//
// This is the third copy of this lexer in `docs/verification`; the other two
// (`check-ui-api-surface.js`, `check-addon-state-boundary.js`) do not export
// theirs. It keeps the line count, and it fails loudly when it cannot.

function lex(src) {
  const code = [];
  const bare = [];
  let mode = 'code', cls = false, tpl = 0;
  const rx = (p) => {
    const t = p.replace(/\s+$/, '');
    return !t || !/[)\]\w$'"`]/.test(t[t.length - 1]);
  };
  for (const line of src.split(/\r?\n/)) {
    let s = '', b = '', i = 0;
    const add = (ch, isData) => { s += ch; b += isData ? ' ' : ch; };
    while (i < line.length) {
      const c = line[i];
      if (mode === 'block') {
        if (c === '*' && line[i + 1] === '/') { mode = 'code'; add(' ', false); add(' ', false); i += 2; continue; }
        add(' ', false); i++; continue;
      }
      if (mode === 'regex') {
        if (c === '\\') { add(c, true); add(line[i + 1] || '', true); i += 2; continue; }
        if (c === '[') cls = true; else if (c === ']') cls = false;
        else if (c === '/' && !cls) { mode = 'code'; add(c, false); i++; continue; }
        add(c, true); i++; continue;
      }
      if (mode === 'sq' || mode === 'dq') {
        if (c === '\\') { add(c, true); add(line[i + 1] || '', true); i += 2; continue; }
        if ((mode === 'sq' && c === "'") || (mode === 'dq' && c === '"')) { mode = 'code'; add(c, true); i++; continue; }
        add(c, true); i++; continue;
      }
      if (mode === 'tpl') {
        if (c === '\\') { add(c, true); add(line[i + 1] || '', true); i += 2; continue; }
        if (c === '`' && tpl === 0) { mode = 'code'; add(c, true); i++; continue; }
        if (c === '$' && line[i + 1] === '{') { tpl++; add('${', true); i += 2; continue; }
        if (c === '}' && tpl > 0) { tpl--; add('}', true); i++; continue; }
        add(c, true); i++; continue;
      }
      if (c === '/' && line[i + 1] === '/') break;
      if (c === '/' && line[i + 1] === '*') { mode = 'block'; add(' ', false); add(' ', false); i += 2; continue; }
      if (c === '/') { if (rx(s)) { mode = 'regex'; cls = false; } add(c, false); i++; continue; }
      if (c === "'") { mode = 'sq'; add(c, true); i++; continue; }
      if (c === '"') { mode = 'dq'; add(c, true); i++; continue; }
      if (c === '`') { mode = 'tpl'; add(c, true); i++; continue; }
      add(c, false); i++;
    }
    code.push(s);
    bare.push(b);
  }
  return { code: code.join('\n'), bare: bare.join('\n') };
}

// ===========================================================================
// THE BACKEND'S TRUTH, PARSED OUT OF THE SOURCE
// ===========================================================================

function readBackend() {
  const raw = fs.readFileSync(REGISTRY, 'utf8');
  const src = stripComments(raw);

  // `Section::ORDER` - the canonical order.
  const orderAnchor = src.indexOf('= &[', src.indexOf('pub const ORDER'));
  if (orderAnchor === -1) throw new Error('Section::ORDER not found');
  const orderBlock = balancedBlock(src, src.indexOf('[', orderAnchor), '[', ']');
  const orderVariants = [...orderBlock.matchAll(/Self::([A-Za-z]+)/g)].map((m) => m[1]);

  // `Section::label()` - the heading a front end renders.
  const labels = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn label')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /"([^"]+)"/.exec(a.value || '');
    if (hit) labels.set(a.name, hit[1]);
  }

  // `Section::rank()` - the position in that order.
  const ranks = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn rank')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /(\d+)/.exec(a.value || '');
    if (hit) ranks.set(a.name, Number(hit[1]));
  }

  // The registry rows, exactly as `CommandEntry` serialises them.
  const bare = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn bare')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /"([^"]+)"/.exec(a.value || '');
    if (hit) bare.set(a.name, hit[1]);
  }
  const sectionOf = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn section')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /Section::([A-Za-z]+)/.exec(a.value || '');
    if (hit) sectionOf.set(a.name, hit[1]);
  }
  const live = new Set();
  for (const a of matchArms(bodyAfter(src, 'pub const fn status')) || []) {
    if (a.kind !== 'variant') continue;
    if (/CommandStatus::Available/.test(a.value || '')) live.add(a.name);
  }
  const specsAt = src.indexOf('pub const SPECS');
  const specsBlock = balancedBlock(src, src.indexOf('[', src.indexOf('= &[', specsAt)), '[', ']');
  const specs = new Map();
  for (const m of specsBlock.matchAll(/CommandSpec\s*\{([\s\S]*?)\}/g)) {
    const id = /id:\s*CommandId::([A-Za-z0-9]+)/.exec(m[1]);
    if (!id) continue;
    const str = (re) => { const h = re.exec(m[1]); return h ? h[1] : ''; };
    specs.set(id[1], {
      args: str(/args:\s*"((?:[^"\\]|\\.)*)"/),
      help: str(/help:\s*"((?:[^"\\]|\\.)*)"/),
      label: str(/label:\s*"((?:[^"\\]|\\.)*)"/),
    });
  }

  const rows = [];
  for (const [id, spec] of specs) {
    const name = bare.get(id);
    if (!name) continue;
    const variant = sectionOf.get(id);
    rows.push({
      name: '/' + name,
      args: spec.args,
      help: spec.help,
      label: spec.label,
      section: labels.get(variant) || '',
      sectionOrder: ranks.has(variant) ? ranks.get(variant) : -1,
      ok: live.has(id),
      needsArg: /<[^>]+>/.test(spec.args),
    });
  }

  const orderLabels = orderVariants.map((v) => labels.get(v) || v);
  return { orderVariants, orderLabels, labels, ranks, rows, raw };
}

// ===========================================================================
// THE FRONTEND'S REAL SOURCE, EXTRACTED AND EXECUTED
// ===========================================================================

/** A declaration, found by brace matching in `bare` and cut out of `code`. */
function extractFn(code, bare, name) {
  const m = new RegExp('function\\s+' + name + '\\s*\\(').exec(bare);
  if (!m) return null;
  const start = m.index;
  const brace = bare.indexOf('{', bare.indexOf('(', start));
  if (brace === -1) return null;
  let d = 0;
  for (let i = brace; i < bare.length; i++) {
    const ch = bare[i];
    if (ch === '{') d++;
    else if (ch === '}') { d--; if (d === 0) return code.slice(start, i + 1); }
  }
  return null;
}

function extractConst(code, bare, name) {
  const m = new RegExp('const\\s+' + name + '\\s*=').exec(bare);
  if (!m) return null;
  const semi = bare.indexOf(';', m.index);
  if (semi === -1) return null;
  return code.slice(m.index, semi + 1);
}

/** A DOM node with just enough of the DOM to render a menu into. */
function makeNode(tag) {
  const n = {
    tagName: tag,
    className: '',
    title: '',
    children: [],
    attrs: {},
    appendChild(c) { n.children.push(c); return c; },
    setAttribute(k, v) { n.attrs[k] = v; },
    addEventListener() {},
    remove() {},
  };
  let text = '';
  Object.defineProperty(n, 'textContent', {
    get() { return text; },
    set(v) {
      text = v === undefined || v === null ? '' : String(v);
      if (text === '') n.children.length = 0;
    },
  });
  return n;
}

/**
 * The frontend surface, built from the real source.
 *
 * `rows` are the command rows the backend sends. Everything the surface
 * reads - `els`, `state`, `document` - is supplied here, so the extracted
 * code runs outside a browser without being rewritten.
 */
function makeSurface(src, rows) {
  const { code, bare } = lex(src);
  const wanted = ['el', 'commandBlurb', 'slashItems', 'sectionOrderKnown', 'commandOrder', 'renderSlashMenu'];
  const parts = wanted.map((n) => extractFn(code, bare, n));
  const missing = wanted.filter((n, i) => !parts[i]);
  const slashMax = extractConst(code, bare, 'SLASH_MAX');
  if (!slashMax) missing.push('SLASH_MAX');
  if (missing.length) return { error: 'not found in the frontend: ' + missing.join(', ') };

  const list = makeNode('div');
  const els = { input: { value: '' }, slashList: list, slashHint: { textContent: '' } };
  const state = { commands: rows || [], slashSel: 0 };
  const document = { createElement: (tag) => makeNode(tag) };
  const factory = new Function(
    'document', 'els', 'state',
    parts.join('\n') + '\n' + slashMax +
    '\nreturn { slashItems, renderSlashMenu, commandOrder, sectionOrderKnown };',
  );
  const M = factory(document, els, state);
  return { M, els, state, list };
}

/** The sections of a row list, in the order the rows come in. */
function sectionSequence(rows) {
  const seen = [];
  for (const r of rows || []) {
    const s = r && r.section;
    if (typeof s !== 'string' || !s) continue;
    if (seen.indexOf(s) === -1) seen.push(s);
  }
  return seen;
}

const sameSeq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ===========================================================================
// THE BEHAVIOURAL CHECKS
// ===========================================================================
//
// They take the surface as an argument, so the selftest can run the SAME
// assertions against a deliberately broken surface and prove that they are
// not vacuous.

function behavioural(M, rows, backend) {
  const out = [];
  const t = (name, cond, detail) => out.push({ name, ok: !!cond, detail });

  // (1) the canonical order comes out of the rows
  let ordered = null;
  let orderedErr = null;
  try { ordered = M.commandOrder(rows); } catch (e) { orderedErr = String(e); }
  t('the sections come out in the order the backend ships',
    !orderedErr && sameSeq(sectionSequence(ordered), backend.orderLabels),
    orderedErr || sectionSequence(ordered).join(' -> '));

  // (2) the order follows the DATA. The ranks are reversed, and the output
  //     has to follow them. A frontend that kept a list of section names
  //     would ignore the payload and produce the canonical order - which is
  //     why (1) alone proves nothing.
  const flipped = rows.map((r) => Object.assign({}, r, {
    sectionOrder: backend.orderLabels.length - 1 - r.sectionOrder,
  }));
  let flippedOut = null;
  let flippedErr = null;
  try { flippedOut = M.commandOrder(flipped); } catch (e) { flippedErr = String(e); }
  t('the order follows the rank the rows carry, not a list of its own',
    !flippedErr && sameSeq(sectionSequence(flippedOut), backend.orderLabels.slice().reverse()),
    flippedErr || sectionSequence(flippedOut).join(' -> '));

  // (3) a section nobody has heard of
  const unknownRow = {
    name: '/zzz', args: '', help: 'A section the frontend has never seen.',
    label: 'Zzz', section: 'Zzz Unknown', sectionOrder: 99, ok: true, needsArg: false,
  };
  const withUnknown = rows.concat([unknownRow]);
  let unknownOut = null;
  let unknownErr = null;
  try { unknownOut = M.commandOrder(withUnknown); } catch (e) { unknownErr = String(e); }
  t('a section nobody has heard of does not crash the order',
    !unknownErr, unknownErr);
  t('and it keeps every row', unknownOut && unknownOut.length === withUnknown.length,
    unknownOut ? String(unknownOut.length) + ' of ' + withUnknown.length : 'no output');
  t('and it sits where its own rank says',
    unknownOut && sectionSequence(unknownOut).slice(-1)[0] === 'Zzz Unknown',
    unknownOut ? sectionSequence(unknownOut).join(' -> ') : 'no output');

  // (4) a row without a usable `sectionOrder`
  //
  //     The rows are the FLIPPED ones, so "the order did not change" is a
  //     statement about the data and not about the canonical order: a
  //     frontend that fell back to a list of section names would produce the
  //     canonical order here, and that is exactly the regression this
  //     assertion exists for.
  const broken = flipped.map((r, i) => (i === 0
    ? Object.assign({}, r, { sectionOrder: undefined })
    : r));
  let brokenOut = null;
  let brokenErr = null;
  try { brokenOut = M.commandOrder(broken); } catch (e) { brokenErr = String(e); }
  t('a row without a sectionOrder does not crash', !brokenErr, brokenErr);
  t('and nothing is dropped', brokenOut && brokenOut.length === broken.length,
    brokenOut ? String(brokenOut.length) + ' of ' + broken.length : 'no output');
  t('and no order is invented to replace it',
    brokenOut && sameSeq(sectionSequence(brokenOut), sectionSequence(flipped)),
    brokenOut ? sectionSequence(brokenOut).join(' -> ') : 'no output');
  t('and nothing becomes NaN', brokenOut && !/NaN/.test(JSON.stringify(brokenOut)));

  // (5) a `sectionOrder` that is not a number
  const notANumber = flipped.map((r, i) => (i === 0
    ? Object.assign({}, r, { sectionOrder: 'two' })
    : r));
  let nanOut = null;
  let nanErr = null;
  try { nanOut = M.commandOrder(notANumber); } catch (e) { nanErr = String(e); }
  t('a sectionOrder that is not a number does not crash', !nanErr, nanErr);
  t('and no order is invented for it either',
    nanOut && sameSeq(sectionSequence(nanOut), sectionSequence(flipped)),
    nanOut ? sectionSequence(nanOut).join(' -> ') : 'no output');
  t('and nothing becomes NaN', nanOut && !/NaN/.test(JSON.stringify(nanOut)));

  return out;
}

// ===========================================================================
// THE RENDERED SURFACE
// ===========================================================================

/** The section headings the slash menu drew, in the order it drew them. */
function headings(list) {
  return list.children
    .filter((c) => /\bpop-group\b/.test(String(c.className || '')))
    .map((c) => String(c.textContent || ''));
}

// ===========================================================================
// THE SCAN: DOES THE FRONTEND KEEP A LIST OF ITS OWN?
// ===========================================================================

/** Every `[...]` in the file, by span. */
function arraySpans(bare) {
  const spans = [];
  const stack = [];
  for (let i = 0; i < bare.length; i++) {
    const c = bare[i];
    if (c === '[') stack.push(i);
    else if (c === ']') {
      const start = stack.pop();
      if (start !== undefined) spans.push({ start, end: i });
    }
  }
  return spans;
}

const lineOf = (text, index) => text.slice(0, index).split('\n').length;

/**
 * The words that name a VIEW in the frontend.
 *
 * Two section labels are also view labels - "Changes" and "Security" are
 * panels, and "Plan" is a destination - so a list of view names is not a
 * list of section names. The words are read out of the code (the `VIEWS`
 * array, the `data-view` attributes, the view definitions), not typed here.
 */
function viewWords(entries) {
  const set = new Set();
  for (const e of entries) {
    for (const m of e.raw.matchAll(/data-view="([^"]+)"/g)) set.add(m[1].toLowerCase());
    for (const m of e.raw.matchAll(/\{\s*id\s*:\s*'([^']+)'\s*,\s*label\s*:\s*'([^']+)'/g)) {
      set.add(m[1].toLowerCase());
      set.add(m[2].toLowerCase());
    }
    const v = /const\s+VIEWS\s*=\s*\[([^\]]*)\]/.exec(e.raw);
    if (v) for (const m of v[1].matchAll(/'([^']+)'/g)) set.add(m[1].toLowerCase());
  }
  return set;
}

/**
 * The scan itself.
 *
 * Four shapes, all of them a list of section NAMES:
 *
 *   1. a shouted constant that names a section (`KNOWN_SECTION_ORDER`),
 *   2. an array of plain strings, two or more of which are section labels,
 *   3. an array of objects carrying section labels under a name-ish key,
 *   4. one string that holds several section labels.
 *
 * Shape 3 needs the unambiguous-label rule: a VIEW definition carries a
 * label too, and "Changes" and "Security" are both panels and sections. A
 * list of view labels is not a list of section names - but a list that
 * holds a label no view uses ("Session", "Quality", "Inventory", "System",
 * "Unavailable") is.
 */
function scanForLists(entries, labels, views) {
  const findings = [];
  const labelSet = new Set(labels);
  for (const e of entries) {
    const { code, bare } = e.lexed;

    // 1. a shouted constant that names a section
    for (const m of bare.matchAll(/\b[A-Z][A-Z0-9_]{2,}\b/g)) {
      if (!/SECTION/.test(m[0])) continue;
      findings.push({
        file: e.file, line: lineOf(bare, m.index), rule: 'a shouted constant names a section',
        what: m[0],
      });
    }

    for (const span of arraySpans(bare)) {
      const bodyCode = code.slice(span.start + 1, span.end);
      const bodyBare = bare.slice(span.start + 1, span.end);
      const strings = [];
      for (const m of bodyCode.matchAll(/'([^'\\]*)'|"([^"\\]*)"/g)) {
        strings.push(m[1] !== undefined ? m[1] : m[2]);
      }
      // A plain array of strings: nothing but commas and quotes left once
      // the strings are taken out. An array of OBJECTS keeps its braces and
      // its colons, and is handled by rule 3.
      const structure = bodyBare.replace(/'[^']*'|"[^"]*"/g, '').trim();
      const isPlainArray = /^[\s,]*$/.test(structure);
      const hits = strings.filter((s) => labelSet.has(s));
      if (isPlainArray && hits.length >= 2) {
        findings.push({
          file: e.file, line: lineOf(bare, span.start), rule: 'a hand-written array of section names',
          what: hits.join(', '),
        });
        continue;
      }
      if (isPlainArray) continue;
      // 3. objects carrying section labels under a name-ish key
      const objHits = new Set();
      for (const m of bodyCode.matchAll(/\b(?:section|name|label|title|id)\s*:\s*'([^']*)'/g)) {
        if (labelSet.has(m[1])) objHits.add(m[1]);
      }
      const unambiguous = [...objHits].filter((l) => !views.has(l.toLowerCase()));
      if (objHits.size >= 2 && unambiguous.length) {
        findings.push({
          file: e.file, line: lineOf(bare, span.start), rule: 'a hand-written list of section names',
          what: [...objHits].join(', '),
        });
      }
    }

    // 4. one string that holds several section labels
    for (const m of code.matchAll(/'([^'\\]*)'|"([^"\\]*)"/g)) {
      const s = m[1] !== undefined ? m[1] : m[2];
      const parts = s.split(/[,;|]/).map((x) => x.trim());
      const hits = parts.filter((p) => labelSet.has(p));
      if (hits.length >= 2) {
        findings.push({
          file: e.file, line: lineOf(code, m.index), rule: 'a string that lists section names',
          what: hits.join(', '),
        });
      }
    }
  }
  return findings;
}

// ===========================================================================
// THE FRONTEND FILES
// ===========================================================================

function readFrontend() {
  const files = fs.readdirSync(UI).filter((f) => f.endsWith('.js'));
  const entries = files.map((file) => {
    const raw = fs.readFileSync(path.join(UI, file), 'utf8');
    return { file, raw, lexed: lex(raw) };
  });
  return entries;
}

/** The file that carries the command surface. */
function findSurfaceFile(entries) {
  for (const e of entries) {
    if (/function\s+commandOrder\s*\(/.test(e.lexed.bare)) return e;
  }
  for (const e of entries) {
    if (/function\s+orderedSections\s*\(/.test(e.lexed.bare)) return e;
  }
  return null;
}

// ===========================================================================
// THE MAIN RUN
// ===========================================================================

function run() {
  console.log('the backend\'s own order, read out of the source');
  const backend = readBackend();
  t('the canonical order has sections', backend.orderLabels.length > 0,
    backend.orderLabels.join(', '));
  t('every section in the order has a heading', backend.orderLabels.every((l) => l && l.length > 0),
    backend.orderLabels.join(', '));
  t('the rank of a section is its place in that order',
    backend.orderVariants.every((v, i) => backend.ranks.get(v) === i),
    backend.orderVariants.map((v) => v + '=' + backend.ranks.get(v)).join(' '));
  t('every command carries a section and a rank',
    backend.rows.length > 0 && backend.rows.every((r) => r.section && r.sectionOrder >= 0),
    backend.rows.filter((r) => !r.section || r.sectionOrder < 0).map((r) => r.name).join(', '));

  const entries = readFrontend();
  const surfaceFile = findSurfaceFile(entries);
  if (!surfaceFile) {
    console.log('');
    console.log('FAIL - the frontend has no order function any more: no `commandOrder` and no');
    console.log('        `orderedSections` in apps/desktop/ui. Whatever replaced them has to');
    console.log('        own this property, and this gate has to be pointed at it.');
    process.exit(1);
  }

  console.log('');
  console.log('the frontend surface, run over the backend\'s rows (' + surfaceFile.file + ')');
  const surface = makeSurface(surfaceFile.raw, backend.rows);
  if (surface.error) {
    console.log('  FAIL ' + surface.error);
    process.exit(1);
  }
  const M = surface.M;

  for (const c of behavioural(M, backend.rows, backend)) {
    t(c.name, c.ok, c.detail);
  }

  console.log('');
  console.log('the slash menu, drawn from the same rows');
  // One command per section, so the menu's own cap cannot hide a section.
  const onePerSection = [];
  const seenSections = new Set();
  for (const r of backend.rows) {
    if (seenSections.has(r.section)) continue;
    seenSections.add(r.section);
    onePerSection.push(r);
  }
  surface.state.commands = onePerSection;
  surface.list.children.length = 0;
  M.renderSlashMenu();
  const drawn = headings(surface.list);
  t('the headings are the sections, in the backend\'s order',
    sameSeq(drawn, backend.orderLabels.filter((l) => seenSections.has(l))),
    drawn.join(' -> '));

  // The same, with the ranks reversed: the headings have to follow.
  const flipped = onePerSection.map((r) => Object.assign({}, r, {
    sectionOrder: backend.orderLabels.length - 1 - r.sectionOrder,
  }));
  surface.state.commands = flipped;
  surface.list.children.length = 0;
  M.renderSlashMenu();
  const drawnFlipped = headings(surface.list);
  t('and they follow the rank the rows carry',
    sameSeq(drawnFlipped, backend.orderLabels.filter((l) => seenSections.has(l)).slice().reverse()),
    drawnFlipped.join(' -> '));

  // A row without a rank: the menu says nothing about a grouping it was not
  // given, instead of falling back to a list of its own.
  const oneBroken = onePerSection.map((r, i) => (i === 0
    ? Object.assign({}, r, { sectionOrder: undefined })
    : r));
  surface.state.commands = oneBroken;
  surface.list.children.length = 0;
  M.renderSlashMenu();
  t('a row without a rank draws no headings at all',
    headings(surface.list).length === 0,
    headings(surface.list).join(' -> '));
  t('and every command is still listed',
    surface.list.children.filter((c) => /\bsrow\b/.test(String(c.className || ''))).length === oneBroken.length,
    String(surface.list.children.filter((c) => /\bsrow\b/.test(String(c.className || ''))).length)
    + ' of ' + oneBroken.length);

  console.log('');
  console.log('the frontend keeps no list of section names');
  const labels = new Set(backend.orderLabels);
  const views = viewWords(entries);
  const findings = scanForLists(entries, labels, views);
  t('no list of section names anywhere in apps/desktop/ui',
    findings.length === 0,
    findings.map((f) => f.file + ':' + f.line + ' ' + f.what).join(' | '));
  for (const f of findings) {
    console.log('       ' + f.file + ':' + f.line + '  ' + f.rule + ': ' + f.what);
  }

  console.log('');
  console.log('the order comes off the row, not off a constant');
  const orderSrc = extractFn(surfaceFile.lexed.code, surfaceFile.lexed.bare, 'commandOrder') || '';
  t('the order function reads the rank off the row',
    /sectionOrder/.test(orderSrc), orderSrc.slice(0, 120));
  t('and it does not name a section itself',
    !backend.orderLabels.some((l) => new RegExp("['\"]" + l + "['\"]").test(orderSrc)),
    'the order function mentions a section name');

  console.log('');
  console.log(pass + ' passed, ' + fail + ' failed');
  return fail === 0 ? 0 : 1;
}

// ===========================================================================
// THE NEGATIVE CONTROL
// ===========================================================================
//
// A gate that can only pass proves nothing. The three ways this gate could
// be wrong are planted here and the gate is asked to catch them:
//
//   1. the frontend grows a list of section names  -> the scan must report it
//   2. the frontend keeps a list AND reads the row -> the order checks must fail
//   3. the frontend throws on a section it has never seen -> the check must fail
//
// Nothing here touches the tree: the planted source lives in memory.

function selftest() {
  const backend = readBackend();
  const entries = readFrontend();
  const surfaceFile = findSurfaceFile(entries);
  const labels = new Set(backend.orderLabels);
  const views = viewWords(entries);
  let bad = 0;
  const ok = (name, cond, why) => {
    console.log((cond ? 'PASS  ' : 'FAIL  ') + name + (cond || !why ? '' : '  [' + why + ']'));
    if (!cond) bad++;
  };

  // 1. the list comes back
  const planted = Object.assign({}, entries[0], {
    file: entries[0].file,
    raw: entries[0].raw + '\nconst KNOWN_SECTION_ORDER = ['
      + backend.orderLabels.map((l) => "'" + l + "'").join(', ') + '];\n',
  });
  planted.lexed = lex(planted.raw);
  const found = scanForLists([planted], labels, views);
  ok('the scan reports a list of section names when one is planted',
    found.length > 0, 'the scan found nothing in a planted list');
  ok('and it names the constant',
    found.some((f) => /KNOWN_SECTION_ORDER/.test(f.what)), JSON.stringify(found));

  // 1b. the same list, written as objects
  const plantedObjects = Object.assign({}, entries[0], {
    raw: entries[0].raw + '\nconst SECTION_TABLE = ['
      + backend.orderLabels.map((l) => "{ name: '" + l + "' }").join(', ') + '];\n',
  });
  plantedObjects.lexed = lex(plantedObjects.raw);
  const foundObjects = scanForLists([plantedObjects], labels, views);
  ok('the scan reports it as objects too',
    foundObjects.length > 0, JSON.stringify(foundObjects));

  // 2. the frontend keeps a list AND reads the row
  const surface = makeSurface(surfaceFile.raw, backend.rows);
  const mutant = Object.assign({}, surfaceFile, {
    raw: surfaceFile.raw.replace(
      /function\s+commandOrder\s*\([^)]*\)\s*\{[\s\S]*?\n\}/,
      'function commandOrder(entries) {\n'
      + '  const list = entries || [];\n'
      + '  const KNOWN = ' + JSON.stringify(backend.orderLabels) + ';\n'
      + '  return list.slice().sort((a, b) => {\n'
      + '    const ia = KNOWN.indexOf(a.section), ib = KNOWN.indexOf(b.section);\n'
      + '    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);\n'
      + '  });\n'
      + '}',
    ),
  });
  const mutantSurface = makeSurface(mutant.raw, backend.rows);
  if (mutantSurface.error) {
    ok('the mutant surface could be built', false, mutantSurface.error);
  } else {
    const results = behavioural(mutantSurface.M, backend.rows, backend);
    const rankCheck = results.find((r) => /follows the rank/.test(r.name));
    ok('the "the order follows the data" check fails against a frontend that keeps a list',
      rankCheck && !rankCheck.ok, 'the check passed against the mutant');
    ok('and the canonical-order check still passes against it',
      results.find((r) => /backend ships/.test(r.name)).ok === true,
      'that is the point: (1) alone proves nothing');
  }

  // 3. the frontend throws on a section it has never seen
  const thrower = Object.assign({}, surfaceFile, {
    raw: surfaceFile.raw.replace(
      /function\s+commandOrder\s*\([^)]*\)\s*\{[\s\S]*?\n\}/,
      'function commandOrder(entries) {\n'
      + '  const list = entries || [];\n'
      + '  for (const it of list) { if (!KNOWN.includes(it.section)) throw new Error("unknown section: " + it.section); }\n'
      + '  return list;\n'
      + '}',
    ).replace(/KNOWN\.includes/, "['Session','Plan','Changes','Quality','Security','Inventory','System','Unavailable'].includes"),
  });
  const throwerSurface = makeSurface(thrower.raw, backend.rows);
  if (throwerSurface.error) {
    ok('the throwing surface could be built', false, throwerSurface.error);
  } else {
    const results = behavioural(throwerSurface.M, backend.rows, backend);
    const unknown = results.find((r) => /nobody has heard of/.test(r.name));
    ok('the "an unknown section does not crash" check fails against a frontend that throws',
      unknown && !unknown.ok, 'the check passed against the mutant');
  }

  console.log('\n' + (bad === 0 ? 'the gate can go red: PROVEN' : bad + ' control(s) did NOT fire'));
  process.exit(bad === 0 ? 0 : 1);
}

if (require.main === module) {
  if (process.argv.includes('--selftest')) selftest();
  else process.exit(run());
}

module.exports = { run, selftest, scanForLists, behavioural, lex, readBackend };
