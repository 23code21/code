// Do the epic tables' evidence pointers still resolve?
//
// `docs/EPIC_MAP.md` opens with "Kein Eintrag ohne Beleg" and gives every
// one of its 121 rows a Beleg cell. 55 of those name a concrete file or
// symbol, which makes them checkable - and checkable evidence that stops
// resolving is worse than none, because the table keeps the authority of
// a citation while pointing at nothing.
//
// Three of the five slice recipes were stale on first inspection, and the
// preamble's own evidence note was wrong in three places. So the promise
// is not being kept by care; it needs a gate.
//
// Scope, and what it deliberately does not do:
//
//   * Every `name.rs` in a Beleg must exist somewhere in the workspace.
//     Not necessarily in the file the text implies - the point is that
//     the artifact is still there, and a wrong filename is reported so a
//     reader can be misdirected.
//   * Every backticked snake_case token must occur in some Rust file.
//     Checked as a substring across the tree, because the Beleg cites a
//     symbol, not a location.
//   * Nothing about Status is second-guessed here. Deciding that
//     IMPLEMENTED is still justified needs judgement and a build; this
//     only asks whether the thing cited is still present.
//
// False positives are the danger. A token that is prose rather than code
// would report 121 wrong rows and get the whole check switched off, so
// tokens are filtered to shapes that can only be code.
const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] || path.resolve(__dirname, '..', '..');
const doc = fs.readFileSync(path.join(ROOT, 'docs/EPIC_MAP.md'), 'utf8');
const lines = doc.split('\n');

// --- index the workspace once ----------------------------------------
// Rust sources from the two code roots, but the file index covers the
// WHOLE repository. Five Belegs cite proof logs under
// `docs/verification/`, and a gate that cannot see them would happily
// accept a citation to a proof run that was never written - which is
// the most load-bearing kind of citation in the document, since it is
// what PROVEN rests on.
const SKIP = new Set(['target', '.git', 'node_modules']);
const rsFiles = [];
const allFiles = new Set();
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else {
      allFiles.add(e.name);
      if (e.name.endsWith('.rs')) rsFiles.push(p);
    }
  }
})(ROOT);

const corpus = rsFiles.map((f) => fs.readFileSync(f, 'utf8'));
const names = new Set(rsFiles.map((f) => path.basename(f)));

// Symbol matching runs over CODE, not raw text. B01 cites
// `canonical_threat_model`; renaming it in `threat_model.rs` left the
// name behind in comments and call sites in two other files, and a
// substring check over the raw tree called that "still exists". A
// citation is a claim that the artifact is there, not that somebody
// once wrote its name down.
function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
             .replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
}
const allCode = corpus.map(stripComments).join('\n');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name + (detail ? ' - ' + detail : '')); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}
function note(s) { console.log('      ' + s); }

// --- parse the rows ----------------------------------------------------
const rows = [];
lines.forEach((l, i) => {
  const m = l.match(/^\|\s*([A-N]\d{2})\s*\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|/);
  if (m) rows.push({ id: m[1], item: m[2].trim(), status: m[3].trim(), beleg: m[4].trim(), line: i + 1 });
});
note('epic rows parsed: ' + rows.length);
ok('all 121 rows parsed', rows.length === 121, 'got ' + rows.length);

// A row must cite something. That is the document's own rule.
const noBeleg = rows.filter((r) => r.beleg.length < 4);
ok('every row carries a Beleg', noBeleg.length === 0,
  noBeleg.map((r) => r.id).join(','));

// Status must be from the declared vocabulary, so the column means
// something comparable across epics.
const VOCAB = new Set(['IMPLEMENTED', 'PROVEN', 'PARTIAL', 'OPEN', 'UNMAPPED']);
const badStatus = rows.filter((r) => !VOCAB.has(r.status));
ok('every status is from the declared vocabulary', badStatus.length === 0,
  badStatus.map((r) => r.id + '=' + r.status).join(','));

// --- file pointers -----------------------------------------------------
// `sandbox/{linux,windows,macos}.rs` expands to three names.
function fileRefs(beleg) {
  const out = new Set();
  for (const m of beleg.matchAll(/([\w{}.,-]*[\w-])\.rs\b/g)) {
    const raw = m[1];
    if (/[{}]/.test(raw)) {
      // `sandbox/{linux,windows,macos}.rs` names three files.
      for (const part of raw.split(/[{}]/)) {
        for (const piece of part.split(',')) {
          const nm = piece.replace(/^.*\//, '').trim();
          if (nm) out.add(nm + '.rs');
        }
      }
    } else {
      // Keep the extension. Dropping it reported all 44 file references
      // as missing - a check that cries wolf on every single row is a
      // check that gets deleted.
      out.add(raw.slice(raw.lastIndexOf('/') + 1) + '.rs');
    }
  }
  return [...out];
}

const missingFiles = [];
let fileRefsTotal = 0;
for (const r of rows) {
  for (const f of fileRefs(r.beleg)) {
    fileRefsTotal++;
    if (!allFiles.has(f)) missingFiles.push(r.id + ' -> ' + f);
  }
}
note('file references checked: ' + fileRefsTotal);
ok('every cited .rs file still exists', missingFiles.length === 0, missingFiles.join('; '));

// --- every other cited artifact, across the whole repo -----------------
// Proof logs and config files. These are what PROVEN stands on: a row
// that says "PROVEN, see proof-cycle-1515d.log" is only honest while
// that log exists.
const OTHER_EXT = /\b([\w.-]+\.(?:log|md|json|toml|lock|yml|yaml|sh|html|txt))\b/g;
const missingOther = [];
let otherTotal = 0;
for (const r of rows) {
  for (const m of r.beleg.matchAll(OTHER_EXT)) {
    otherTotal++;
    const f = m[1];
    if (!allFiles.has(f)) missingOther.push(r.id + ' -> ' + f);
  }
}
note('proof-log and config citations checked: ' + otherTotal);
ok('every cited proof log and config file still exists',
  missingOther.length === 0, missingOther.join('; '));

// --- symbol pointers ---------------------------------------------------
// Only shapes that cannot be prose: an explicit path segment, or a
// snake_case token with an underscore. `sbom` alone and `locked` alone
// are English words and are skipped; `export_sbom` and
// `canonical_threat_model` are not.
function symbolRefs(beleg) {
  const out = new Set();
  for (const m of beleg.matchAll(/`([^`]+)`/g)) {
    for (const piece of m[1].split(/\s*(?:\+|\/|·|,)\s*/)) {
      const tok = piece.trim().replace(/\(\)$/, '');
      if (!tok) continue;
      if (/^[a-z][a-z0-9]*$/.test(tok)) continue;             // a plain word
      if (!/^[A-Za-z_][\w]*$/.test(tok)) continue;            // not an identifier
      if (!tok.includes('_')) continue;                       // no underscore: probably prose
      out.add(tok);
    }
  }
  return [...out];
}

const missingSymbols = [];
let symRefsTotal = 0;
for (const r of rows) {
  for (const s of symbolRefs(r.beleg)) {
    symRefsTotal++;
    if (!allCode.includes(s)) missingSymbols.push(r.id + ' -> ' + s);
  }
}
note('symbol references checked: ' + symRefsTotal);
// What this proves and what it does not. It proves the cited name still
// occurs in code somewhere. It cannot tell a definition from a use: a
// symbol renamed in its own module but still called from another file
// passes here, even though the crate would not compile. Distinguishing
// those needs a compiler, and the one honest alternative - matching a
// declaration pattern - would miss every symbol cited by call site,
// which is most of them.
ok('every cited symbol still exists in code (not just in a comment)',
  missingSymbols.length === 0, missingSymbols.join('; '));

// --- the document's own hygiene ---------------------------------------
ok('no U+FFFD', !doc.includes('\uFFFD'));
let ctl = 0;
for (let i = 0; i < doc.length; i++) {
  const c = doc.charCodeAt(i);
  if (c < 32 && c !== 10 && c !== 13 && c !== 9) ctl++;
}
ok('no stray control bytes', ctl === 0, ctl + ' found');
let hdr = null;
const bad = [];
lines.forEach((l, i) => {
  if (/^\|.*\|$/.test(l)) {
    const n = (l.match(/(?<!\\)\|/g) || []).length;
    if (hdr === null) hdr = n;
    else if (n !== hdr) bad.push(i + 1);
  } else hdr = null;
});
ok('markdown tables rectangular', bad.length === 0, bad.join(','));

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('all static checks passed (' + pass + ')');
}