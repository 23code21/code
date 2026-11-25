#!/usr/bin/env node
/*
 * glob-ticket-engine-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The CAPABILITY step of the binding gate order (`lib.rs:25-33`) is
 * three lines deep:
 *
 *   ExecutionTicket::covers   execution_ticket.rs:708
 *     -> self.scope.iter().any(|c| c.matches(action))
 *   Capability::matches       execution_ticket.rs:334
 *     -> glob_match(path_glob, path)
 *   glob_match                execution_ticket.rs:2165
 *     -> seg_glob(psegs, tsegs) -> seg_match(pat, txt)
 *
 * So THIS engine decides whether a ticket authorises an action. And
 * neither instrument in this directory tests it:
 *
 *   glob-engine-matrix.js  reads only the `glob_match` BODY. That body
 *     is an 8-line wrapper, so the matrix reports the deciding engine
 *     as supporting no `**`, no `*`, no `?` and no budget (MIN-69).
 *
 *   glob-diff.js           represents `execution_ticket.rs` by cluster
 *     A, which is `policy.rs`'s recursive matcher with MAX_GLOB_DEPTH
 *     and MAX_GLOB_STEPS over UTF-8 BYTES. The real engine is
 *     iterative, budget-free, and operates on `char` (MIN-70).
 *
 * The 64 disagreement cases glob-diff reports are therefore a
 * statement about `policy` versus `capability` - NOT about the engine
 * that actually authorises.
 *
 * WHAT IT ASSERTS
 * ---------------
 * 1. FIDELITY. The transcription below is checked against the Rust
 *    source on every run. If `seg_match` or `seg_glob` changes, this
 *    gate exits 1 and says "re-transcribe" rather than continuing to
 *    report numbers for an algorithm that no longer exists. A
 *    transcribed engine that nobody maintains is worse than none.
 * 2. The operationally relevant scope behaviour. `build_execution_scope`
 *    (agent_wiring_v2.rs:2658) issues `read_file("**")`,
 *    `symbol_query("*")` and, when no plan is selected, `write_paths =
 *    {"**"}`. What those three globs actually admit is printed.
 * 3. The char/byte divergence, if it is real, is printed with the
 *    smallest witness that shows it.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not decide whether a divergence is a defect. A capability
 * matcher that reads characters is the correct one; the question of
 * whether the POLICY layer should agree byte-for-byte with the
 * capability layer is the owner's.
 *
 * Exit 0 = transcription is current and the corpus ran. Exit 1 = the
 * Rust source moved and this file is stale.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
/*
 * Overridable so the fidelity check can be observed FAILING. A staleness
 * check that has only ever printed "0 missing" is not a check - that is
 * the vacuous-window failure recorded three times in this pass. Point it
 * at a file that is not execution_ticket.rs and it must report the
 * transcription stale and exit 1.
 */
const SRC = process.env.TICKET_ENGINE_SRC
  ? path.resolve(process.env.TICKET_ENGINE_SRC)
  : path.join(ROOT, 'crates', 'core', 'src', 'execution_ticket.rs');

/* ------------------------------------------------------------------ */
/* 1. FIDELITY: is this transcription still the code?                  */
/* ------------------------------------------------------------------ */

/*
 * Fingerprints are exact source lines. If a line is missing, the
 * algorithm changed and every number below is fiction.
 */
const FINGERPRINTS = [
  'let p: Vec<char> = pat.chars().collect();',
  'let t: Vec<char> = txt.chars().collect();',
  "if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {",
  "} else if pi < p.len() && p[pi] == '*' {",
  '} else if let Some((spi, sti)) = star {',
  'star = Some((spi, sti + 1));',
  'while pi < p.len() && p[pi] == \'*\' {',
  'let mut star: Option<(usize, usize)> = None;',
  'if pi < psegs.len() && psegs[pi] == "**" {',
  '// Trailing `**` eats the rest.',
  '} else if pi < psegs.len() && seg_match(psegs[pi], tsegs[ti]) {',
  '// Extend the `**` by one more segment.',
  'if nti > tsegs.len() {',
];

if (!fs.existsSync(SRC)) {
  console.log('glob-ticket-engine-check');
  console.log('  UNANALYSABLE  execution_ticket.rs not found');
  process.exit(1);
}
const rust = fs.readFileSync(SRC, 'utf8');

const stale = FINGERPRINTS.filter(f => !rust.includes(f));

/* ------------------------------------------------------------------ */
/* 2. THE TRANSCRIPTION                                                */
/* ------------------------------------------------------------------ */

/*
 * execution_ticket.rs:2213-2239, transcribed. `[...s]` iterates
 * Unicode code points, which is what Rust's `chars()` does - NOT
 * `[...Buffer]` and not `.length`, both of which count UTF-16 units or
 * bytes. That choice is the whole point of the comparison below.
 */
function seg_match(pat, txt) {
  const p = [...pat];
  const t = [...txt];
  let pi = 0, ti = 0;
  let star = null;                                  // Option<(usize, usize)>
  while (ti < t.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === t[ti])) {
      pi += 1; ti += 1;
    } else if (pi < p.length && p[pi] === '*') {
      while (pi < p.length && p[pi] === '*') { pi += 1; }
      star = [pi, ti];
    } else if (star !== null) {
      const [spi, sti] = star;
      star = [spi, sti + 1];
      pi = spi;
      ti = sti + 1;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') { pi += 1; }
  return pi === p.length;
}

/* execution_ticket.rs:2176-2208 */
function seg_glob(psegs, tsegs) {
  let pi = 0, ti = 0;
  let star = null;
  while (ti < tsegs.length) {
    if (pi < psegs.length && psegs[pi] === '**') {
      star = [pi + 1, ti];
      pi += 1;
      if (pi === psegs.length) { return true; }    // trailing `**` eats the rest
    } else if (pi < psegs.length && seg_match(psegs[pi], tsegs[ti])) {
      pi += 1; ti += 1;
    } else if (star !== null) {
      const [spi, sti] = star;
      const nti = sti + 1;
      if (nti > tsegs.length) { return false; }
      star = [spi, nti];
      pi = spi;
      ti = nti;
    } else {
      return false;
    }
  }
  while (pi < psegs.length && psegs[pi] === '**') { pi += 1; }
  return pi === psegs.length;
}

/* execution_ticket.rs:2165-2172 */
function ticketGlob(pattern, text) {
  if (pattern.indexOf('\0') >= 0 || text.indexOf('\0') >= 0) return false;
  return seg_glob(pattern.split('/'), text.split('/'));
}

/*
 * The same algorithm over UTF-8 BYTES, which is how `globA`
 * (glob-diff.js:54) reads its inputs. Provided only as the contrast
 * case. It is NOT a model of globA - globA is recursive and budgeted
 * - it is the byte-unit reading of the same decision.
 */
function byteSegMatch(pat, txt) {
  const p = [...Buffer.from(pat, 'utf8')];
  const t = [...Buffer.from(txt, 'utf8')];
  let pi = 0, ti = 0;
  let star = null;
  while (ti < t.length) {
    if (pi < p.length && (p[pi] === 0x3f /* ? */ || p[pi] === t[ti])) { pi += 1; ti += 1; }
    else if (pi < p.length && p[pi] === 0x2a /* * */) {
      while (pi < p.length && p[pi] === 0x2a) { pi += 1; }
      star = [pi, ti];
    } else if (star !== null) {
      const [spi, sti] = star;
      star = [spi, sti + 1]; pi = spi; ti = sti + 1;
    } else return false;
  }
  while (pi < p.length && p[pi] === 0x2a) { pi += 1; }
  return pi === p.length;
}

function byteTicketGlob(pattern, text) {
  if (pattern.indexOf('\0') >= 0 || text.indexOf('\0') >= 0) return false;
  const ps = pattern.split('/'), ts = text.split('/');
  let pi = 0, ti = 0, star = null;
  while (ti < ts.length) {
    if (pi < ps.length && ps[pi] === '**') {
      star = [pi + 1, ti]; pi += 1;
      if (pi === ps.length) return true;
    } else if (pi < ps.length && byteSegMatch(ps[pi], ts[ti])) { pi += 1; ti += 1; }
    else if (star !== null) {
      const [spi, sti] = star; const nti = sti + 1;
      if (nti > ts.length) return false;
      star = [spi, nti]; pi = spi; ti = nti;
    } else return false;
  }
  while (pi < ps.length && ps[pi] === '**') { pi += 1; }
  return pi === ps.length;
}

/* ------------------------------------------------------------------ */
/* 3. THE OPERATIONAL SCOPE, AS build_execution_scope ISSUES IT        */
/* ------------------------------------------------------------------ */

console.log('glob-ticket-engine-check  (static; engine transcribed, source shown)');
console.log('');

/*
 * agent_wiring_v2.rs:2665-2688. These are the three globs the
 * production scope is built from.
 */
const SCOPE_CASES = [
  ['read_file("**")',            '**', 'src/main.rs'],
  ['read_file("**")',            '**', 'a/b/c/d.rs'],
  ['read_file("**")',            '**', '../outside.rs'],
  ['read_file("**")',            '**', '/etc/passwd'],
  ['symbol_query("*")',          '*',  'anything'],
  ['symbol_query("*")',          '*',  'a/b'],
  ['write scope, no plan',       '**', 'src/main.rs'],
  ['write scope, no plan',       '**', '../../etc/passwd'],
];

console.log('the scope build_execution_scope issues, run through the real algorithm');
console.log('  glob   text                    result');
let unrestrict = 0;
for (const [label, pat, txt] of SCOPE_CASES) {
  const r = ticketGlob(pat, txt);
  if (pat === '**' && r) unrestrict++;
  console.log('  ' + ('"' + pat + '"').padEnd(7) + (txt).padEnd(24) + (r ? 'PERMITS' : 'refuses'));
}
console.log('');
console.log('  A trailing `**` returns true for every text (execution_ticket.rs:2184-2187),');
console.log('  so `read_file("**")` and the no-plan write scope admit every path the');
console.log('  ticket validator accepts - including `../outside.rs` and `/etc/passwd`.');
console.log('  Whether those reach the filesystem is `safe_join`+`refuse_symlink_escape`');
console.log('  (tools.rs:784-789), NOT this matcher. Two different layers, two jobs.');
console.log('');

/* ------------------------------------------------------------------ */
/* 4. char vs byte                                                     */
/* ------------------------------------------------------------------ */

const UNIT_CASES = [
  ['?',        'ä'],
  ['?',        '日'],
  ['??',       'ä'],
  ['???',      'ä'],
  ['?',        '\u{1F600}'],
  ['*',        'ä'],
  ['ä*',       'äbc'],
  ['**/*.rs',  'src/ä.rs'],
];

const rows = [];
for (const [pat, txt] of UNIT_CASES) {
  const byChar = ticketGlob(pat, txt);
  const byByte = byteTicketGlob(pat, txt);
  rows.push({ pat, txt, byChar, byByte, differ: byChar !== byByte });
}
const differing = rows.filter(r => r.differ);

console.log('char unit (what the crate does) vs byte unit (what glob-diff tests)');
console.log('  pattern    text        char  byte  differ');
for (const r of rows) {
  console.log('  ' + ('"' + r.pat + '"').padEnd(11) + r.txt.padEnd(12) +
    String(r.byChar).padEnd(6) + String(r.byByte).padEnd(6) + (r.differ ? 'YES' : ''));
}
console.log('');
console.log('  differing cases: ' + differing.length + ' of ' + rows.length);
if (differing.length > 0) {
  const w = differing[0];
  console.log('  smallest witness: "' + w.pat + '" vs "' + w.txt + '" -> char=' + w.byChar + ' byte=' + w.byByte);
  console.log('  `?` consumes one CHARACTER here and one BYTE there. On a path with an');
  console.log('  umlaut or CJK that is a different answer, and the two layers of the');
  console.log('  binding chain use different units.');
}
console.log('');

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

console.log('fidelity');
console.log('  fingerprint lines checked : ' + FINGERPRINTS.length);
console.log('  missing                   : ' + stale.length);
if (stale.length > 0) {
  console.log('');
  for (const s of stale) console.log('  STALE  execution_ticket.rs no longer contains: ' + s.trim());
  console.log('');
  console.log('  The transcription above no longer describes the code. Re-transcribe');
  console.log('  before trusting any number this file prints.');
}
console.log('');
console.log('transcription provenance');
console.log('  seg_match  execution_ticket.rs:2213-2239');
console.log('  seg_glob   execution_ticket.rs:2176-2208');
console.log('  glob_match execution_ticket.rs:2165-2172');
console.log('  `[...s]` is used because it iterates code points, which is what');
console.log('  Rust `chars()` does. `Buffer` would be bytes and `s.length` UTF-16 units.');
console.log('');
console.log('findings: ' + stale.length);
process.exit(stale.length > 0 ? 1 : 0);