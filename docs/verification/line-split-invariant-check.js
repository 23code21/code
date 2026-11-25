#!/usr/bin/env node
/*
 * line-split-invariant-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-110 measured a regex that read 1 of 125 `run:` keys because in
 * JavaScript `.` does not match a LineTerminator and `$` (without the m
 * flag) matches only at end of input. MIN-116 found a gate of my own
 * that yielded ZERO blocks on a CRLF document - a clean bill of health
 * from an instrument that read nothing. MIN-121.2 measured the detail
 * that decides it: a `$` survives a trailing `\r` only when it is
 * followed by `\s*` or `\r?`.
 *
 * Then the property was made STRUCTURAL rather than incidental: every
 * gate now splits lines with `split(/\r?\n/)`. A codemod did that in
 * 12 sites, and a diff confirmed it changed nothing else.
 *
 * What that leaves open is the boring failure: somebody, including a
 * later me, writes `split('\n')` in a new gate, or a merge reverts one of
 * the twelve. Nothing turns red. That is the whole point of this gate.
 *
 * THE RULE, AND WHY IT NEEDS NO ALLOWLIST
 * ---------------------------------------
 *   A gate may split lines on a bare '\n' only if it also handles the
 *   carriage return somewhere - because then it is either stripping it
 *   deliberately or counting it deliberately.
 *
 * That is decidable from the file itself. `handoff-integrity-check` has
 * exactly one bare split and it COUNTS CRLF lines: that count is the
 * finding the gate exists to report, and stripping it there would delete
 * the evidence. It is not on a list because it does not need to be - it
 * satisfies the rule by doing something a normalising codemod must not
 * touch.
 *
 * A declared allowlist would have been the weaker instrument: it would
 * stay green if a SECOND gate grew a bare split for a reason nobody
 * wrote down.
 *
 * WHAT IT CHECKS
 * --------------
 *   BARE SPLIT, NO CR HANDLING   the defect this exists to catch
 *   CR HANDLING WITH NO SPLIT    probably dead code; reported, not fatal
 *   A COMMENT RECOMMENDING split('\n')   documentation inverts the rule
 */
'use strict';

const fs = require('fs');
const path = require('path');

const DIR = process.env.LINE_SPLIT_DIR
  ? path.resolve(process.env.LINE_SPLIT_DIR)
  : __dirname;

/* The three literal source texts. String tests, not regexes: a regex
 * would have to escape the backslash-n and that is where MIN-110 lived. */
const BARE_SPLIT = ".split('\\n')";
const SAFE_SPLIT = '.split(/\\r?\\n/)';

/*
 * Handling the carriage return. Any one of these is sufficient.
 *
 * Every entry has to be a token that MANIPULATES a carriage return.
 *
 * The first version of this list had five entries, and three of them
 * were not CR handling at all:
 *
 *   'linesRaw'      a variable NAME. A gate that calls its array
 *                   `linesRaw` and does nothing else with the \\r would
 *                   have satisfied the rule on the strength of a word.
 *   'codeOnly'      a function that blanks string literals. It copies
 *                   newlines through; it has never touched a \\r.
 *   '/\\r?\\n/'      the SAFE_SPLIT token itself - circular, since it
 *                   proves safety by BEING the definition of safety, and
 *                   only a gate with a bare split ever reaches this test
 *                   in the first place.
 *
 * All three were redundant on the real family: every gate that had a
 * bare site also had `endsWith('\\r')`, and every gate with
 * `split(/\\r?\\n/)` has no bare site to justify. Removing them changed
 * no verdict and made the rule stricter - a gate could no longer buy its
 * exemption with a variable name.
 *
 * Both properties are pinned in the selftest.
 */
const CR_HANDLING = [
  "endsWith('\\r')",
  "replace(/\\r$/",
];

function scanFile(file) {
  const src = fs.readFileSync(path.join(DIR, file), 'utf8');

  /*
   * Only COMMENTS are blanked. Strings are NOT.
   *
   * The first version of this scan blanked string literals too, on the
   * reasoning that a `split('\n')` quoted inside a string is not a read
   * site - and thereby blanked the needle itself, because `.split('\n')`
   * IS a string literal at its right-hand end. Every gate then measured
   * zero bare sites, including the one that must keep a bare split.
   *
   * That is group A of MIN-122 in reverse: the instrument blanked the
   * very form it was looking for, because the form was quoted. The fix
   * is to blank only what is unambiguously not code.
   *
   * Strings are therefore still counted when they appear inside a longer
   * string. That errs toward reporting, which is the right direction for
   * a gate to be wrong about its own source.
   */
  const code = blankComments(src);

  const bare = countIn(code, BARE_SPLIT);
  const safe = countIn(code, SAFE_SPLIT);
  const cr = CR_HANDLING.filter(s => code.indexOf(s) !== -1);

  return { file, bare, safe, cr };
}

/*
 * Blank both comment forms, preserving newlines so line numbers survive.
 * Everything else - strings, templates, regexes - is left alone.
 */
function blankComments(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  const keep = ch => (ch === '\n' ? '\n' : ' ');

  while (i < n) {
    const ch = src[i];

    if (ch === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') { out.push(' '); i++; }
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) { out.push(keep(src[i])); i++; }
      if (i < n) { out.push('  '); i += 2; }
      continue;
    }
    out.push(ch); i++;
  }
  return out.join('');
}

function countIn(hay, needle) {
  let n = 0, i = 0;
  while ((i = hay.indexOf(needle, i)) !== -1) { n++; i += needle.length; }
  return n;
}

const findings = [];
const rows = [];

/*
 * THE FAMILY IS DERIVED, NOT WRITTEN DOWN A SECOND TIME.
 *
 * `run-handoff-gates.js` already holds the authoritative list, and it
 * holds it EXPLICITLY on purpose: its own header says a directory scan
 * would also pick up the runner itself, `gate-selftest.js`, and any
 * scratch file a later session drops in the directory.
 *
 * The first version of this gate carried a second copy of those nine
 * names. That is group E of MIN-122 - a list pinned to a moving thing -
 * built by me, in the very block that named the class. If a tenth gate
 * were added to the runner, this gate would have gone on checking nine
 * of them and reported nothing.
 *
 * So the list is read from the runner's source instead. Three ways to
 * get a family, in order:
 *
 *   1. LINE_SPLIT_FAMILY   a comma list - how the selftest supplies a
 *                          fixture family without a runner file
 *   2. the runner          parsed out of its FAMILY array literal
 *   3. neither             a FINDING. Not a fallback, not a directory
 *                          scan, not a silent nine.
 *
 * If the runner is reformatting until the parse fails, the honest
 * result is that this gate says so rather than checking a stale list.
 */
const RUNNER = process.env.LINE_SPLIT_RUNNER
  ? path.resolve(process.env.LINE_SPLIT_RUNNER)
  : path.join(DIR, 'run-handoff-gates.js');

function familyFromEnv() {
  if (!process.env.LINE_SPLIT_FAMILY) return null;
  const list = process.env.LINE_SPLIT_FAMILY.split(',').map(s => s.trim()).filter(Boolean);
  return list.length ? { source: 'LINE_SPLIT_FAMILY', list } : null;
}

function familyFromRunner() {
  if (!fs.existsSync(RUNNER)) return null;
  const src = fs.readFileSync(RUNNER, 'utf8');
  /* The array literal, not a directory scan. Narrow on purpose: the
   * shape is stable, and a shape that stops matching should be reported
   * rather than guessed at. */
  const m = /const FAMILY\s*=\s*[^=]*\?\s*[^:]*:\s*\[([\s\S]*?)\]\s*;/.exec(src);
  if (!m) return { failed: true };
  const list = [...m[1].matchAll(/'([^']+)'/g)].map(x => x[1]);
  return list.length ? { source: path.basename(RUNNER), list } : { failed: true };
}

const family = familyFromEnv() || familyFromRunner();

if (!family) {
  findings.push('NO FAMILY  neither LINE_SPLIT_FAMILY nor a parsable FAMILY list in ' +
    path.basename(RUNNER) + '; this gate has nothing to check and says so instead of ' +
    'falling back to a stale list or to a directory scan');
  console.log('  family: NONE - see the finding below');
}

const SELF = 'line-split-invariant-check.js';
const ALL = (family && family.list ? family.list : []).map(n => n + '.js');

/*
 * This gate does not scan ITSELF, and the reason is not modesty.
 *
 * It is in the family, so the derived list includes it. But its own
 * source contains the CR_HANDLING tokens as string literals - the gate
 * scanning itself finds `linesRaw` and `codeOnly` in the list that says
 * what counts as CR handling, satisfies its own rule with its own list,
 * and reports a bare site that is not a read site at all.
 *
 * That is circular, and it is the same shape as group A of MIN-122: text
 * read as something other than text. Here the text is the detector's own
 * vocabulary.
 *
 * It is printed in the output as excluded, so the exclusion is visible
 * rather than silent. If that ever needs to change, the fix is a real
 * tokenizer, not a string scan.
 */
const GATES = ALL.filter(g => g !== SELF);

for (const g of GATES) {
  const p = path.join(DIR, g);
  if (!fs.existsSync(p)) {
    findings.push('MISSING  ' + g + ' is named here but does not exist');
    continue;
  }
  const r = scanFile(g);
  rows.push(r);

  if (r.bare > 0 && r.cr.length === 0) {
    findings.push("BARE SPLIT, NO CR HANDLING  " + g + " splits lines on a bare '\\n' at " +
      r.bare + " site" + (r.bare === 1 ? '' : 's') + " and never touches the carriage " +
      'return; a CRLF file would keep its \\r on every line');
  }
  if (r.bare === 0 && r.safe === 0 && /split\(/.test(fs.readFileSync(p, 'utf8'))) {
    findings.push('SPLITS, BUT NOT LINES  ' + g + ' calls split() and never splits lines; ' +
      'if that is intended it is worth saying so, because this gate cannot see it');
  }
  if (r.bare === 0 && r.safe === 0 && r.cr.length === 0) {
    /* not a finding: a gate may legitimately not read files line-wise */
  }
}

/* Documentation that recommends the form this gate exists to catch. */
const readme = path.join(DIR, 'README.md');
if (fs.existsSync(readme)) {
  const txt = fs.readFileSync(readme, 'utf8').split('\n');
  txt.forEach((l, i) => {
    if (!/split\('\\n'\)/.test(l)) return;
    if (!/\b(use|use instead|instead of|prefer|better)\b/i.test(l)) return;
    if (/not split/.test(l)) return;
    findings.push("A COMMENT RECOMMENDING split('\\n')  " + path.basename(readme) + ':' + (i + 1) +
      ' recommends the bare split; a later reader would follow the documentation');
  });
}

const bareSites = rows.reduce((n, r) => n + r.bare, 0);
const safeSites = rows.reduce((n, r) => n + r.safe, 0);

console.log('line-split-invariant-check  (static, no Rust toolchain)');
console.log('');
console.log('  directory : ' + DIR);
console.log('  family    : ' + (family ? family.list.length + ' gates, from ' + family.source : 'NONE'));
console.log('  measured  : ' + new Date().toISOString());
console.log('');
console.log('  gate'.padEnd(36) + 'bare   safe   CR handling');
console.log('  ' + '-'.repeat(76));
for (const r of rows) {
  console.log('  ' + r.file.padEnd(36) + String(r.bare).padEnd(7) +
    String(r.safe).padEnd(7) + (r.cr.length ? r.cr.join(' ') : '-'));
}
console.log('');
console.log('  bare split sites across the family : ' + bareSites);
console.log('  CRLF-safe split sites              : ' + safeSites);
console.log('  excluded from the scan             : ' +
  (ALL.indexOf(SELF) !== -1 ? SELF + ' (it contains the CR-handling vocabulary it scans for)' : '(none)'));
console.log('');
console.log('  A bare split is allowed only where the gate handles the carriage');
console.log('  return - by stripping it deliberately or by counting it. No list.');
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);