#!/usr/bin/env node
/*
 * staged-module-mentions.js
 *
 * WHAT THIS IS
 * ------------
 * A SURVEY, never a verdict. It always exits 0. Read the output.
 *
 * WHY IT EXISTS
 * -------------
 * MIN-96 found the third instance of a class: a module header asserts
 * cross-module wiring that a NEIGHBOURING file explicitly denies.
 *
 *   escape_suite.rs:7-8  "called by `milo doctor`, by CI, and by the
 *                        exit gate"        <- phase1_proof.rs:883-885
 *                                             denies it
 *   isolation.rs:22      "`enforce` is the only entry point, no
 *                        second path"        <- measured 0 production
 *                                                callers (MIN-94)
 *   evidence.rs:9        "The completion gate reads the store"
 *                                             <- completion_gate.rs:6-31
 *                                                documents ZERO callers
 *
 * In all three the NEIGHBOUR file is right and says so, loudly. The
 * consumer-side header is the one that drifts.
 *
 * `module-surface-check.js` accounts for modules from the PRODUCER
 * side: 164 declared, 116 reachable, 46 staged, 0 violations. Nothing
 * in this directory reports which OTHER files make claims about a
 * staged module. That is the gap this survey fills.
 *
 * THE DESIGN FLAW THIS SURVEY ALMOST SHIPPED
 * ------------------------------------------
 * The first draft matched the module IDENTIFIER only:
 *
 *     \bcompletion_gate\b
 *
 * and so reported 2 mentions of `completion_gate` while MISSING
 * `evidence.rs:9` - the one that starts the class - because the prose
 * says "The completion gate reads the store", in English words, with a
 * space. A survey aimed at assertive prose claims that only matches
 * identifier syntax cannot see prose.
 *
 * So every module is matched in BOTH forms:
 *
 *     completion_gate      the identifier
 *     completion gate      the words
 *
 * Both are reported, in separate columns, because the two forms fail
 * differently: the identifier form is precise and low-noise; the prose
 * form is high-noise and is where claims live. Collapsing them would
 * lose one; separating them lets a reader see which is which.
 *
 * WHAT IT DOES NOT CLAIM
 * ----------------------
 * A mention is not a claim. Almost every mention here is a mention
 * that is CORRECT - a module honestly saying "I am staged, nobody
 * calls me". The survey exists so a fourth instance is findable, not
 * so a mention is a finding.
 *
 * EXIT CODE
 * ---------
 * 0 = the survey ran. This includes "there is nothing interesting",
 * which is a real result and not a pass.
 *
 * 1 = the survey could not read its input (module_registry.rs). This
 *     is deliberately NOT 0: a survey that cannot see the staged set
 *     would otherwise print a confident, empty-looking report, and an
 *     empty-looking report from an instrument that read nothing is the
 *     exact failure this directory has spent a pass removing.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CORE = process.env.SM_CORE ? path.resolve(process.env.SM_CORE) : path.join(ROOT, 'crates', 'core');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

/* ------------------------------------------------------------------ */
/* 1. The staged set, read from the registry rather than hard-coded      */
/* ------------------------------------------------------------------ */

const reg = readFile(path.join(CORE, 'src', 'module_registry.rs'));
if (reg === null) {
  console.log('staged-module-mentions');
  console.log('  UNANALYSABLE  module_registry.rs not found');
  process.exit(1);
}
const staged = [];
/* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
 * trailing \r, and a `$`-anchored pattern stops matching at end of
 * input. This gate is CRLF-safe today because every pattern it uses is
 * unanchored - a property of the patterns, not of the gate. MIN-121.2.
 */
for (const line of reg.split(/\r?\n/)) {
  const m = line.match(/^\s*([a-z_0-9]+)\s+"[a-z_0-9]+\.rs"\s+"mod-/);
  if (m) staged.push(m[1]);
}
const stagedSet = new Set(staged);

/* ------------------------------------------------------------------ */
/* 2. Walk the production regions                                       */
/* ------------------------------------------------------------------ */

function walk(dir, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const roots = [
  path.join(CORE, 'src'),
  path.join(ROOT, 'crates', 'cli', 'src'),
  path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src')
];

/*
 * Production region = everything before the first `mod tests` /
 * `#[cfg(test)]` marker. MIN-72: a detector that cannot tell a
 * production definition from a test helper reports the test helper.
 */
function productionLines(text) {
  const lines = text.split(/\r?\n/);
  const cut = lines.findIndex(l => /^[ \t]*(?:pub\s+)?mod\s+tests\s*\{/.test(l) || /^[ \t]*#\[cfg\(test\)\]/.test(l));
  return cut > 0 ? lines.slice(0, cut) : lines;
}

const files = [];
for (const r of roots) walk(r, files);

/* For each module, both match forms. */
const identRe = new Map();
const proseRe = new Map();
for (const m of staged) {
  identRe.set(m, new RegExp('\\b' + m.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b'));
  proseRe.set(m, new RegExp('\\b' + m.replace(/_/g, ' ') + '\\b'));
}

const rows = [];
for (const f of files) {
  const text = readFile(f);
  if (text === null) continue;
  const base = path.basename(f, '.rs');
  const lines = productionLines(text);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 400) continue;
    const trimmed = line.trim();
    const isComment = /^(?:\/\/|\/\/\/|\/\/!)/.test(trimmed);
    for (const m of staged) {
      if (base === m) continue;                 /* its own header */
      const hitId = identRe.get(m).test(line);
      const hitProse = proseRe.get(m).test(line);
      if (!hitId && !hitProse) continue;
      rows.push({
        module: m, file: path.relative(ROOT, f).replace(/\\/g, '/'),
        line: i + 1, ident: hitId, prose: hitProse, comment: isComment,
        text: trimmed.slice(0, 96)
      });
    }
  }
}

/* ------------------------------------------------------------------ */
/* 3. Report                                                            */
/* ------------------------------------------------------------------ */

const proseOnly = rows.filter(r => r.prose && !r.ident);
const codeMentions = rows.filter(r => !r.comment);

const byModule = new Map();
for (const r of rows) {
  if (!byModule.has(r.module)) byModule.set(r.module, []);
  byModule.get(r.module).push(r);
}

console.log('staged-module-mentions  (SURVEY - always exits 0; read the output)');
console.log('');
console.log('inputs');
console.log('  staged modules from module_registry.rs : ' + staged.length);
console.log('  .rs files scanned (3 roots, production) : ' + files.length);
console.log('  mention records                        : ' + rows.length);
console.log('');
console.log('  of those');
console.log('    in a comment                         : ' + rows.filter(r => r.comment).length);
console.log('    in CODE (not a comment)              : ' + codeMentions.length);
console.log('    matched by the WORDS form only       : ' + proseOnly.length +
  '   <- where assertive prose claims live');
console.log('');
console.log('staged modules named by another file, and where');
console.log('');
const sorted = [...byModule.keys()].sort();
for (const m of sorted) {
  const rs = byModule.get(m);
  const id = rs.filter(r => r.ident).length;
  const pr = rs.filter(r => r.prose && !r.ident).length;
  console.log('  ' + m.padEnd(24) + 'total ' + String(rs.length).padStart(3) +
    '   identifier ' + String(id).padStart(3) + '   words-only ' + String(pr).padStart(3));
}
console.log('');
console.log('WORD-ONLY mentions (the identifier is absent; the prose names it)');
console.log('  These are where a claim can be written without ever naming the');
console.log('  symbol - the shape that produced MIN-96.');
if (proseOnly.length === 0) console.log('  (none)');
for (const r of proseOnly) {
  console.log('  ' + (r.module + '  <-  ' + r.file + ':' + r.line).padEnd(72) + r.text);
}
console.log('');
console.log('CODE mentions of a staged module (a reference production cannot compile without)');
if (codeMentions.length === 0) console.log('  (none)');
for (const r of codeMentions) {
  console.log('  ' + (r.module + '  <-  ' + r.file + ':' + r.line).padEnd(72) + r.text);
}
console.log('');
console.log('reminder: a mention is not a claim. Most mentions here are');
console.log('honest statements that a module is staged and unwired - which is');
console.log('the correct thing to say. This survey exists so that a FOURTH');
console.log('instance of the MIN-96 class is findable, not to count mentions.');
console.log('');
console.log('findings: 0  (survey; this instrument asserts nothing)');

process.exit(0);