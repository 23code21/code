#!/usr/bin/env node
/*
 * link-rule-check (18.10.2026) - ONE place decides whether a path
 * component is a link-like indirection.
 *
 * The defect it prevents is a drift class, not a single bug. Before
 * this pass the core crate carried **29 private copies** of the same
 * test (`FileType::is_symlink()`) across 14 modules; they were
 * consolidated into `checkpoint::is_link_like`, and the duplication
 * was the real cost: a rule that lives in 29 places is a rule that
 * will be "fixed" in one of them. So the consolidation needs a gate,
 * or the 30th copy appears the next week and nobody notices.
 *
 * What counts as the canonical predicate: the two `#[cfg]` arms of
 * `is_link_like` in `crates/core/src/checkpoint.rs`. Everything else
 * in the workspace that asks the same question directly is a finding.
 *
 * Deliberately narrow. It does NOT ask whether links are handled
 * correctly (that is what the escape suite and the tools tests are
 * for), and it does not flag `entry.file_type().map(...)` shape calls
 * whose type the scanner cannot see - those are reported separately as
 * `unclassified`, never as findings, because a check that guesses
 * produces false alarms and false alarms are how gates get ignored.
 *
 * Two classes are deliberately NOT failures, and both are listed so a
 * reader can judge them:
 *   * the two `is_link_like` arms themselves - the `not(windows)` arm
 *     IS `is_symlink()`, that is the whole point of it;
 *   * occurrences inside `#[cfg(test)]` modules - those are premises
 *     that pin what the predicate means ("on Windows a junction DOES
 *     report is_symlink()"). A production guard cannot live there.
 *
 * The test/production split uses the same brace-stack-with-window idea
 * as `reach-classifier.js` rather than importing it: that file is a
 * survey that deliberately has no verdict and no exports, and this one
 * must have a verdict. Each gate in this directory is standalone by
 * convention; the mechanism is duplicated deliberately, the question
 * is not.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(__dirname, '..', '..');
const CANONICAL_FILE = path.join('crates', 'core', 'src', 'checkpoint.rs');

// A verifier needs three answers, not two. `0` = clean, `1` = the rule
// was broken, `2` = I could not look. Collapsing the third into the
// first is how a gate ends up green on a tree nobody read; collapsing it
// into the second is how a half-saved file reads as a defect.
//
// Registered FIRST, before anything is read: a synchronous throw from
// the top level reaches `uncaughtException` only if the handler is
// already in place, and the reads happen at module scope.
process.on('uncaughtException', (e) => {
  if (e && e.couldNotLook) {
    console.log(JSON.stringify({ check: 'link:one-predicate-decides', ok: false, verdict: 'could-not-look', detail: e.message }));
    process.exit(2);
  }
  console.log(JSON.stringify({ check: 'link:one-predicate-decides', ok: false, verdict: 'error', detail: String(e && e.stack ? e.stack.split('\n')[0] : e) }));
  process.exit(2);
});

function walk(dir, out, missing) {
  out = out || [];
  missing = missing || [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    // A root that is not there is reported, not fatal: a fixture tree
    // (the selftest) legitimately has only the root it needs, and a
    // checker that crashes on a missing directory cannot tell "nothing
    // to find" from "I could not look".
    missing.push(path.relative(ROOT, dir).split(path.sep).join('/') || dir);
    return out;
  }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out, missing);
    else if (/\.(rs|ts|js)$/.test(e.name)) out.push(p);
  }
  return out;
}

function readIfBig(p) {
  const s = fs.readFileSync(p, 'utf8');
  // Refuse rather than report "clean" on a source that reads empty. This
  // is not theoretical: on 18.10. this gate caught `module_registry.rs`
  // at 0 bytes while the parallel session was mid-write, and the
  // correct answer then was neither green nor red but "I could not
  // look" - which is why this is a distinct exit code and a one-line
  // message rather than a stack trace.
  if (s.length < 50) {
    const e = new Error(
      'FATAL: ' + path.relative(ROOT, p).split(path.sep).join('/') +
      ' read as ' + s.length + ' bytes - refusing to report a verdict'
    );
    e.couldNotLook = true;
    throw e;
  }
  return s;
}

const missingRoots = [];
const files = walk(path.join(ROOT, 'crates'), undefined, missingRoots)
  .concat(walk(path.join(ROOT, 'apps'), undefined, missingRoots))
  .filter((p) => !p.endsWith('target' + path.sep + 'debug'));

// ---- 1. locate the canonical arms, so the gate can go stale loudly --
const canonicalSrc = readIfBig(path.join(ROOT, CANONICAL_FILE));
const canonicalArms = (canonicalSrc.match(/pub fn is_link_like\s*\(/g) || []).length;
const findings = [];
const unclassified = [];

if (canonicalArms !== 2) {
  findings.push({
    rule: 'canonical-predicate-present',
    detail:
      'expected two #[cfg] arms of `pub fn is_link_like` in ' +
      CANONICAL_FILE + ', found ' + canonicalArms +
      ' - the gate is pointing at something that no longer exists',
  });
}

// ---- 2. a small cfg(test)-mod classifier ------------------------------
// Brace stack; an item counts as a test item when an attribute above
// it says so. The window is 8 lines, matching reach-classifier.js.
function testMask(lines) {
  const mask = new Array(lines.length).fill(false);
  const stack = [];
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    while (stack.length && stack[stack.length - 1].depth > depth) stack.pop();
    const inTest = stack.some((e) => e.isTest);
    mask[i] = inTest;
    const opens = (lines[i].match(/\{/g) || []).length;
    const closes = (lines[i].match(/\}/g) || []).length;
    if (opens) {
      const window = lines.slice(Math.max(0, i - 8), i + 1).join('\n');
      const isTest =
        /#\[cfg\(test\)\]/.test(window) ||
        /#\[(tokio::)?test\]/.test(window) ||
        inTest;
      for (let k = 0; k < opens; k++) stack.push({ depth: depth + k, isTest });
    }
    depth += opens - closes;
    if (depth < 0) depth = 0;
  }
  return mask;
}

// The canonical file's own arm: find the line index of each
// `pub fn is_link_like` and treat the next 3 lines as canonical.
const canonicalIndexes = [];
canonicalSrc.split(/\r?\n/).forEach((l, i) => {
  if (/pub fn is_link_like\s*\(/.test(l)) canonicalIndexes.push(i);
});
const canonicalLines = canonicalSrc.split(/\r?\n/);
const isCanonicalLine = (i) => canonicalIndexes.some((k) => i >= k && i <= k + 3);

// ---- 3. every direct ask ---------------------------------------------
// Two shapes, and the difference matters:
//   * `symlink_metadata(..)` -> Metadata -> the canonical predicate's
//     exact input. A second copy of THAT is the drift to prevent.
//   * `entry.file_type()` on a directory-entry type -> FileType. NOT the
//     same shape: `is_link_like` takes `&Metadata`, and the only way to
//     get one there is `entry.metadata()`, which FOLLOWS the link - the
//     exact thing those guards exist to avoid calling. So those sites
//     cannot be consolidated onto the canonical predicate without a new
//     FileType-taking API, and counting them as copies would be a false
//     positive of this gate. Listed, never failed.
const DIRECT = [{ re: /\.file_type\(\)\.is_symlink\(\)/g, why: 'FileType::is_symlink()' }];
const FILTYPE_SHAPED = /\.file_type\(\)\s*\.\s*map\([^)]*is_symlink\(\)/g;

for (const f of files) {
  const rel = path.relative(ROOT, f).split(path.sep).join('/');
  const src = readIfBig(f);
  const lines = src.split(/\r?\n/);
  const inTest = testMask(lines);
  const isCanonicalFile = rel === CANONICAL_FILE.split(path.sep).join('/');

  lines.forEach((line, i) => {
    if (/^\s*(\/\/|\*|\/\*)/.test(line)) return;

    FILTYPE_SHAPED.lastIndex = 0;
    if (FILTYPE_SHAPED.test(line)) {
      unclassified.push({
        rule: 'filetype-shape',
        file: rel,
        line: i + 1,
        why: 'a directory-entry FileType, not the canonical &Metadata input - consolidating needs a FileType API',
        text: line.trim(),
      });
    }

    for (const d of DIRECT) {
      d.re.lastIndex = 0;
      if (!d.re.test(line)) continue;
      if (isCanonicalFile && isCanonicalLine(i)) {
        // The not(windows) arm IS `is_symlink()`. That is the rule,
        // not a copy of it.
        continue;
      }
      const entry = { rule: 'private-link-rule', file: rel, line: i + 1, why: d.why, text: line.trim() };
      if (inTest[i]) {
        entry.kind = 'test-premise';
        unclassified.push(entry);
      } else {
        findings.push(entry);
      }
    }
  });
}

// A verifier needs three answers, not two. `0` = clean, `1` = the rule
// was broken, `2` = I could not look - handled at the top of this file,
// before the first read.

console.log(JSON.stringify({
  check: 'link:one-predicate-decides',
  filesScanned: files.length,
  canonicalArms,
  rootsNotPresent: missingRoots,
  findings: findings.length,
}));
for (const f of findings) {
  console.log(`  FINDING ${f.rule} ${f.file}:${f.line} - ${f.why}`);
  console.log(`      ${f.text}`);
}
for (const u of unclassified) {
  console.log(`  listed ${u.rule} ${u.file}:${u.line} - ${u.why}`);
  console.log(`      ${u.text}`);
}
console.log(`  reported-not-counted: ${unclassified.length} (not failures; see the lines above)`);
console.log(JSON.stringify({ summary: true, failures: findings.length }));
process.exit(findings.length === 0 ? 0 : 1);