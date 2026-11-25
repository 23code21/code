#!/usr/bin/env node
/*
 * relpath-shape-survey (18.10.2026) - how many ways does this crate
 * normalize a relative path, and do they agree?
 *
 * SURVEY, never a verdict: the exit code is 0 by convention, read the
 * output. This one exists because the same question has three different
 * answers in the tree today and nobody can see that from inside a single
 * file:
 *
 *   agent.rs            normalize_rel      `..` REFUSES   -> Option<String>
 *   task_graph.rs       normalize_rel      `..` REFUSES   -> Option<String>
 *   test_graph.rs       normalize_rel      `..` COLLAPSES  -> String
 *   execution_ticket.rs normalize_rel_path `..` irrelevant (refuses absolute first)
 *
 * `tools::safe_join` is the workspace-boundary rule and is deliberately
 * not listed: it does not normalize, it *refuses*, and its signature is
 * `(root, rel)`.
 *
 * Why a survey and not a gate: a gate here would have to pick one of
 * the three shapes as correct, and that is an architecture decision,
 * not a fact a checker can read off the source. The honest instrument
 * is the inventory; the decision stays with whoever owns the boundary.
 * (Same reasoning as `unwired-modules.js` and `reachability-check.js`.)
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] ? path.resolve(process.argv[2]) : path.resolve(__dirname, '..', '..');

function walk(dir, out) {
  out = out || [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out; // a root that is not there is not a finding
  }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const NAME = /(?:pub(?:\([^)]*\))?\s+)?fn\s+([a-z_0-9]*normalize[a-z_0-9]*)/g;

// A name alone is not enough. The first version of this survey matched
// 101 functions, most of them `normalize_collapses_whitespace` in
// `voice.rs` and friends - the word "normalize" is everywhere. So the
// BODY has to show path work: a separator split/replace, or a literal
// `..`, or an absolute-path test. That is what makes this an inventory
// of PATH normalizers instead of a list of every function that tidies
// something.
const PATH_EVIDENCE = /split\(['"\\\/]|replace\(\s*['"]\\|\.\.['"]|starts_with\(\s*['"][\/\\]/;

const rows = [];
for (const f of walk(path.join(ROOT, 'crates')).concat(walk(path.join(ROOT, 'apps')))) {
  const src = fs.readFileSync(f, 'utf8');
  if (src.length < 100) continue;
  const rel = path.relative(ROOT, f).split(path.sep).join('/');
  const lines = src.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (/^\s*(\/\/|\*)/.test(line)) return;
    NAME.lastIndex = 0;
    const m = NAME.exec(line);
    if (!m) return;
    // A test that merely mentions a normalizer is not a normalizer.
    if (/^(normalize|normalized)_[a-z]/.test(m[1]) && !/rel/.test(m[1])) return;
    // ...and neither is the test that CHECKS one. `#[test]` /
    // `#[tokio::test]` sits directly above, so the window is short.
    // Without this the first tight version still listed
    // `invariants.rs:3287 safe_join_still_normalizes_dot_components` -
    // a test, counted as an implementation.
    const above = lines.slice(Math.max(0, i - 3), i).join('\n');
    if (/#\[(tokio::)?test\]/.test(above)) return;

    const body = lines.slice(i, i + 30).join('\n');
    if (!PATH_EVIDENCE.test(body)) return;

    let dots = 'n/a';
    if (/\.\.[\s\S]{0,60}(return None|return Err)/.test(body)) dots = 'REFUSES';
    else if (/\.\.[\s\S]{0,60}(pop\(|remove\(|last\(\))/s.test(body)) dots = 'COLLAPSES';
    else if (/\.\.[\s\S]{0,20}['"]/.test(body)) dots = 'mentions .. (not classified)';

    const ret = (line.match(/->\s*([^,{]+)/) || [, '?'])[1].trim();
    rows.push({ file: rel, line: i + 1, name: m[1], dots, ret });
  });
}

const behaviours = [...new Set(rows.map((r) => r.dots))].sort();
console.log('relpath-shape-survey  (survey; the exit code is not a verdict)');
console.log('root : ' + ROOT);
console.log('');
for (const r of rows.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)) {
  console.log(`  ${r.file}:${r.line}  ${r.name}  -> ${r.ret}`);
  console.log(`      ".." ${r.dots}`);
}
console.log('');
console.log(`normalizer-shaped functions: ${rows.length}`);
console.log(`distinct ".." behaviours : ${behaviours.length}  (${behaviours.join(', ')})`);
console.log('');
console.log(
  behaviours.length > 1
    ? 'MORE THAN ONE BEHAVIOUR. That is the finding: the same word means two\n' +
      '  different things in the same crate. Whether they must agree is an\n' +
      '  architecture call, not something this file can decide.'
    : 'one behaviour only - nothing to reconcile.'
);
console.log(JSON.stringify({ summary: true, functions: rows.length, behaviours: behaviours.length }));
process.exit(0);