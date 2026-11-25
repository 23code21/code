#!/usr/bin/env node
// Does any Rust file in the workspace carry the SHAPE of a spliced line?
//
// WHY THIS GATE EXISTS
// -------------------
// A line can be spliced — two versions of the same line interleaved — and
// the result is a file that no longer parses. `check-rust-parses.js`
// finds those with `rustfmt` and stops at the first broken file of a
// compile cycle.
//
// It cannot find the splices that still PARSE. Those are the expensive
// ones, because nothing complains until the compiler reaches them:
//
//   * a lost binding (`let started = ..` is gone, the value is used two
//     lines further down) is a name-resolution error, not a parse error;
//   * a duplicated block (an array literal or an enum that stands in the
//     file twice) is a definition error;
//   * a lost initializer (`let mut argv: Vec<String> = vec![..];`) is a
//     type error;
//   * a moved struct head is an item that sits in the wrong place.
//
// The catalogue of the eight shapes that were really observed is in
// `docs/SPLICE_REPAIRS_2026-10-21.md`. The analysis lives in
// `docs/verification/lib/splice.js`; this file is the gate around it.
//
// WHAT IT DOES NOT DO
// -------------------
// It does not REPAIR. The trees are fixed by people, and a tool that
// rewrites a spliced line has to guess WHICH of the two versions was
// meant. A wrong guess produces code that compiles and behaves
// differently — worse than no guess. So every finding names the KIND of
// the defect, the LINE, the evidence (the text of the line) and what a
// human has to do about it.
//
// It is also not a second `check-rust-parses.js`: this gate is static, it
// needs no Rust toolchain, and it reports the ones that parse.
//
// Run from anywhere:  node docs/verification/check-splice-shape.js
// Point it at another tree:  MILO_REPO_ROOT=<dir> node check-splice-shape.js
//
// Exit: 0 when no file carries the shape of a splice, 1 otherwise.

'use strict';

const path = require('path');

const { scanTree, CLASSES } = require('./lib/splice.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

// The order the classes are printed in. The order of the catalogue, not
// the order of the findings: a reader wants to see the same classes in the
// same order every time.
const CLASS_ORDER = new Map(CLASSES.map((c, i) => [c.id, i]));

function main() {
  const result = scanTree(ROOT);

  const byFile = new Map();
  for (const f of result.findings) {
    if (!byFile.has(f.file)) byFile.set(f.file, []);
    byFile.get(f.file).push(f);
  }

  const files = [...byFile.keys()].sort();

  console.log(`splice-shape check: ${result.files.length} Rust file(s)`);

  const counts = new Map();
  for (const f of result.findings) counts.set(f.classId, (counts.get(f.classId) || 0) + 1);

  if (result.findings.length === 0) {
    console.log('  ok   no file carries the shape of a splice');
    console.log('');
    console.log('0 findings, 0 failed');
    process.exit(0);
  }

  for (const file of files) {
    const list = byFile.get(file).slice().sort((a, b) =>
      (a.line - b.line) || (CLASS_ORDER.get(a.classId) - CLASS_ORDER.get(b.classId)));
    console.log('');
    console.log(`  ${file}`);
    for (const f of list) {
      console.log(`    ${f.classId}  line ${f.line}  ${f.classLabel}`);
      console.log(`         | ${String(f.evidence).trim()}`);
      console.log(`         ${f.detail}`);
      console.log(`         FIX: ${f.repair}`);
    }
  }

  console.log('');
  console.log('  class summary');
  for (const c of CLASSES) {
    const n = counts.get(c.id) || 0;
    if (n === 0) continue;
    console.log(`    ${c.id}  ${String(n).padStart(4)}  ${c.label}`);
  }
  console.log('');
  console.log(`${result.findings.length} finding(s) in ${files.length} file(s)`);
  process.exit(1);
}

main();
