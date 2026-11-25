// Does every Rust file in the workspace still parse?
//
// Why this gate exists: a line can be spliced — two versions of the
// same line interleaved — and the result is a file that no longer
// parses. The compiler then reports the *first* broken file and stops,
// so a single sweep finds one file per compile cycle. On a tree where
// a dozen files are spliced at once, that is an hour of guesswork.
//
// `rustfmt` parses the file and says nothing if it is fine, so it is
// the cheapest possible oracle: no build directory, no type
// information, no cargo lock. Two hundred files take about half a
// minute.
//
// This is a *gate*, not a repair: it names the file and the line and
// stops. It does not guess what the spliced line was meant to say.
//
// NOT the same as `rust-syntax-check.js`: that one looks for a CR
// inside a string literal (a parse error rustc would also reject).
// This one asks the parser outright.
//
// Run from anywhere:  node docs/verification/check-rust-parses.js
// Point it at another tree:  MILO_REPO_ROOT=<dir> node check-rust-parses.js

'use strict';

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');
const ROOTS = [
  path.join(ROOT, 'crates'),
  path.join(ROOT, 'apps'),
];

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules' || e.name === '.git') continue;
    // `attic` holds parked code that is explicitly NOT declared as a
    // module (see `crates/core/src/lib.rs`). It is not compiled, so a
    // parse failure there breaks no build - and rustfmt rejects one
    // construct there that rustc accepts, which would make this gate
    // report a failure that does not matter.
    if (e.name === 'attic') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

// rustfmt writes the formatted file to stdout; we only care about the
// exit code and the error it printed on stderr.
function parses(file) {
  return new Promise((resolve) => {
    execFile(
      'rustfmt',
      ['--edition', '2021', '--emit', 'stdout', '--quiet', file],
      { maxBuffer: 64 * 1024 * 1024 },
      (err, _stdout, stderr) => {
        if (!err) return resolve(null);
        const text = String(stderr || err.message || '');
        const where = /-->\s*(.+):(\d+):(\d+)/.exec(text);
        const what = /error(?:\[[^\]]*\])?:\s*(.+)/.exec(text);
        resolve({
          file,
          line: where ? Number(where[2]) : 0,
          col: where ? Number(where[3]) : 0,
          message: what ? what[1].trim() : text.trim().split('\n')[0],
        });
      },
    );
  });
}

async function main() {
  const files = [];
  for (const r of ROOTS) walk(r, files);
  files.sort();

  let pass = 0;
  const broken = [];

  // A small pool: rustfmt is a separate process per file, and this
  // machine has a memory limit.
  const LIMIT = 6;
  let index = 0;
  async function worker() {
    for (;;) {
      const i = index++;
      if (i >= files.length) return;
      const bad = await parses(files[i]);
      if (bad) broken.push(bad);
      else pass++;
    }
  }
  await Promise.all(Array.from({ length: LIMIT }, worker));

  broken.sort((a, b) => a.file.localeCompare(b.file));

  console.log(`parse check: ${files.length} Rust file(s)`);
  for (const b of broken) {
    const rel = path.relative(ROOT, b.file).replace(/\\/g, '/');
    console.log(`  FAIL ${rel}:${b.line}:${b.col}  ${b.message}`);
  }
  if (broken.length === 0) {
    console.log(`  ok   every file parses (${pass}/${files.length})`);
    console.log('');
    console.log(`${pass} passed, 0 failed`);
    process.exit(0);
  }
  console.log('');
  console.log(`${pass} passed, ${broken.length} failed`);
  process.exit(1);
}

main();
