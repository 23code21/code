'use strict';
// Do the documents still describe the code?
//
// A contract document that names a function which is not there is not a
// contract. This was found the hard way: `docs/MILO_STUDIOS.md` promised
// that "a plan trimmed to fit the budget says so", and the engine does
// not trim - it REFUSES, which is the stronger behaviour, but the
// document described one and the code did the other. A reader (or an
// agent) building on that sentence would have built the wrong thing.
//
// The check: when a document names `module::item`, and `module` is a
// module of this tree, then `item` must exist in it. Claims whose first
// segment is not a module here - `std::u64`, `libc::c_char`, a method
// on a type - are not module claims and are left alone.
//
// Run: node docs/verification/check-doc-code-claims.js
const fs = require('fs');
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const DOCS = path.join(REPO, 'docs');

// The documents that state the product's guarantees. These are the ones
// that must not drift away from the code.
const COVERED = [
  'MILO_STUDIOS.md',
  'VIDEO_STUDIO.md',
  'CREDIT_METERING.md',
];

// Every Rust source, indexed three ways: by its top-level module, by
// its file stem, and by `parent::stem`. A claim may name any of them.
const SRC = path.join(REPO, 'crates/core/src');
const blobs = new Map();
(function walk(dir, parent) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { walk(p, parent); continue; }
    if (!e.name.endsWith('.rs')) continue;
    const rel = path.relative(SRC, p).replace(/\\/g, '/');
    const stem = rel.replace(/\.rs$/, '').split('/').pop();
    const top = rel.split('/')[0].replace(/\.rs$/, '');
    const text = fs.readFileSync(p, 'utf8');
    for (const key of new Set([top, stem, parent ? parent + '::' + stem : stem])) {
      blobs.set(key, (blobs.get(key) || '') + '\n' + text);
    }
  }
})(SRC, null);

// The desktop crate, under the name a claim would use for it.
{
  const p = path.join(REPO, 'apps/desktop/src-tauri/src');
  let blob = '';
  if (fs.existsSync(p)) {
    for (const f of fs.readdirSync(p)) {
      if (f.endsWith('.rs')) blob += '\n' + fs.readFileSync(path.join(p, f), 'utf8');
    }
  }
  blobs.set('studio', blob);
  blobs.set('milo_core', (blobs.get('milo_core') || '') + blob);
}

// The core crate itself: `milo_core::milo_studio` and friends.
{
  let all = '';
  for (const [, v] of blobs) all += v;
  blobs.set('milo_core', all + '\n' + (blobs.get('milo_core') || ''));
}

// The whole `a::b::c` is the claim. The first segment is only the
// module, and the LAST is the item - anything in between is a path
// through the module, which the blob already contains.
const CLAIM = /`([a-z_][a-z0-9_]*(?:::[a-z_][a-z0-9_]*)+)`/gi;

let bad = 0;
let checked = 0;
const report = [];

for (const name of COVERED) {
  const file = path.join(DOCS, name);
  if (!fs.existsSync(file)) continue;
  fs.readFileSync(file, 'utf8').split(/\r?\n/).forEach((line, i) => {
    let m;
    CLAIM.lastIndex = 0;
    while ((m = CLAIM.exec(line))) {
      const parts = m[1].split('::');
      const mod = parts[0];
      const item = parts[parts.length - 1];
      const blob = blobs.get(mod);
      // Not a module of this tree: not a claim this gate can judge.
      if (!blob) continue;
      checked++;
      const re = new RegExp(
        '\\b(fn|struct|enum|trait|const|static|type|mod)\\s+' + item + '\\b');
      if (!re.test(blob)) {
        report.push(name + ':' + (i + 1) + '  ' + m[1] + '  ->  ' + item + ' does not exist in ' + mod);
        bad++;
      }
    }
  });
}

if (report.length) {
  console.log('A document names code that is not there:');
  for (const r of report) console.log('  ' + r);
  console.log('');
  console.log('A contract that names a function which does not exist is not a contract.');
  console.log('Either the code moved, or the document is describing a promise nobody kept.');
  process.exit(1);
}
console.log('every `module::item` the documents name exists (' + checked + ' claims checked)');
