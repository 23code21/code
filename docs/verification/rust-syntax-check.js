// CR (U+000D) inside a plain Rust string literal is a PARSE ERROR.
//
// Corrected version of a check whose premise was wrong. The first version
// flagged a RAW NEWLINE inside "..." and reported 76 "parse errors" across
// ten files; all 76 were false. The Rust Reference is explicit:
//
//   STRING_LITERAL → " ( ~[" \ CR] | QUOTE_ESCAPE | ASCII_ESCAPE
//                      | UNICODE_ESCAPE | STRING_CONTINUE )* "
//   "Line-breaks, represented by U+000A (LF), are allowed in string
//    literals. The character U+000D (CR) may not appear in a string
//    literal."
//
// crates/core/src/trajectory.rs, cli.rs, db.rs, edit.rs and router.rs hold
// multi-line SQL and help text written exactly that way, and target/
// contains a libmilo_core rlib newer than all of them.
//
// Run: node docs/verification/rust-syntax-check.js

const fs = require('fs');
const path = require('path');

const { crInPlainString } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

function rustFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const roots = [
  path.join(ROOT, 'crates'),
  path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src'),
].filter((d) => fs.existsSync(d));

const hits = [];
let scanned = 0;
let crlfFiles = 0;
for (const r of roots) {
  for (const f of rustFiles(r)) {
    scanned++;
    const src = fs.readFileSync(f, 'utf8');
    if (src.indexOf('\r') >= 0) crlfFiles++;
    for (const a of crInPlainString(src)) {
      hits.push({ file: path.relative(ROOT, f).replace(/\\/g, '/'), ...a });
    }
  }
}

console.log(JSON.stringify({
  check: 'rust:no-cr-in-plain-string-literal',
  ok: hits.length === 0,
  filesScanned: scanned,
  filesContainingAnyCR: crlfFiles,
  hits: hits.length,
}));
for (const h of hits) console.log(`  ${h.file}:${h.line}  ${h.text}`);

if (hits.length) {
  console.log('\nA CR (U+000D) inside a "..." literal is a Rust parse error.');
  console.log('A bare LF is fine. Use LF line endings.');
}

process.exit(hits.length === 0 ? 0 : 1);