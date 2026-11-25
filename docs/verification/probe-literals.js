'use strict';

// Diagnostic: list every string/char literal the masker sees, longest first,
// with the source context on both sides.
//
// Not a gate. `maskLiterals` in `lib/modules.js` has to be a lexer, and a
// lexer's failure mode is silent over-masking: one mis-read apostrophe blanks
// the rest of a file, and the analyzer then reports live code as dead. That is
// the exact direction this tool exists to catch, which is why it reports
// spans rather than a verdict.
//
// Run: node docs/verification/probe-literals.js crates/core/src/billing.rs

const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, '..', '..');
const { productionSectionWithNotes } = require('./lib/rustsrc.js');

const target = process.argv[2];
if (!target) {
  console.error('usage: node docs/verification/probe-literals.js <file.rs>');
  process.exit(2);
}

const raw = fs.readFileSync(path.resolve(ROOT, target), 'utf8');
const text = productionSectionWithNotes(raw).text;
const b = Buffer.from(text, 'utf8');
const n = b.length;
const isId = (c) => (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) ||
                    (c >= 0x30 && c <= 0x39) || c === 0x5f;

const spans = [];
let i = 0;
while (i < n) {
  const c = b[i];
  if (c === 0x2f && b[i + 1] === 0x2f) { while (i < n && b[i] !== 0x0a) i++; continue; }
  if (c === 0x2f && b[i + 1] === 0x2a) {
    let d = 0;
    while (i < n) {
      if (b[i] === 0x2f && b[i + 1] === 0x2a) { d++; i += 2; }
      else if (b[i] === 0x2a && b[i + 1] === 0x2f) { d--; i += 2; if (!d) break; }
      else i++;
    }
    continue;
  }
  if (c === 0x72 && (i === 0 || !isId(b[i - 1]))) {
    let j = i + 1;
    let h = 0;
    while (b[j] === 0x23) { h++; j++; }
    if (b[j] === 0x22) {
      j++;
      let end = -1;
      for (let k = j; k < n; k++) {
        if (b[k] !== 0x22) continue;
        let hh = 0;
        while (hh < h && b[k + 1 + hh] === 0x23) hh++;
        if (hh === h) { end = k + 1 + h; break; }
      }
      if (end < 0) end = n;
      spans.push([i, end, 'raw']);
      i = end;
      continue;
    }
  }
  if (c === 0x62 && b[i + 1] === 0x22) i++;
  if (c !== 0x22 && c !== 0x27) { i++; continue; }
  const q = c;
  let end = -1;
  if (q === 0x22) {
    let j = i + 1;
    while (j < n) {
      if (b[j] === 0x5c) { j += 2; continue; }
      if (b[j] === 0x22) { j++; end = j; break; }
      if (b[j] === 0x0a || b[j] === 0x0d) break;
      j++;
    }
  } else {
    if (i > 0 && isId(b[i - 1])) { i++; continue; }
    const n1 = b[i + 1];
    if (n1 === 0x5c) {
      let j = i + 2;
      while (j < n && b[j] !== 0x27 && b[j] !== 0x0a && b[j] !== 0x0d) j++;
      if (b[j] === 0x27) end = j + 1;
    } else if (n1 === 0x27) {
      end = i + 2;
    } else if (n1 === 0x75 && b[i + 2] === 0x7b) {
      const c2 = b.indexOf(0x7d, i + 3);
      if (c2 > 0 && b[c2 + 1] === 0x27) end = c2 + 2;
    } else {
      let len = 1;
      const f = b[i + 1];
      if (f >= 0xf0) len = 4;
      else if (f >= 0xe0) len = 3;
      else if (f >= 0xc0) len = 2;
      if (b[i + 1 + len] === 0x27) end = i + 2 + len;
    }
    if (end < 0) { i++; continue; }
  }
  if (end < 0) end = n;
  spans.push([i, end, q === 0x22 ? 'str' : 'chr']);
  i = end;
}

spans.sort((a, b2) => (b2[1] - b2[0]) - (a[1] - a[0]));
console.log(`${target}: ${text.length} bytes, ${spans.length} literal(s)`);
for (const [a, z, kind] of spans.slice(0, 8)) {
  const line = text.slice(0, a).split('\n').length;
  console.log(`  ${kind} ${a}..${z} (${z - a} bytes) line ${line}`);
  console.log(`    open : ${JSON.stringify(text.slice(a, Math.min(z, a + 110)))}`);
  console.log(`    close: ${JSON.stringify(text.slice(Math.max(a, z - 50), z))}`);
}
process.exit(0);