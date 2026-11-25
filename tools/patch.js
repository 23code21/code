#!/usr/bin/env node
/* Offset-safe slide patcher.
   Recomputes section offsets before EVERY edit, because each edit shifts the
   byte positions of all later sections. Editing several slides from one stale
   offset table silently corrupts the wrong slides. */
const fs = require('fs');
const FILE = 'C:\\SYSTEME\\MYLO\\pitch.html';

function bounds(h) {
  const OPEN = '<section class="slide">';
  const st = [];
  let i = -1;
  while ((i = h.indexOf(OPEN, i + 1)) >= 0) st.push(i);
  return st;
}

/** fn(body) -> newBody, applied to the 1-based slide number, offsets recomputed. */
function patch(n, fn) {
  const h = fs.readFileSync(FILE, 'utf8');
  const st = bounds(h);
  if (n < 1 || n > st.length) throw new Error(`Folie ${n} existiert nicht (1..${st.length})`);
  const s = st[n - 1];
  const e = h.indexOf('</section>', s);
  const body = h.slice(s, e);
  const next = fn(body);
  if (next === body) return { changed: false, hits: 0 };
  fs.writeFileSync(FILE, h.slice(0, s) + next + h.slice(e), 'utf8');
  return { changed: true, hits: next.length - body.length };
}

module.exports = { patch, bounds };

if (require.main === module) {
  const [n, find, repl] = process.argv.slice(2);
  if (!n) { console.log('usage: node tools/patch.js <slideNr> <needle> <replacement>'); process.exit(1); }
  const needle = find.replace(/\\n/g, '\n');
  const replacement = repl.replace(/\\n/g, '\n');
  const r = patch(parseInt(n, 10), b => b.split(needle).join(replacement));
  console.log(`Folie ${n}: ${r.changed ? 'geaendert' : 'UNVERAENDERT (needle nicht gefunden)'} (${r.hits} bytes)`);
}
