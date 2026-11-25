#!/usr/bin/env node
/* Lists the direct children of .sheet for given slides so the right block can
   be marked as the one that absorbs leftover height. */
const fs = require('fs');
const html = fs.readFileSync('C:\\SYSTEME\\MYLO\\pitch.html', 'utf8');
const parts = html.split(/<section class="slide">/).slice(1);
const arg = process.argv[2] || 'all';
const list = arg === 'all' ? parts.map((_, i) => i + 1)
  : arg.split(',').map(x => parseInt(x.trim(), 10));

const VOID = new Set(['br', 'hr', 'img', 'input', 'meta', 'link', 'source']);

for (const n of list) {
  const body = parts[n - 1].split('</section>')[0];
  const start = body.indexOf('<div class="sheet">');
  if (start < 0) { console.log(`\n=== FOLIE ${n}: kein .sheet ===`); continue; }
  const region = body.slice(start + '<div class="sheet">'.length);
  console.log(`\n=== FOLIE ${n} — direkte Kinder von .sheet ===`);

  let depth = 0, i = 0;
  while (i < region.length) {
    const lt = region.indexOf('<', i);
    if (lt < 0) break;
    const gt = region.indexOf('>', lt);
    if (gt < 0) break;
    const tag = region.slice(lt + 1, gt);
    const m = /^(\/?)([a-zA-Z0-9]+)/.exec(tag);
    if (!m) { i = gt + 1; continue; }
    const [, closing, name] = m;
    const selfClose = tag.endsWith('/') || VOID.has(name.toLowerCase());
    if (closing) { depth--; if (depth < 0) break; i = gt + 1; continue; }
    if (depth === 0) {
      const cls = (/class="([^"]*)"/.exec(tag) || [])[1] || '';
      const sty = (/style="([^"]*)"/.exec(tag) || [])[1] || '';
      console.log(`  <${name}` +
        (cls ? ` .${cls.split(' ').join('.')}` : '') +
        (sty ? `\n      style="${sty.slice(0, 150)}${sty.length > 150 ? '…' : ''}"` : '') + '>');
    }
    if (!selfClose) depth++;
    i = gt + 1;
  }
}
