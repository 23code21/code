#!/usr/bin/env node
/* Shows the lowest elements of a slide, so an overflow can be attributed to the
   block that actually causes it instead of guessed at. */
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = 'C:\\SYSTEME\\MYLO';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const OUT = path.join(os.tmpdir(), 'opencode', 'shots');
fs.mkdirSync(OUT, { recursive: true });

const n = parseInt(process.argv[2] || '18', 10);
const html = fs.readFileSync(path.join(ROOT, 'pitch.html'), 'utf8');
const css = (html.match(/<style>[\s\S]*?<\/style>/g) || []).map(s => s.replace(/<\/?style>/g, '')).join('\n');
const body = html.split(/<section class="slide">/)[n].split('</section>')[0];

const probe = `
<script>
window.addEventListener('load', () => {
 try {
  const sheet = document.querySelector('.sheet');
  const out = [];
  sheet.querySelectorAll('*').forEach(el => {
   if (getComputedStyle(el).position === 'absolute') return;
   const r = el.getBoundingClientRect();
   if (r.height === 0) return;
   let own = '';
   for (const nd of el.childNodes) if (nd.nodeType === 3) own += nd.nodeValue;
   const cn = (typeof el.className === 'string') ? el.className
     : (el.className && typeof el.className.baseVal === 'string') ? el.className.baseVal : '';
   out.push([Math.round(r.bottom), Math.round(r.top), Math.round(r.height),
             (el.tagName + (cn ? '.' + String(cn).trim().split(/\\s+/).join('.') : '')).slice(0, 44),
             own.trim().slice(0, 34)]);
  });
  out.sort((a, b) => b[0] - a[0]);
  document.title = 'R|' + out.slice(0, 14).map(r => r.join('~')).join('||');
 } catch (e) { document.title = 'ERR|' + e.message; }
});
</script>`;
const doc = '<!doctype html><html lang="de"><head><meta charset="utf-8"><style>' + css +
  '</style></head><body><section class="slide">' + body + '</section>' + probe + '</body></html>';
const f = path.join(OUT, `diag${String(n).padStart(2, '0')}.html`);
fs.writeFileSync(f, doc
  .replace(/src="milo\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/milo.png"')
  .replace(/src="mira\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/mira.png"')
  .replace(/url\("fonts\//g, 'url("file:///' + ROOT.replace(/\\/g, '/') + '/fonts/'));
let out = '';
try {
  out = execFileSync(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run',
    '--user-data-dir=' + path.join(OUT, 'prof-d' + n), '--virtual-time-budget=6000',
    '--window-size=1920,1080', '--dump-dom', f],
    { stdio: ['ignore', 'pipe', 'ignore'], timeout: 120000, maxBuffer: 64 * 1024 * 1024 }).toString();
} catch (e) { console.log('RENDERFEHLER'); process.exit(1); }
const m = out.match(/<title>([^<]*)<\/title>/);
if (!m) { console.log('kein Titel'); process.exit(1); }
if (m[1].startsWith('ERR|')) { console.log(m[1]); process.exit(1); }
console.log(`Folie ${n} — unterste Elemente (Sicherheitsgrenze 1008, Folienhoehe 1080)\n`);
console.log('  bottom   top  hoehe  Element                                   Text');
console.log('  ------  ----  -----  ----------------------------------------  ------------------');
for (const row of m[1].slice(2).split('||')) {
  const [b, t, h, el, txt] = row.split('~');
  const flag = +b > 1008 ? '  <-- UEBERLAUF' : '';
  console.log(`  ${String(b).padStart(6)}  ${String(t).padStart(4)}  ${String(h).padStart(5)}  ${el.padEnd(40)}  ${txt}${flag}`);
}
