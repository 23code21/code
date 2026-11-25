#!/usr/bin/env node
/* Vertical balance audit.
   Reports the dead space between the lowest content element and the footer.
   A large gap reads as an unfinished slide; the fix is either more content
   or a taller content block, not arbitrary padding. */
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = 'C:\\SYSTEME\\MYLO';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const OUT = path.join(os.tmpdir(), 'opencode', 'shots');
fs.mkdirSync(OUT, { recursive: true });

const html = fs.readFileSync(path.join(ROOT, 'pitch.html'), 'utf8');
const css = (html.match(/<style>[\s\S]*?<\/style>/g) || [])
  .map(s => s.replace(/<\/?style>/g, '')).join('\n');
const sections = html.split(/<section class="slide">/).slice(1);
// optional: "all" (default) or a comma list like 2,3,4
const arg = process.argv[2] || 'all';
const wanted = arg === 'all' ? sections.map((_, i) => i)
  : arg.split(',').map(x => parseInt(x.trim(), 10) - 1).filter(i => i >= 0 && i < sections.length);

const SKIP = ['wash', 'grid', 'edge', 'retic', 'foot', 'kicker', 'logo'];
const SKIPLIST = JSON.stringify(SKIP);

const rows = [];
for (let i = 0; i < sections.length; i++) {
  if (wanted.indexOf(i) < 0) continue;
  const n = i + 1;
  const body = sections[i].split('</section>')[0];
  const probe = `
<script>
var SKIPLIST = ${SKIPLIST};
window.addEventListener('load', () => {
 try {
  const sheet = document.querySelector('.sheet');
  const s = document.querySelector('.slide');
  const foot = s.querySelector('.foot');
  const kick = sheet ? sheet.querySelector('.kicker') : null;
  const footTop = foot ? foot.getBoundingClientRect().top : 1080;
  const kTop = kick ? kick.getBoundingClientRect().top : footTop;
  const kBot = kick ? kick.getBoundingClientRect().bottom : footTop;
  let textBot = 0, boxBot = 0, who = '';
  if (sheet) {
    sheet.querySelectorAll('*').forEach(el => {
     const cn = (typeof el.className === 'string') ? el.className :
                (el.className && typeof el.className.baseVal === 'string') ? el.className.baseVal : '';
     const names = String(cn).split(' ');
     if (names.some(c => SKIPLIST.indexOf(c) >= 0)) return;
     if (el.tagName === 'IMG' && el.closest('.logo')) return;
     if (getComputedStyle(el).position === 'absolute') return;
     const r = el.getBoundingClientRect();
     if (r.height === 0 || r.width === 0) return;
     if (r.bottom <= kTop - 1 && r.bottom > boxBot) boxBot = r.bottom;
     let own = '';
     for (const n of el.childNodes) if (n.nodeType === 3) own += n.nodeValue;
     if (own.trim().length === 0) return;
     if (el.tagName === 'text') return;
     if (r.bottom > kTop - 1) return;
     if (r.bottom > textBot) { textBot = r.bottom; who = names[0] || el.tagName; }
    });
  }
  // voidBox: the container also stops early -> a real hole in the composition.
  // voidText alone is not a defect when the container (a bordered card, a panel)
  // fills the frame and the text is deliberately top-aligned inside it.
  document.title = 'V|' + (kTop - textBot).toFixed(0) + '|' + (kTop - boxBot).toFixed(0) + '|' +
                   textBot.toFixed(0) + '|' + kTop.toFixed(0) + '|' + who + '|' + (kBot - footTop).toFixed(0);
 } catch (err) {
  document.title = 'ERR|' + (err && err.message ? err.message : String(err));
 }
});
</script>`;
  const doc = '<!doctype html><html lang="de"><head><meta charset="utf-8"><style>' + css +
    '</style></head><body><section class="slide">' + body + '</section>' + probe + '</body></html>';
  const f = path.join(OUT, `bal${String(n).padStart(2, '0')}.html`);
  const src = doc
    .replace(/src="milo\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/milo.png"')
    .replace(/src="mira\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/mira.png"')
    .replace(/url\("fonts\//g, 'url("file:///' + ROOT.replace(/\\/g, '/') + '/fonts/');
  fs.writeFileSync(f, src);
  let out = '';
  try {
    out = execFileSync(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run',
      '--user-data-dir=' + path.join(OUT, 'prof-b' + String(n)),
      '--virtual-time-budget=6000',
      '--window-size=1920,1080', '--dump-dom', f],
      { stdio: ['ignore', 'pipe', 'ignore'], timeout: 120000, maxBuffer: 64 * 1024 * 1024 }).toString();
  } catch (e) { rows.push({ n, gap: -1 }); continue; }
  const m = out.match(/<title>([^<]*)<\/title>/);
  if (!m) { rows.push({ n, gap: -1 }); continue; }
  const [, gap, gapBox, bottom, kTop, who, collide] = m[1].split('|');
  rows.push({ n, gap: +gap, gapBox: +gapBox, bottom: +bottom, kTop: +kTop, who, collide: +collide });
}

console.log('slide | Void im Text | Void im Container | Text endet | Kicker ab | unterstes Element');
console.log('------+--------------+-------------------+------------+-----------+------------------');
for (const r of rows) {
  if (r.gap < 0) { console.log(`  ${String(r.n).padStart(2)}   | RENDERFEHLER`); continue; }
  // a real defect needs BOTH the text and the container to stop early
  const flag = (r.gapBox > 70) ? '  <-- ECHTES LOCH' : r.gapBox > 40 ? '  <- Container' : '';
  console.log(
    `  ${String(r.n).padStart(2)}   | ${String(r.gap).padStart(12)} | ${String(r.gapBox).padStart(17)} | ` +
    `${String(r.bottom).padStart(10)} | ${String(r.kTop).padStart(9)} | ${r.who}${flag}`);
}
const bad = rows.filter(r => r.gapBox > 70);
console.log(`\n${bad.length} Folie(n) mit echtem Loch (> 70px Container-Void): ${bad.map(r => r.n).join(', ') || 'keine'}`);
