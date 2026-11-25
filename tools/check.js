#!/usr/bin/env node
/* Measures content overflow in every slide of pitch.html.
   Flags any element whose bottom edge passes the safe area (1006px). */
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
const arg = process.argv[2] || 'all';
const wanted = arg === 'all' ? sections.map((_, i) => i)
  : arg.split(',').map(x => parseInt(x.trim(), 10) - 1).filter(i => i >= 0 && i < sections.length);

const SAFE_BOTTOM = 1008;   // 1080 - 72px sheet padding-bottom
const SAFE_RIGHT = 1820;    // 1920 - 100px sheet padding-right
const SAFE_LEFT = 100;

let bad = 0;
for (let i = 0; i < sections.length; i++) {
  if (wanted.indexOf(i) < 0) continue;
  const n = i + 1;
  const sec = sections[i];
  const body = sec.split('</section>')[0];
  const probe = `
<script>
window.addEventListener('load', () => {
  const s = document.querySelector('.slide');
  const sheet = s.querySelector('.sheet');
  let worst = 0, right = 0, left = 99999, who = '';
  sheet.querySelectorAll('*').forEach(el => {
    if (el.classList.contains('wash') || el.classList.contains('grid') ||
        el.classList.contains('edge') || el.classList.contains('retic')) return;
    // .logo clips its img on purpose: the source PNGs are 4000x4000 with a
    // transparent margin, so the img is scaled up and offset to crop to the
    // alpha bounding box. Its box always extends past the slide edge.
    if (el.closest('.logo')) return;
    const r = el.getBoundingClientRect();
    if (r.height === 0 && r.width === 0) return;
    if (r.bottom > worst + 0.5) { worst = r.bottom; who = el.className || el.tagName; }
    if (r.right > right) right = r.right;
    if (r.left < left) left = r.left;
  });
  const foot = s.querySelector('.foot');
  const fk = sheet.querySelector('.kicker');
  let collide = false;
  if (fk && foot) {
    const fr = fk.getBoundingClientRect().bottom;
    const to = foot.getBoundingClientRect().top;
    if (fr > to - 4) collide = true;
  }
  document.title = 'R|' + worst.toFixed(0) + '|' + right.toFixed(0) + '|' + left.toFixed(0) +
                   '|' + (collide ? 'COLLIDE' : 'ok');
});
</script>`;
  const doc = '<!doctype html><html lang="de"><head><meta charset="utf-8"><style>' + css +
    '</style></head><body><section class="slide">' + body + '</section>' + probe + '</body></html>';
  const f = path.join(OUT, `chk${String(n).padStart(2, '0')}.html`);
  const src = doc
    .replace(/src="milo\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/milo.png"')
    .replace(/src="mira\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/mira.png"')
    .replace(/url\("fonts\//g, 'url("file:///' + ROOT.replace(/\\/g, '/') + '/fonts/');
  fs.writeFileSync(f, src);
  // Chrome times out sporadically when many renders queue up. A transient
  // timeout must never be reported as a layout defect, so retry before failing.
  let out = '';
  for (let attempt = 0; attempt < 3 && !out; attempt++) {
    if (attempt) {
      try { execFileSync('taskkill', ['/F', '/IM', 'chrome.exe'], { stdio: 'ignore', timeout: 20000 }); } catch (e) {}
      try { execFileSync('cmd', ['/c', 'timeout', '/t', '2', '/nobreak'], { stdio: 'ignore', timeout: 10000 }); } catch (e) {}
    }
    try {
      out = execFileSync(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run',
        '--user-data-dir=' + path.join(OUT, 'prof-c' + String(n)),
        '--virtual-time-budget=6000', '--window-size=1920,1080', '--dump-dom', f],
        { stdio: ['ignore', 'pipe', 'ignore'], timeout: 90000, maxBuffer: 64 * 1024 * 1024 }).toString();
    } catch (e) { out = ''; }
  }
  if (!out) { console.log(`slide ${n}: RENDER ERROR (3 Versuche)`); bad++; continue; }
  const m = out.match(/<title>([^<]*)<\/title>/);
  if (!m) { console.log(`slide ${n}: no probe result`); bad++; continue; }
  const [, w, r, l, c] = m[1].split('|');
  const flags = [];
  if (+w > SAFE_BOTTOM) flags.push(`OVERFLOW bottom=${w} (+${(+w - SAFE_BOTTOM)})`);
  if (+r > SAFE_RIGHT + 1) flags.push(`RIGHT ${r}`);
  if (+l < SAFE_LEFT - 1) flags.push(`LEFT ${l}`);
  if (c === 'COLLIDE') flags.push('KICKER/FOOTER COLLIDE');
  if (flags.length) { bad++; console.log(`slide ${String(n).padStart(2)}: ${flags.join(' | ')}`); }
  else console.log(`slide ${String(n).padStart(2)}: ok (bottom ${w})`);
}
console.log(`\n${bad} slide(s) with issues / ${wanted.length} total`);
