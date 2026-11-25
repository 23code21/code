#!/usr/bin/env node
/* Renders selected slides of pitch.html to PNG for visual QA. */
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = 'C:\\SYSTEME\\MYLO';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const OUT = path.join(os.tmpdir(), 'opencode', 'shots');
fs.mkdirSync(OUT, { recursive: true });

const target = process.argv[2] || '1';
const pages = target === 'all'
  ? Array.from({ length: 24 }, (_, i) => i + 1)
  : target.split(',').map(Number);

let html = fs.readFileSync(path.join(ROOT, 'pitch.html'), 'utf8');

// isolate requested slides
const sections = html.split(/<section class="slide">/).slice(1);
if (!sections.length) { console.error('no slides found'); process.exit(1); }

for (const p of pages) {
  const body = sections[p - 1];
  if (!body) { console.log('slide ' + p + ': MISSING'); continue; }
  let frag = '<section class="slide">' + body.split('</section>')[0] + '</section>';
  // collect EVERY <style> block (main + components), not just the first
  const css = (html.match(/<style>[\s\S]*?<\/style>/g) || [])
    .map(s => s.replace(/<\/?style>/g, '')).join('\n');
  const doc = '<!doctype html><html lang="de"><head><meta charset="utf-8">' +
    '<style>' + css + '</style></head><body>' +
    frag + '</body></html>';
  const frag2 = doc;

  const tmpHtml = path.join(OUT, `s${String(p).padStart(2, '0')}.html`);
  const tmpPng = tmpHtml.replace('.html', '.png');
  // temp dir has no assets — repoint relative logo + font paths at the repo
  const doc2 = frag2
    .replace(/src="milo\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/milo.png"')
    .replace(/src="mira\.png"/g, 'src="file:///' + ROOT.replace(/\\/g, '/') + '/mira.png"')
    .replace(/url\("fonts\//g, 'url("file:///' + ROOT.replace(/\\/g, '/') + '/fonts/');
  fs.writeFileSync(tmpHtml, doc2);
  try {
    execFileSync(CHROME, ['--headless=new', '--disable-gpu', '--hide-scrollbars',
      '--force-device-scale-factor=1', '--window-size=1920,1080',
      `--screenshot=${tmpPng}`, tmpHtml], { stdio: 'ignore', timeout: 60000 });
    console.log(`slide ${p}: OK -> ${tmpPng} (${(fs.statSync(tmpPng).size / 1024).toFixed(0)} KB)`);
  } catch (e) {
    console.log(`slide ${p}: FAILED ${e.message}`);
  }
}
console.log('OUT DIR: ' + OUT);