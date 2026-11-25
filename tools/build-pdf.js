#!/usr/bin/env node
/* Renders pitch.html to pitch.pdf via headless Chrome, then self-verifies. */
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\SYSTEME\\MYLO';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const SRC = path.join(ROOT, 'pitch.html');
const OUT = path.join(ROOT, 'pitch.pdf');

if (fs.existsSync(OUT)) fs.unlinkSync(OUT);

execFileSync(CHROME, [
  '--headless=new', '--disable-gpu', '--no-sandbox',
  '--no-pdf-header-footer',
  '--disable-pdf-tagging',
  '--print-to-pdf-no-header',
  '--virtual-time-budget=20000',
  '--run-all-compositor-stages-before-draw',
  `--print-to-pdf=${OUT}`,
  SRC
], { stdio: ['ignore', 'ignore', 'pipe'], timeout: 180000 });

if (!fs.existsSync(OUT)) { console.error('FAILED: no pdf written'); process.exit(1); }

const buf = fs.readFileSync(OUT);
const head = buf.toString('latin1', 0, 8);
const pages = (buf.toString('latin1').match(/\/Type\s*\/Page[^s]/g) || []).length;
const size = (buf.length / 1024 / 1024).toFixed(2);

console.log('PDF written : ' + OUT);
console.log('Header      : ' + (head.startsWith('%PDF-') ? 'valid (%PDF-)' : 'INVALID -> ' + head));
console.log('Pages       : ' + pages);
console.log('Size        : ' + size + ' MB');