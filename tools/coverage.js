#!/usr/bin/env node
/* Coverage audit: every substantive term from the original brief must appear
   somewhere in the deck. Flags source vocabulary that never made it across. */
const fs = require('fs');
const SRC = 'C:\\Users\\Toru\\Downloads\\Text (3).txt';
const DECK = 'C:\\SYSTEME\\MYLO\\pitch.html';

const src = fs.readFileSync(SRC, 'utf8');
const deckRaw = fs.readFileSync(DECK, 'utf8');
const deck = deckRaw
  .replace(/<[^>]+>/g, ' ')
  .replace(/&amp;/g, '&').replace(/&nbsp;/g, ' ')
  .toLowerCase();

// stopwords / German function words carry no signal for a coverage test
const STOP = new Set(`der die das den dem des ein eine einen einem einer eines und oder aber auch als
am an auf aus bei bis da dass dein deine dem den deren dessen dich dir du er es euch euer für fürs gegen
hab habe haben hat hatte hier hin hinter ich ihr ihre ihrem ihren ihrer ihres im in indem ins ist ja jede
jedem jeden jeder jedes jener jetzt kann kein keine keinem keinen keiner können könnte machen man mehr mein
mit muss musste nach nicht nichts noch nun nur ob oder ohne sehr sein seine seinem seinen seiner seines
selbst sich sie sind so solche soll sollte sondern sonst über um und uns unser unsere unter vom von vor
war waren warum was weg weil weiter welche wenn wer werde werden wie wieder will wir wird wirst wo wollen
wollte würde würden zu zum zur zwar zwischen dabei dafür daher darauf davon dazu dein denn doch dort durch
einig einige einmal erinnert falls gerade ganze gross groß grösse größe jeweils jahr jahre jahren
tag tage tagen woche wochen monat monate monaten jahr jahre seit also`.split(/\s+/).filter(Boolean));

// tokens that must survive: numbers with units, product names, proper nouns
const tokens = new Set();
const moneyRe = /(?:€|\$|£)\s?[\d][\d.,]*\s?(?:mrd|mio|bn|k|m)?/gi;
const pctRe = /\d{1,4}\s?(?:%|pro\s?zent|x|×)/gi;
const numRe = /\b\d[\d.,]*\b/g;

for (const src2 of [src]) {
  for (const m of src2.match(moneyRe) || []) tokens.add(m.replace(/\s+/g, '').toLowerCase());
  for (const m of src2.match(pctRe) || []) tokens.add(m.replace(/\s+/g, ' ').toLowerCase());
}

const words = src
  .replace(/[^\p{L}\p{N}·%€$.-]+/gu, ' ')
  .split(/\s+/)
  .map(w => w.replace(/^[.-]+|[.-]+$/g, '').toLowerCase())
  .filter(w => w.length >= 5 && !STOP.has(w) && !/^\d+$/.test(w));

const freq = new Map();
for (const w of words) freq.set(w, (freq.get(w) || 0) + 1);

const missing = [];
for (const [w, c] of freq) {
  if (c < 2) continue;                       // ignore one-off noise
  if (!deck.includes(w)) missing.push({ w, c });
}
missing.sort((a, b) => b.c - a.c || a.w.localeCompare(b.w));

console.log(`Quell-Vokabular (>=5 Zeichen, >=2x): ${freq.size} Begriffe`);
console.log(`Davon nicht im Deck gefunden: ${missing.length}\n`);
if (missing.length) {
  console.log('Begriff        Vorkommen  Quelle');
  console.log('---------------------------  -------');
  for (const m of missing.slice(0, 60)) console.log(`  ${m.w.padEnd(22)} ${String(m.c).padStart(4)}`);
}
console.log(`\nDeck-Wortschatz: ${deck.split(/\s+/).length} Woerter, ${deck.length} Zeichen.`);
