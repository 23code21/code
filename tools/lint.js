#!/usr/bin/env node
/* Text- und Markup-Hygiene des Decks: findet Tippfehler-Muster, doppelte
   Leerzeichen, verwaiste Tags, ungeschlossene Sonderzeichen und Reste
   früherer Formulierungen. */
const fs = require('fs');
const html = fs.readFileSync('C:\\SYSTEME\\MYLO\\pitch.html', 'utf8');
const parts = html.split(/<section class="slide">/).slice(1);

// strip tags/scripts/styles to inspect visible prose only.
// Inline tags are removed, then the resulting gaps before punctuation are
// repaired — otherwise every inline <span>/<b> looks like a missing space.
function text(b) {
  return b
    .replace(/<script[\s\S]*?<\/script>/g, ' ')
    .replace(/<style[\s\S]*?<\/style>/g, ' ')
    // <br> is a word boundary, not a space that can be dropped
    .replace(/<br\s*\/?>/gi, ' ')
    .replace(/<[^>]+>/g, '')
    .replace(/&amp;/g, '&').replace(/&nbsp;/g, ' ')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .replace(/\s+([.,;:!?»])/g, '$1')
    .replace(/([«(])\s+/g, '$1')
    .trim();
}

const problems = [];
const CHECKS = [
  // [label, regex, explanation]
  ['Doppelter Leerraum im Text', /[a-zäöüßA-ZÄÖÜ]{2}\s{2,}[a-zäöüßA-ZÄÖÜ]{2}/, 'weisse Laeuft auf'],
  ['Doppelte Woerter', /\b(\w{4,})\s+\1\b/i, 'Tippfehler'],
  // Konkrete Fehlermuster, die in diesem Deck bereits aufgetreten sind.
  // Eine generische Wortverschmelzungs-Heuristik erzeugt nur Fehlalarme
  // (z. B. "miteinander" passt auf mit + 8 Zeichen).
  ['Wortverschmelzung', /istglobal|Serverkostenste|grundlagen\s*research|der\s*interesting/, 'bekannter Tippfehler'],
  ['Fehlender Leerraum', /Marge\s+l\u00e4uft\u00fcber|l\u00e4uft\u00fcber|l\u00e4uftber/, 'Worte zusammengezogen'],
  ['Ungeschlossenes Zitatzeichen', /[„“][^“”]{0,90}$/, 'offenes Zitat'],
  ['Doppelter Punkt', /[a-z]\.\./, 'zwei Punkte'],
  ['Space vor Satzzeichen', /[a-z] [,;]/, 'Satzzeichenabstand'],
  ['"bzw" ohne Punkt', /\bbzw\b(?!\.)/, 'Abkuerzung ohne Punkt'],
  ['Leere Klasse mit style', /class=""\s*style=/, 'leere Klasse'],
  ['Doppeltes Semikolon im style', /style="[^"]*;;/, 'CSS-Fehler'],
  ['undefined in inline-styles', /style="[^"]*\bundefined\b/, 'JS-Fehler im Deck'],
  ['NaN in inline-styles', /style="[^"]*\bNaN\b/, 'JS-Fehler im Deck'],
  ['Harte Farbe #fff statt Design-Token', /color="#?fff"/i, 'harter Farbwert'],
  ['Unaufgeloester Pfad in src/url', /(?:src="|url\(")(?!fonts\/)(?!\/|https?:|data:)[a-z0-9_./-]+\.(?:png|jpg|jpeg|webp|otf|ttf)/i, 'muss absolut oder mit fonts/ sein'],
];

parts.forEach((b, i) => {
  const n = i + 1;
  const vis = text(b);
  for (const [label, re, note] of CHECKS) {
    if (label === 'Trailing slash img') continue;
    const m = re.exec(vis);
    if (m) {
      const ctx = vis.slice(Math.max(0, m.index - 45), m.index + m[0].length + 45);
      problems.push(`Folie ${String(n).padStart(2)}  ${label}\n            "${ctx}"  (${note})`);
    }
  }
  // raw markup checks
  const rawChecks = [
    ['class=""', /class=""\s*style=/],
    ['style mit ;;', /style="[^"]*;;/],
    ['undefined in style', /style="[^"]*undefined/],
    ['NaN in style', /style="[^"]*NaN/],
  ];
  for (const [label, re] of rawChecks) {
    const m = re.exec(b);
    if (m) problems.push(`Folie ${String(n).padStart(2)}  MARKDOWN: ${label}  ->  ...${b.slice(Math.max(0, m.index - 60), m.index + 70).replace(/\s+/g, ' ')}...`);
  }
});

console.log(problems.length ? problems.join('\n') : 'Keine Befunde.');
console.log(`\n${problems.length} Befund(e) in ${parts.length} Folien.`);

// coverage: eyebrow numbering must be continuous 1..20 (Close has none)
const nums = parts.map(b => {
  const m = /<i class="ix">(\d+)<\/i>/.exec(b);
  return m ? +m[1] : null;
});
console.log('\nEyebrow-Nummerierung: ' + nums.map(x => x === null ? '-' : x).join(','));
const seq = nums.filter(x => x !== null);
const ok = seq.every((v, i) => v === i + 1);
console.log(ok ? 'Eyebrows 1..' + seq.length + ' lueckenlos.' : 'ACHTUNG: Luecke in der Nummerierung!');
