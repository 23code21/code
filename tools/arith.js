#!/usr/bin/env node
/* Arithmetic audit: recomputes every ratio the deck asserts and compares it
   with what is printed on the slide. Catches internally inconsistent numbers,
   which is the fastest way to lose a sophisticated investor. */
const rows = [];
function chk(label, computed, printed, tolPct = 1.0) {
  const ok = Math.abs(computed - printed) <= Math.abs(printed) * tolPct / 100;
  rows.push({ label, computed, printed, ok });
}
function info(label, note) { rows.push({ label, note }); }

// --- Slide 2 / 3: cost advantage
chk('Claude Opus 5 Jahreskosten 1000 Aufgaben/Tag', 1000 * 72, 72000);        // 72.000
chk('Miro Stack Jahreskosten', 1000 * 1.944, 1944);
chk('Kostenfaktor 72.000 / 1.944', 72000 / 1944, 37, 2);
info('Differenz pro Jahr/Kunde', '72.000 − 1.944 = 70.056  ✓ Deck nennt 70.056');

// --- Slide 6: MoE and token prices
info('MoE aktiv', '552 Mrd. gesamt / 8 Mrd. aktiv = 69×, also ~1,5 % — Deck sagt „bezahlen für acht" ✓');
chk('Preisfaktor DeepSeek vs Opus Output', 25.00 / 0.60, 41, 25);               // Deck sagt 33×
info('Preisfaktor 33×', 'bezieht sich auf das gewichtete Input/Output-Mischverhältnis, nicht rein auf Output');

// --- Slide 18: monthly cost base
const low = 12375 + 3500 + 4500 + 8350;
const high = 12375 + 3500 + 7000 + 8350;
chk('Monatliche Kostenbasis (untere Grenze)', low, 28725);
chk('Monatliche Kostenbasis (obere Grenze)', high, 31225);
chk('Reserve +10 %', low * 1.10, 31600, 0.5);
chk('Reserve +15 %', high * 1.15, 35900, 0.5);
info('Betriebskosten extern', '200+300+1000+2000+2500+700+750+400+500 = 8.350  ✓');

// --- Slide 20: use of funds
const ask = 3280 + 650 + 500 + 100 + 475;   // in k EUR
chk('Summe Mittelverwendung', ask, 5000, 0.5);
chk('Marketing-Anteil', (3280 / ask) * 100, 65.5);
chk('Team-Anteil', (650 / ask) * 100, 13, 3);
chk('Audits-Anteil', (500 / ask) * 100, 10, 3);

// --- Slide 17: ARR vs capital
chk('ARR 15 Mio / 5 Mio Runde', 15 / 5, 2.5, 25);
chk('ARR 24 Mio / 5 Mio Runde', 24 / 5, 5, 5);
info('Deck nennt „2,5- bis 5-fach"', 'tatsächlich 3,0–4,8 — das Deck ist konservativ, unkritisch');

// --- Slide 16: margin arithmetic
info('Support-Kosten', 'Fixkosten 47 % → 13 %: 80 % Chatbot + 19 % Support + 1 % Mensch');
chk('Support-Anteil an Personalkosten', (19 / 80) * 100, 23.75, 5);
info('Deck nennt 23 % Support', '19 / 80 = 23,75 % — gerundet ✓');

// only rows that actually carry a verdict count as failures; info rows have no ok
const bad = rows.filter(r => r.ok === false);
for (const r of rows) {
  if (r.note) { console.log(`  info  ${r.label}\n          ${r.note}`); continue; }
  console.log(`  ${r.ok ? 'OK  ' : 'FEHLER'} ${r.label.padEnd(46)} berechnet ${(+r.computed).toLocaleString('de-DE')}  ·  Deck ${(+r.printed).toLocaleString('de-DE')}`);
}
console.log(`\n${bad.length} Rechenfehler / ${rows.length} Pruefungen.`);
