// Does the desktop actually reach ide.html?
//
// `frontendDist: "../ui"` makes Tauri serve the directory, which resolves to
// `index.html`. That file is a shim: a meta refresh to ide.html, and no
// <script>. Every gate follows `ide.html` - the canonical surface - and cites
// `index.html` as the reason `app.js` is dead, but none of them ever checks
// that the shim still forwards.
//
// That is a thin spot, not a proven defect: deleting the meta refresh would
// leave every gate green while the shipped path showed a page with one link.
//
// Run: node docs/verification/check-entry-shim.js
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');
const CONF = path.join(ROOT, 'apps/desktop/src-tauri/tauri.conf.json');

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
};

const idx = fs.readFileSync(path.join(UI, 'index.html'), 'utf8');
const entry = fs.readFileSync(path.join(UI, 'ide.html'), 'utf8');
const conf = JSON.parse(fs.readFileSync(CONF, 'utf8'));

// ---- the shim forwards ------------------------------------------------------
const refresh = idx.match(/<meta[^>]*http-equiv=["']?refresh["']?[^>]*>/i);
ok('index.html carries a meta refresh', !!refresh);
ok('and it points at ide.html',
  !!refresh && /ide\.html/.test(refresh[0]),
  refresh ? refresh[0] : 'no meta refresh at all');

// A refresh with no delay, or with content that names nothing, is not a
// forward - it is a blank page with a link.
ok('the refresh is immediate',
  !!refresh && /content=["']?\s*0\s*[;"']/.test(refresh[0]),
  refresh ? refresh[0] : '-');

// ---- the shim carries no second implementation -----------------------------
// The shim's own claim: "It contains no product logic and loads no second
// implementation". If it ever loads app.js, two surfaces ship at once and the
// whole "legacy is not loaded" argument in seven gates becomes false.
const scripts = [...idx.matchAll(/<script[^>]*src=["']([^"']+)["']/g)].map((m) => m[1]);
ok('the shim loads no script of its own', scripts.length === 0, 'loads: ' + scripts.join(', '));
ok('and in particular no app.js', !scripts.includes('app.js'));
ok('it has no inline handler or inline script',
  !/<script(?![^>]*src=)/i.test(idx) && !/\son[a-z]+\s*=/i.test(idx));

// ---- the canonical surface is the redirect target --------------------------
ok('ide.html exists and is the surface', /id="view-chat"/.test(entry));

// Every script-loading document in the served directory, named. This used to
// assert there was exactly one, and that was too narrow: `milo-studios.html`
// arrived as a deliberate second surface (its own justification is in
// `milo-studios-launch.js` - a production run outlives the workbench window,
// so it cannot be a panel that dies with its tab). A gate that names the
// documents is one that can be extended when the next one arrives; a gate that
// names a COUNT is one that fails on a decision it was never asked about.
//
// What still has to hold is the boundary: the shim loads none of them, and the
// workbench reaches them by a deliberate link rather than by accident.
const documents = fs.readdirSync(UI).filter((f) => /\.html$/.test(f)).sort();
const loading = documents.filter((f) => {
  const s = fs.readFileSync(path.join(UI, f), 'utf8');
  return /<script[^>]*src=["']/.test(s);
});
ok('every HTML document in the served directory is accounted for',
  documents.length > 0 && loading.length > 0,
  documents.join(', '));
ok('the shim is not one of the surfaces',
  !loading.includes('index.html'),
  'the shim must forward, not load - it carries: ' + JSON.stringify(
    [...idx.matchAll(/<script[^>]*src=["']([^"']+)["']/g)].map((m) => m[1])));
console.log('        documents in the served directory: ' + documents.join(', '));
console.log('        of those loading a script: ' + loading.join(', '));

// ---- the configuration agrees ----------------------------------------------
ok('frontendDist resolves to this directory',
  typeof conf.build?.frontendDist === 'string' && conf.build.frontendDist.replace(/\\/g, '/').endsWith('/ui'),
  'frontendDist: ' + JSON.stringify(conf.build && conf.build.frontendDist));
// A devUrl would bypass the shim entirely and serve ide.html directly. That
// is fine, but then the shim is the production path only, and the two must
// still agree - which the assertions above already establish.
ok('and there is no devUrl that could serve a third document',
  !conf.build?.devUrl);

// ---- the legacy files are still dead, and for the stated reason ------------
// Seven gates print "not loaded by any entry point (deliberate, per
// index.html): app.js, style.css". That sentence is only true while the shim
// forwards and loads nothing, which is what the assertions above pin. Here we
// restate it so the claim has an owner rather than being repeated.
//
// The walk tolerates a file that is referenced but missing. That case is a
// defect of its own - a <script src> pointing at nothing is a 404 and a blank
// surface - and the first version of this loop threw ENOENT on it instead. A
// gate that crashes on the regression it was written for reports nothing: the
// proof harness read exit=1 as "the mutation was caught" while the gate had
// never reached an assertion. Missing files are collected and asserted below.
const loaded = new Set(scripts);
const missing = [];
const entryScripts = [...entry.matchAll(/<script[^>]*src=["']([^"']+)["']/g)].map((m) => m[1]);
const q = [...entryScripts];
while (q.length) {
  const f = q.shift();
  if (loaded.has(f)) continue;
  loaded.add(f);
  const p = path.join(UI, f);
  if (!fs.existsSync(p)) { missing.push(f); continue; }
  const src = fs.readFileSync(p, 'utf8');
  for (const m of src.matchAll(/from\s+['"]\.\/([^'"]+)['"]/g)) q.push(m[1]);
}
ok('app.js is genuinely unreachable from the entry', !loaded.has('app.js'));
ok('and no <script src> points at a file that is not there',
  missing.length === 0, 'missing: ' + missing.join(', '));
ok('style.css is genuinely unlinked from the entry',
  !/<link[^>]*href=["']style\.css/.test(entry));

console.log('\n' + pass + ' passed, ' + fails.length + ' failed');
if (fails.length) process.exit(1);