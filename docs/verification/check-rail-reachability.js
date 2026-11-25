// Is a rail target without a VIEWS entry reachable?
//
// `setView(name)` opens with `if (!VIEWS.includes(name)) return;`. Every
// `data-view` in the rail reaches setView through that check. A target the
// array does not name is a button that renders, focuses, and does nothing -
// and no existing gate sees it: `check-dom-ids.js` finds both ids present,
// and `check-engineering-mount.js` only learns about views it can derive from
// EXTRA_VIEWS.
//
// This is a survey with a loud section, not a silent one: it names the
// reachable and the unreachable separately, so a decision to remove a target
// and a decision to wire one look different from each other.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');
const html = fs.readFileSync(path.join(UI, 'ide.html'), 'utf8');
const js = fs.readFileSync(path.join(UI, 'ide.js'), 'utf8');
const eng = fs.readFileSync(path.join(UI, 'ide-engineering.js'), 'utf8');

const views = (js.match(/const VIEWS = \[([^\]]*)\]/) || [])[1] || '';
const base = [...views.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
const extras = [...eng.matchAll(/\{ id: '([a-z_]+)', label: '([^']+)'/g)].map((m) => m[1]);

// Every rail target, in markup order.
const aside = html.slice(html.indexOf('<aside'), html.indexOf('</aside>'));
const targets = [...aside.matchAll(/data-view="([^"]+)"/g)].map((m) => m[1]);
// Buttons that are not tabs: they launch something else (a window, a route).
const launchers = [...aside.matchAll(/<button[^>]*id="(btn-[a-z-]+)"[^>]*>/g)]
  .map((m) => m[1]).filter((id) => !/tab-/.test(id));

console.log('VIEWS (base)          : ' + base.join(', '));
console.log('EXTRA_VIEWS (add-on)  : ' + extras.join(', '));
console.log('rail targets          : ' + targets.length + ' -> ' + targets.join(', '));
console.log('non-tab rail buttons  : ' + launchers.join(', ') + '\n');

// The check setView actually performs.
const guard = /if \(!VIEWS\.includes\(name\)\) return;/.test(js)
  || /if \(!VIEWS\.includes\(/.test(js);
console.log('setView guards on VIEWS: ' + guard);
if (!guard) {
  console.log('  (the guard is not this literal - the reachability argument below');
  console.log('   assumes it; re-read setView before trusting the result)');
}

const known = new Set([...base, ...extras]);
const reachable = targets.filter((t) => known.has(t));
const dead = targets.filter((t) => !known.has(t));

console.log('\nreachable rail targets : ' + reachable.length + (reachable.length ? '  ' + reachable.join(', ') : ''));
console.log('UNREACHABLE rail targets: ' + dead.length + (dead.length ? '  ' + dead.join(', ') : ''));

// A target that names a view also has to HAVE a panel, and a panel with no
// target can never be opened. Both directions are checked because both have
// happened.
//
// The runtime panels count as having a target: `install()` appends a rail
// button per EXTRA_VIEW, in the same loop that appends the panel. The first
// version of this check called all six "panels with no rail target" - true of
// the static markup, false of the product, and a survey that cries wolf on six
// entries trains its reader to skip it.
// Capturing group, so these are VIEW NAMES, not ids. The first version kept
// them and then compared against `'view-' + t`, so every target looked
// panelless - nine wrong answers reported with a confident tone.
const panels = [...html.matchAll(/id="view-([a-z-]+)"/g)].map((m) => m[1]);
const runtimeViews = new Set(extras);
const allPanels = new Set([...panels, ...extras]);
const targetless = [...allPanels].filter((v) => {
  if (runtimeViews.has(v)) return false;          // gets a button at runtime
  return !targets.includes(v);
});
// And the reverse: a target with no panel opens an empty switch.
const panelless = targets.filter((t) => !allPanels.has(t));
console.log('panels with no rail target: ' + targetless.length
  + (targetless.length ? '  ' + targetless.join(', ') : ''));
console.log('rail targets with no panel: ' + panelless.length
  + (panelless.length ? '  ' + panelless.join(', ') : ''));

if (dead.length) {
  console.log('\n  These render a button that setView(' + JSON.stringify(dead[0]) + ') rejects.');
  console.log('  Either the array is missing the name, or the target should not exist.');
}
if (targetless.length) {
  console.log('\n  These panels can never be opened, because no rail target names them.');
}
if (panelless.length) {
  console.log('\n  These targets switch to a panel that is not in the document.');
}

// Exit code: this is a SURVEY, so it does not fail on the product's state -
// the dead target above is another session's in-flight work, and a gate that
// went red on it would be reporting a fact as a defect. What it refuses to do
// is stay silent: `dead` and `panelless` are printed above, and a reader who
// wants a gate can assert on them.
console.log('\nSURVEY, exit 0 by design - the finding is above, not in the exit code.');