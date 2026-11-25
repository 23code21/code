// End-to-end link check for the Milo Studios surface.
//
// The chain is: a rail button in the workbench -> a Tauri command -> a
// bundled window page -> that page's data surface -> the Rust module that
// implements it. Every one of those is a separate file owned by a different
// author, and the failure mode when one of them drifts is not an error — it
// is a button that opens an empty window, or a window whose every call
// rejects with "command not found", which is what actually happened three
// times today while four agents rewrote these files.
//
// Run: node docs/verification/check-studio-chain.js
const fs = require('fs');
const path = require('path');

const R = (p) => fs.readFileSync(path.resolve(__dirname, '..', '..', p), 'utf8');
const has = (p) => fs.existsSync(path.resolve(__dirname, '..', '..', p));

const ROOT = path.resolve(__dirname, '..', '..');
const ui = 'apps/desktop/ui/';
const ide = R(ui + 'ide.html');
const idejs = R(ui + 'ide.js');
const launch = R(ui + 'milo-studios-launch.js');
const rail = R(ui + 'milo-studios-rail.css');
const win = R(ui + 'milo-studios.html');
const winjs = R(ui + 'milo-studios.js');
const wincss = R(ui + 'milo-studios.css');
const main = R('apps/desktop/src-tauri/src/main.rs');
const studio = R('apps/desktop/src-tauri/src/studio.rs');
const lib = R('crates/core/src/lib.rs');
const caps = R('crates/core/src/video_studio/capabilities.rs');

// How many directories under crates/core/src implement the film surface AND
// are in the DEFAULT build?
//
// This used to be a hardcoded module name plus a hardcoded feature name, so
// it went red the moment the module it named was REMOVED — a tree that was
// deleted outright reported as a tree that was badly staged. Asking the
// question of the tree as it is cannot go stale that way.
//
// `check-module-trees.js` prints the detail; this only needs the count, so
// the two stay independently useful.
const FILM_SURFACE = /(studio|studios|film|autofilm|cinema|director)/i;
function compiledFilmTrees() {
  let n = 0;
  for (const e of fs.readdirSync(path.join(ROOT, 'crates', 'core', 'src'), { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const name = e.name;
    if (!FILM_SURFACE.test(name)) continue;
    if (name === 'video_studio') continue; // the generator, a different surface
    if (!new RegExp('pub\\s+mod\\s+' + name + '\\s*;').test(lib)) continue;
    if (new RegExp('cfg\\(feature\\s*=\\s*"mod-' + name + '"\\)').test(lib)) continue;
    n++;
  }
  return n;
}

const rows = [
  ['rail stylesheet linked from ide.html', ide.indexOf('milo-studios-rail.css') !== -1],
  ['rail stylesheet defines the launcher button', rail.indexOf('nav-external') !== -1],
  ['launcher imported by ide.js', idejs.indexOf('installStudiosLauncher') !== -1],
  ['launcher actually mounted in boot()', /state\.films = installStudiosLauncher/.test(idejs)],
  ['launcher calls open_studio_window', launch.indexOf('open_studio_window') !== -1],
  ['launcher provides the onView add-on hook', /onView/.test(launch)],

  ['open_studio_window implemented',
   // Searched in BOTH shell files. It lived in studio.rs and moved to
   // main.rs during this work; a gate that pinned it to one file reported
   // a command that exists, is registered, and works as missing.
   /fn open_studio_window/.test(studio) || /fn open_studio_window/.test(main)],
  ['open_studio_window registered', /^\s+open_studio_window,/m.test(main)],
  ['the window page is a bundled page', /milo-studios\.html/.test(main)],

  ['window page loads its own script', win.indexOf('milo-studios.js') !== -1],
  ['window page loads its own stylesheet', win.indexOf('milo-studios.css') !== -1],
  ['window script is wired to the studio commands',
   /milo_studio_/.test(winjs) && !/studios_overview/.test(winjs)],

  ['studio IPC module declared in main.rs', /^(?:pub )?mod studio;/m.test(main)],
  ['studio commands registered', /studio::milo_studio_overview/.test(main)],

  ['no duplicate studio IPC surface',
   !has('apps/desktop/src-tauri/src/milo_studios_ipc.rs')],
  ['at most one film tree is in the default build', compiledFilmTrees() <= 1],
  ['no second, unreachable reAPI identity constructor',
   caps.indexOf('fn reapi_identity') === -1],
];

let bad = 0;
for (const [name, ok] of rows) {
  if (!ok) bad++;
  console.log((ok ? 'ok    ' : 'FAIL  ') + name);
}

// ---- registered but never called -------------------------------------------
//
// The inverse of the DOM gate, and the half that actually bit today: the
// window's commands all exist, so `check-studio-dom` is green — while a
// SECOND, complete IPC surface sat registered beside it, ten commands over
// a different core tree, that no window ever called. `autofilm` (309 KB),
// `studio_ipc.rs` (18 KB) and ten Tauri commands, all reachable, all dead.
//
// A registered command nothing calls is not free: it compiles, it drifts,
// and it makes "how many ways can this product be driven?" a question with
// more than one answer. It is reported here rather than removed, because
// with no VCS in this tree choosing which half to keep is a decision, not a
// check.
const registered = [...main.matchAll(/^\s+((?:studio|studio_ipc)::)?(milo_studio\w*|milo_studios\w*),/gm)]
  .map((m) => (m[1] || '') + m[2]);
const bare = (n) => n.replace(/^\w+::/, '');
const called = new Set([...winjs.matchAll(/['"`](milo_studio\w*)['"`]/g)].map((m) => m[1]));
const unused = [...new Set(registered)].filter((n) => !called.has(bare(n)));
console.log('');
console.log('studio commands registered: ' + new Set(registered).size +
  '   named by the window: ' + [...new Set(registered)].filter((n) => called.has(bare(n))).length);
for (const n of [...new Set(unused)].sort()) {
  console.log('UNCALLED  ' + n + '   registered, reachable, and no window calls it');
}
if (unused.length) bad++;

// ---- called but never registered --------------------------------------------
//
// The other direction, and the one the header above actually describes: a
// window whose every call rejects with command not found. A command the
// window names that no Tauri registration answers for is a call that fails
// at runtime, and nothing above would see it - the unused-check only knows
// about registrations the window ignores, which is the opposite complaint.
//
// It bit twice today: the window spoke `studios_*` for nine commands and the
// backend spoke `milo_studio_*`, so the whole surface rejected. Every
// command existed on one side only.
//
// A `milo_studio_` string in the window that no registration answers for is
// therefore a broken link, and is reported as one.
const registeredBare = new Set([...new Set(registered)].map(bare));
const dangling = [...called].filter((n) => !registeredBare.has(n)).sort();
for (const n of dangling) {
  console.log('DANGLING  ' + n + '   the window calls it and no Tauri command answers for it');
}
if (dangling.length) bad++;

console.log('');
console.log(bad ? bad + ' link(s) broken' : 'chain intact: rail -> window -> studio.rs -> milo_core');
process.exit(bad ? 1 : 0);