'use strict';
// ============================================================================
// Milo Studios — integration regression check
// ============================================================================
//
// Every assertion here corresponds to a defect that was actually present
// in this tree and fixed. It is a cheap, cargo-free guard against the same
// class of failure returning: a surface that LOOKS wired and is not.
//
//   node docs/verification/studio-integration-check.js
//
// Run it after touching the studio surface. Exit 0 means the window can
// reach the backend; it does NOT mean the film pipeline works, which needs
// a provider key, a rate card and credits.

const fs = require('fs');
const path = require('path');
const ROOT = process.cwd();
const R = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const snake = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();

const studio = R('apps/desktop/src-tauri/src/studio.rs');
const main = R('apps/desktop/src-tauri/src/main.rs');
const ui = R('apps/desktop/ui/milo-studios.js');
const html = R('apps/desktop/ui/milo-studios.html');
const ide = R('apps/desktop/ui/ide.js');
const conf = R('apps/desktop/src-tauri/tauri.conf.json');
const css = R('apps/desktop/ui/milo-studios.css');
const ideCss = R('apps/desktop/ui/ide.css');
const reg = R('crates/core/src/module_registry.rs');
const manifest = R('crates/core/Cargo.toml');
const coreMod = R('crates/core/src/milo_studio/mod.rs');
const coreStore = R('crates/core/src/milo_studio/store.rs');
const coreDomain = R('crates/core/src/milo_studio/domain.rs');
const coreEngine = R('crates/core/src/milo_studio/engine.rs');

const checks = [];
const add = (name, pass, detail) => checks.push({ name, pass: !!pass, detail: detail || '' });

// --- the ledger exists and agrees with the manifest -----------------------
const rows = (reg.match(/^ {12}[A-Za-z_][A-Za-z0-9_]* "/gm) || []).length;
const feats = [...manifest.matchAll(/^(mod-[a-z_0-9]+)\s*=\s*\[\]/gm)].length;
add('module registry is populated and exports the API commands.rs calls',
  rows > 0 && /pub struct Finding/.test(reg) && /pub fn surface_report/.test(reg) && /pub fn verify/.test(reg),
  `${rows} rows`);
add('ledger rows and Cargo features agree', Math.abs(rows - feats) <= 1, `${rows} rows / ${feats} features`);

// --- the window can be opened and can load --------------------------------
add('window page, script and stylesheet all exist in frontendDist',
  ['milo-studios.html', 'milo-studios.js', 'milo-studios.css'].every((f) =>
    fs.existsSync(path.join(ROOT, 'apps/desktop/ui', f))));
add('withGlobalTauri is on, so the window has window.__TAURI__',
  /"withGlobalTauri":\s*true/.test(conf));
add('CSP allows data: media (clips and the rendered film arrive base64)',
  /media-src[^;]*data:/.test(conf),
  (conf.match(/media-src[^;]*/) || [''])[0]);

// --- the rail button reaches the backend ----------------------------------
add('open_studio_window is defined exactly once (Tauri binds one)',
  (main.match(/fn open_studio_window/g) || []).length === 1
  && !/fn open_studio_window/.test(studio));
add('open_studio_window is registered in generate_handler',
  /^\s*open_studio_window,\s*$/m.test(main));

// --- every command the window calls exists and is registered --------------
const stripComments = (src) => src
  .replace(/\/\*[\s\S]*?\*\//g, ' ')
  .replace(/\/\/[^\n]*/g, ' ');

// Comments are stripped FIRST. A doc comment between the attribute and the
// `fn` breaks a naive match, and a lazy `[\s\S]{0,200}?` then runs past one
// attribute onto the NEXT function - which is how this check first reported
// all fourteen commands as undefined, i.e. wrong in the loudest way.
const studioSrc = stripComments(studio);
const called = new Set();
for (const m of ui.matchAll(/invoke\('([a-z_0-9]+)'/g)) called.add(m[1]);
for (const m of ui.matchAll(/act\('([a-z_0-9]+)'/g)) called.add(m[1]);
const defined = new Set();
for (const m of studioSrc.matchAll(
  /#\[tauri::command\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/g
)) defined.add(m[1]);
const undefinedCmds = [...called].filter((c) => !defined.has(c));
add('every command the window calls is defined', undefinedCmds.length === 0,
  undefinedCmds.join(', ') + ` (defined ${defined.size})`);

// The LAST path segment of each entry, so `studio::milo_studio_overview`
// registers under the name the window calls.
const gStart = main.lastIndexOf('generate_handler');
const gBlock = gStart < 0 ? ''
  : main.slice(gStart, main.indexOf('.invoke_handler', gStart));
const registered = new Set();
for (const m of gBlock.matchAll(
  /^\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*,?\s*$/gm
)) registered.add(m[1]);
const unregistered = [...defined].filter((c) => !registered.has(c));
add('every defined studio command is registered', unregistered.length === 0,
  unregistered.join(', ') + ` (registered ${registered.size})`);

// --- the run is really started --------------------------------------------
// The flow is: "Produzieren" plans (and shows the price) or resumes, and
// "Uebernehmen" in the Story station writes the bible and starts the
// driver. The START therefore happens in `milo_studio_plan_apply`, not in
// the window.
//
// The invariant is not "the window sends action:'start'". It is: the window
// can reach a command that starts the driver, and that command really
// calls `milo_studio::start`. A window that only ever plans is a surface
// that plans a film forever and renders nothing.
add('the run is started, not only planned',
  // the window reaches a command that can start the driver
  /milo_studio_control/.test(ui)
  && /milo_studio_plan_apply/.test(ui)
  // the backend really calls start()
  && /milo_studio::start\(/.test(studio)
  // and the control command accepts a starting verb
  && /"resume"\s*\|\s*"start"/.test(studio),
  'the driver is started by a command the window can reach');

add('a broken plan does not lead to a run',
  // the plan path returns before anything is committed when the planner
  // declined or the validator found something
  /issues\.length \|\| declined/.test(ui)
  // and the early return happens before the plan is offered for commit
  && /issues\.length \|\| declined[\s\S]{0,900}return;/.test(ui),
  'a plan with issues or a refusal stops at the plan');

// --- the wire contract ----------------------------------------------------
const fields = new Set();
for (const m of studio.matchAll(/^\s*(?:pub )?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^,\n]*[,{]/gm)) fields.add(m[1]);
const read = new Set();
for (const m of ui.matchAll(/\bpick\([^,]+,\s*'([a-zA-Z0-9_]+)'\)/g)) read.add(m[1]);
for (const m of ui.matchAll(/\bv\.([a-zA-Z][a-zA-Z0-9]*)/g)) read.add(m[1]);
// Properties of DOM nodes and of JS built-ins, not wire fields.
const NOT_WIRE = new Set(['id', 'src', 'title', 'name', 'kind', 'detail', 'at', 'message',
  'label', 'help', 'preload', 'playsInline', 'controls', 'value', 'className', 'textContent',
  'hidden', 'style', 'type', 'placeholder', 'disabled', 'dataset', 'selected', 'files',
  'length', 'plan', 'shots', 'scenes', 'activity', 'stages', 'edit', 'characters',
  'locations', 'budget', 'bible', 'estimate', 'manifest', 'config', 'status',
  // DOM properties of a media element, not wire fields.
  'paused', 'currentTime', 'play', 'readyState', 'addEventListener', 'isConnected',
  'appendChild', 'replaceChild', 'removeAttribute', 'setAttribute', 'classList',
  'parentElement']);
const missing = [...read].filter((k) => !NOT_WIRE.has(k) && !NOT_WIRE.has(snake(k)) && !fields.has(snake(k)));
add('every field the window reads exists on the wire', missing.length === 0, missing.join(', '));
add('the decision log arrives as `activity` (the name the window reads)',
  fields.has('activity') && !fields.has('agent_runs'));

// --- a halted production says why ----------------------------------------
// The engine's `halt()` writes RunStatus::Blocked plus a message. If the
// detail view drops that message, the run button falls back to a generic
// tooltip and the user is told nothing about the provider key they are
// missing. The detail view carries BOTH rules: the structural one (no
// video project) and the status one (the engine stopped it).
add('a halted production reports why on the detail view',
  /let blocked_reason = if view\.video_project_id\.is_none\(\)/.test(studioSrc)
  && /blocked_reason:\s*blocked_reason\.or_else/.test(studioSrc)
  && /view\.status == RunStatus::Blocked/.test(studioSrc)
  && /view\.error_message\s*\.clone\(\)/.test(studioSrc),
  'structural cause and the engine\'s reason both reach the window');

add('the overview reports a halted row too',
  /blocked_reason:\s*if p\.status == RunStatus::Blocked/.test(studioSrc)
  && /p\.error_message\s*\.clone\(\)/.test(studioSrc),
  'the project list shows the reason as well');

add('the raw failure is carried next to the sentence',
  /error_message:\s*view\.error_message\.clone\(\)/.test(studioSrc),
  'error_message is not the same thing as blocked_reason');

// --- the window shows the BACKEND's reason, not one of its own -------------
// The Regenerate button used to carry a reason the WINDOW composed: one
// text for every cause ("the budget or the retry limit"), so a locked shot
// claimed to be about the budget, and a running production claimed the same
// thing. A reason that is right for a different cause sends the user to the
// wrong field.
add('the regenerate button shows the reason the backend sent',
  // the wire carries a reason
  /can_regenerate_reason/.test(studio)
  // and the window reads THAT one
  && /canRegenerateReason/.test(ui)
  // and the window composes no reason of its own any more.
  // COMMENTS ARE STRIPPED FIRST: the sentence that documents the removal
  // names the old text, and a check that cannot tell a comment from code
  // would forbid the very note that explains the fix.
  && !/the budget or the retry limit/i.test(stripComments(ui)),
  'the window shows the backend text, verbatim');

// --- ONE predicate, two callers --------------------------------------------
// The command that does the work and the window that offers the button used
// to carry SEPARATE copies of the rules, and the window's copy did not know
// about the revision limit at all - so it offered a button the backend
// refused with a reason nobody ever saw.
add('the command and the window share ONE regeneration predicate',
  // the predicate lives in the core
  /pub fn regeneration_refusal/.test(coreDomain)
  // the command uses it
  && /regeneration_refusal/.test(coreMod)
  // and the wire uses the SAME one
  && /milo_studio::regeneration_refusal/.test(studio),
  'one predicate, two callers');

// --- the shot's progress is the provider's own -----------------------------
// The job driver writes the provider's percentage on every poll. The studio
// used to drop it and always send `null`, so the window drew an
// indeterminate bar for the whole render - the number was there the entire
// time.
add('the shot wire carries the provider percentage, not a constant',
  /progress:\s*s\.progress/.test(studioSrc)
  && /j\.progress\.map/.test(coreEngine),
  'the provider\'s own number, and `None` when it sent none');

// --- the progress meter is VISIBLE ----------------------------------------
// The meter is the one thing that says how far along the provider is. Its
// stylesheet described a shape the window never builds - a single `<i>` whose
// width is set - and gave the segments the window DOES build a width of 0,
// so the bar drew nothing at all: a 4px empty track where the progress
// should be.
add('the progress meter is not collapsed to zero width',
  // the meter is a ROW of segments
  /\.ms-meter\s*\{[^}]*display:\s*flex/.test(css)
  // and a segment is given room to be seen
  && /\.ms-seg\s*\{[^}]*flex:\s*1 1 0/.test(css)
  // and nothing forces the segments to zero width
  && !/\.ms-meter\s*>\s*i\s*\{[^}]*width:\s*0/.test(css)
  // and the filled ones are painted
  && /\.ms-seg\.on\s*\{/.test(css),
  'the bar that says how far along the provider is is VISIBLE');

// --- the export button shows the EXPORT's reason ---------------------------
// The window put the PRODUCTION's `blocked_reason` on the export button, so
// a film that could not be exported because nothing was approved in the cut
// said whatever had stopped the production - a different problem, in a
// different field.
add('the export button shows the export\'s own reason',
  /export_blocked_reason/.test(studio)
  && /exportBlockedReason/.test(ui)
  // and the production's reason is NOT what it falls back to
  && !/v\.canExport !== true\) b\.title = v\.blockedReason/.test(ui),
  'the export reason is its own');

// --- the DOM contract -----------------------------------------------------
const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
const used = new Set([...ui.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
const missingIds = [...used].filter((i) => !ids.has(i));
add('every element the window looks up exists in the page', missingIds.length === 0, missingIds.join(', '));

// --- the clip actually plays ----------------------------------------------
// A clip element is created empty and filled when the bytes arrive, so the
// call site has to hand the element in and the result has to be written onto
// it. A cache miss that only populates the cache leaves the element blank
// forever, because nothing re-renders on an unchanged fingerprint.
add('the clip element receives the url it asked for',
  // the call site passes the element
  /clipUrl\(\s*Number\(s\.assetId\)\s*,\s*\w+\s*\)/.test(ui)
  // and the element is written to when the bytes arrive
  && /target\.src\s*=/.test(ui)
  // and it is not left to a re-render that will not come
  && !/S\.clips\.set\(assetId, url\);\s*\}/.test(ui),
  'the element is updated in place when the bytes arrive');

// A station rebuild must not restart the clip the user is watching. The
// live poll re-renders the whole station whenever the view changes, and
// while a production is running the view changes every couple of seconds.
// A rebuilt <video> is a NEW element and starts at zero.
add('a playing clip keeps its position across a station rebuild',
  // the element is identified by asset id, not by its multi-megabyte url
  /dataset\.asset\s*=/.test(ui)
  // the position is captured before the rebuild and restored after it
  && /capturePlayingClips\(\)/.test(ui)
  && /restorePlayingClips\(/.test(ui)
  // and it is captured BEFORE the old content is torn down
  && /capturePlayingClips\(\);[\s\S]{0,120}clear\(\$\('ms-stage'\)\)/.test(ui),
  'position captured before the rebuild, restored after it');

// The video styling - aspect-ratio, object-fit, the black behind the
// letterbox, the loading state - belongs to the VIDEO element. On the
// wrapping div it does nothing, and the video was laid out at its own
// 1280x720 inside a 320px column.
//
// Measured in a browser against the real stylesheet:
//   before: video 1280x720, holder 320x726, overflows: true,
//           card 1135x778, page had a horizontal scrollbar
//   after:  video 320x180,  holder 320x180, overflows: false,
//           card 1150x204, no horizontal scrollbar
add('the video element carries the video styling',
  // the class list on the video element includes `ms-clip`
  /v\.className\s*=\s*'ms-clip[^']*'/.test(ui)
  // and the row around it is the two-half row, not the picture
  && /el\('div',\s*'ms-shot'\)/.test(ui)
  // and the aspect ratio the project asked for is a class on the video
  && /'ms-clip ' \+ ratioCls/.test(ui),
  'the video carries ms-clip and the ratio class');

add('every aspect ratio the window can ask for exists in the stylesheet',
  // the classes the RATIO_CLASS table maps to
  [...ui.matchAll(/'(ar-[0-9-]+)'/g)].map((m) => m[1]).every((c) =>
    new RegExp('\\.' + c + '\\s*\\{').test(css)),
  'ar-* classes are defined, so the ratio is honoured');

// --- the audit trail is a log, not a row of buttons ------------------------
// The log was built from `.ms-acts` and `.ms-act`, which the stylesheet
// defines as the INLINE ACTION ROW on a shot. The entries therefore
// wrapped side by side, right-aligned, with the kind, the detail and the
// time running together - and the classes the three parts of a row carry
// had no rules at all. The action-row styles keep their documented
// meaning; the log gets its own.
add('the audit trail uses the log classes, not the action-row classes',
  /el\('div',\s*'ms-log'\)/.test(ui)
  && /el\('div',\s*'ms-log-row'\)/.test(ui)
  // and the log is never built from the inline action row
  && !/el\('div',\s*'ms-acts'\)/.test(ui)
  && !/el\('div',\s*'ms-act'\)/.test(ui),
  'the log has its own classes');

add('every class the log rows carry is defined in the stylesheet',
  ['ms-log', 'ms-log-row', 'ms-log-kind', 'ms-log-detail', 'ms-log-time']
    .every((c) => new RegExp('\\.' + c + '\\s*\\{').test(css)),
  'the log rows are styled, not left to the default');

// --- no style that does not happen ----------------------------------------
// A class the window applies and no rule matches is a style that silently
// does nothing. Two of them were real: the `ar-*` aspect classes (the
// window applied them to the picture box, where they had no effect, so a
// 9:16 production showed its clips in a 16:9 frame) and the log's own
// classes, which did not exist at all.
//
// Only CLASSES are checked. The window also uses ids (`$('ms-new-brief')`),
// and an id is not a class.
const appliedClasses = new Set();
for (const m of ui.matchAll(/\bel\(\s*'[a-z]+'\s*,\s*'([^']+)'/g)) {
  for (const c of m[1].split(/\s+/)) if (c) appliedClasses.add(c);
}
for (const m of ui.matchAll(/classList\.(?:add|remove|toggle)\(\s*'([^']+)'/g)) appliedClasses.add(m[1]);
for (const m of ui.matchAll(/\bclassName\s*=\s*'([^']+)'/g)) {
  for (const c of m[1].split(/\s+/)) if (c) appliedClasses.add(c);
}
const definedClasses = new Set();
for (const m of css.matchAll(/\.([a-zA-Z][a-zA-Z0-9_-]*)/g)) definedClasses.add(m[1]);
for (const m of ideCss.matchAll(/\.([a-zA-Z][a-zA-Z0-9_-]*)/g)) definedClasses.add(m[1]);
const unstyled = [...appliedClasses].filter((c) => !definedClasses.has(c)).sort();
add('every class the window applies is defined in a stylesheet',
  unstyled.length === 0, unstyled.join(', '));

// The same for the page's own markup. A class in the HTML that no rule
// matches is a style that does not happen: the dialog's button row
// carried a class of its own instead of the `ms-row2` the stylesheet
// already styles inside the dialog, so the two buttons stacked.
const markupClasses = new Set();
for (const m of html.matchAll(/\sclass="([^"]+)"/g)) {
  for (const c of m[1].split(/\s+/)) if (c) markupClasses.add(c);
}
const unstyledMarkup = [...markupClasses].filter((c) => !definedClasses.has(c)).sort();
add('every class in the page markup is defined in a stylesheet',
  unstyledMarkup.length === 0, unstyledMarkup.join(', '));

// A control the backend ignores is a lie in the form. The dialog offered
// a frame rate of 24, 25 or 30 and every choice but 24 was discarded
// without a word, because the request has no field for it.
add('the page offers no control the backend cannot honour',
  !/ms-new-fps/.test(html) && !/ms-new-fps/.test(ui),
  'no dead form control');

// --- archiving is not a one-way door --------------------------------------
// Archiving takes a production out of the list. There was no way to ask
// for an archived one, so "not right now" turned into "gone", and the
// button did not even say what it was about to do. The toast now offers
// the way back, and the backend has a command that makes it real.
add('archiving a production can be undone',
  // the window offers the undo
  /milo_studio_project_unarchive/.test(ui)
  && /Rueckgaengig/.test(ui)
  // and the backend really has the command
  && /fn milo_studio_project_unarchive/.test(studio)
  // registered with Tauri
  && /milo_studio_project_unarchive,/.test(main)
  // and the core behind it, down to the store
  && /pub async fn unarchive\(/.test(coreMod)
  && /pub async fn unarchive_project\(/.test(coreStore),
  'the window can bring an archived production back');

add('archiving says what it does before it does it',
  // A CONFIRM, not the wording of it. The sentence is copy; the promise
  // to ask first is the behaviour.
  //
  // The confirm has to be the CONDITION of the early return, not merely
  // present in the function: `if (false && !window.confirm(...))` asks
  // nobody, and a guard that only looks for the call would pass it.
  /async function archiveProduction\([\s\S]{0,400}if\s*\(\s*!window\.confirm\(/.test(ui),
  'the act is confirmed and its consequence is stated');

// Archiving a RUNNING production used to hide it while it kept
// rendering: the driver reads the project by id, and an archived project
// is still readable by id, so the list stopped showing a production that
// kept spending the user's credits - and that they could no longer stop,
// because it was gone from the list.
add('a running production cannot be archived out from under its driver',
  /pub async fn milo_studio_project_archive[\s\S]{0,600}is_running\(/.test(studio),
  'the archive command refuses while a driver owns the production');

// The archive has to be reachable, not just reversible in the moment.
// A toast that expires is not a way back; the browser has to list the
// archived productions and offer to bring them back.
add('archived productions are listed and can be brought back',
  // the backend can be asked for them
  /fn milo_studio_projects_archived/.test(studio)
  && /milo_studio_projects_archived,/.test(main)
  // the summary carries the archive flag
  && /archived_at: Option<i64>/.test(coreDomain)
  // and the browser shows them with a way back.
  //
  // The BEHAVIOUR, not the wording: the button's label is copy, and copy
  // changes (the window was translated to English while this check was
  // written, which turned two of these guards red for a change that
  // broke nothing). What has to hold is that a restore action exists and
  // that it calls the restore.
  && /milo_studio_projects_archived/.test(ui)
  && /btn\([\s\S]{0,160}restoreArchived\(/.test(ui)
  && /async function restoreArchived\(/.test(ui),
  'the archive is browsable and reversible');

add('the archive is read by its own query, not filtered out of a capped list',
  // the store asks for archived rows directly
  /pub async fn list_archived_projects\(/.test(coreStore)
  // and the command uses the dedicated summary function
  && /archived_summaries\(/.test(studio),
  'the archive is not emptied by the row limit of the live list');

add('the toast can carry an action',
  /function notice\(text, ms, action\)/.test(ui)
  && /action\.label/.test(ui),
  'the undo has somewhere to live');

// Every station must have a renderer.
//
// `RENDER[S.station] || RENDER.studio` falls back SILENTLY: a station
// with no renderer shows the Studio station instead and nothing says
// so. A typo in a station id would be invisible - the user would click
// "Clips" and get the Studio.
const stationTable = (ui.match(/const STATIONS = \[([\s\S]*?)\];/) || [, ''])[1];
const stationIds = [...stationTable.matchAll(/\{ id: '([a-z_]+)', label:/g)].map((m) => m[1]);
const rendererIds = new Set([...ui.matchAll(/RENDER\.([a-z_]+)\s*=/g)].map((m) => m[1]));
const stationNoRenderer = stationIds.filter((s) => !rendererIds.has(s));
const stageMap = (ui.match(/function stationForStage\([\s\S]*?\n}/) || [''])[0];
const stageTargets = [...stageMap.matchAll(/return '([a-z_]+)'/g)].map((m) => m[1]);
const stageTargetUnknown = [...new Set(stageTargets)].filter((s) => !stationIds.includes(s));
add('every station has a renderer, and every stage maps to one',
  stationNoRenderer.length === 0 && stageTargetUnknown.length === 0,
  'no renderer: ' + (stationNoRenderer.join(', ') || '-') +
  ' | unknown targets: ' + (stageTargetUnknown.join(', ') || '-'));

// --- launch readiness -----------------------------------------------------
// The app has to OPEN. These are the things that make a window blank
// on launch, and none of them is a compile error.
add('the window page has no inline script, style or handler (the CSP forbids them)',
  !/<script(?![^>]*\ssrc=)/i.test(html)
  && !/<style[\s>]/i.test(html)
  && !/\sstyle="/i.test(html)
  && !/\son[a-z]+="/i.test(html),
  'script-src/style-src have no unsafe-inline in the CSP');

// The window must be ABOVE the page background.
//
// ide.css paints the page background with a full-viewport overlay:
// `body::before { position: fixed; inset: 0; z-index: 0; background:
// <gradients> }`. A positioned element with `z-index: 0` paints in the
// POSITIONED layer, which is above the inline content of any
// non-positioned ancestor - so the gradient covered the whole window and
// Milo Studios rendered as a black rectangle with two buttons in it.
//
// The workbench avoids this the same way: its rail is `position:
// relative; z-index: 2`.
//
// The comment is stripped first: the rules below explain the overlay in
// prose, and that prose contains braces.
const cssCode = css.replace(/\/\*[\s\S]*?\*\//g, ' ');
add('the studio window is above the page background overlay',
  /\.ms-root\s*\{[^}]*position:\s*relative[^}]*\}/s.test(cssCode)
  && /\.ms-root\s*\{[^}]*z-index:\s*[1-9]/s.test(cssCode),
  'the root is positioned with a z-index above the body::before overlay');

// And the root must FILL the window. The body is a flex container, so a
// root without a width is content-sized - it came out 260px narrower
// than the window, and `overflow: hidden` clipped the right column away.
add('the studio root fills the window',
  /\.ms-root\s*\{[^}]*flex:\s*1/s.test(cssCode)
  && /\.ms-root\s*\{[^}]*width:\s*100%/s.test(cssCode),
  'the root grows with the body');

add('the entry page and the bundle icons exist',
  fs.existsSync(path.join(ROOT, 'apps/desktop/ui/index.html'))
  && ['icons/32x32.png', 'icons/128x128.png', 'icons/icon.ico']
    .every((i) => fs.existsSync(path.join(ROOT, 'apps/desktop/src-tauri', i))),
  'the app cannot start without an entry page or without icons');

add('the studio window is a page of the frontend bundle',
  fs.existsSync(path.join(ROOT, 'apps/desktop/ui', 'milo-studios.html'))
  && /WebviewUrl::App\(STUDIO_WINDOW_URL/.test(main)
  && /STUDIO_WINDOW_URL:\s*&str\s*=\s*"milo-studios\.html"/.test(main),
  'the window URL names a file that ships');

add('the app has no login gate in front of it',
  // The device key opens the vault on first boot; the password dialog is
  // the fallback for a password-protected install, not the way in.
  //
  // The CALL, not the name: `vault_open_local_DISABLED` contains the
  // name and opens nothing.
  /invoke\('vault_open_local'\)/.test(ide),
  'the vault opens on first boot');

// The first run has to say what to configure. The disclosure describes
// WHO the provider is and is always filled; the reason tells the user
// WHAT TO DO and names the variable. Showing the disclosure while the
// provider is unconfigured hides the instruction, and the user learns
// which variable to set only when a render is refused.
add('an unconfigured provider shows the instruction, not just a description',
  // the reason is preferred while the provider is not ready
  /providerReady[\s\S]{0,400}\?\s*String\(c\.disclosure[\s\S]{0,200}:\s*String\(r\.reason/.test(ui),
  'the actionable reason wins over the description');

// --- the shell must not be broken by a stale import -----------------------
add('no stale installFilmViews import in ide.js', !ide.includes('installFilmViews'));
add('the dead third studio IPC surface is gone',
  !fs.existsSync(path.join(ROOT, 'apps/desktop/src-tauri/src/studio_ipc.rs')));

// --- report ---------------------------------------------------------------
let failed = 0;
for (const c of checks) {
  if (!c.pass) failed++;
  console.log((c.pass ? 'PASS ' : 'FAIL ') + c.name + (c.detail ? '   [' + c.detail + ']' : ''));
}
console.log(failed
  ? `\n${failed} of ${checks.length} FAILED`
  : `\nall ${checks.length} integration checks green`);
process.exit(failed ? 1 : 0);