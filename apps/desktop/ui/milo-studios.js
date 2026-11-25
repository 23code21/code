// Milo Studios - the autonomous film surface.
//
// Runs in its own window (`milo-studios.html`), opened from the workbench
// rail by `open_studio_window`. A production run outlives the workbench, so
// it is a window and not a panel.
//
// THE TWO MODEL FAMILIES
// ----------------------
//   * The CODING model plans: logline, synopsis, production bible, scene
//     breakdown, shot list. Same provider as the chat.
//   * Seedance 2.5 renders, through ReAPI, using the same adapter, the same
//     credit ledger and the same asset store as the standalone Video Studio.
//     A clip made inside a film and a clip made in the video tab are the same
//     kind of object and settle through the same ledger.
//
// THE WIRE
// --------
// `milo_studio_project_get` returns a FLAT project document: money, counts,
// gates and documents all sit next to each other, and there is no `project`
// wrapper. Most mutating commands return the refreshed document themselves,
// so an action adopts what the backend just sent instead of asking again.
//
// HONESTY RULES
// -------------
//   * No fabricated progress. A shot with `progress: null` gets an
//     indeterminate bar, never a percentage.
//   * No inline styles. The CSP is `style-src 'self'` with no
//     'unsafe-inline', so every dynamic visual is a class.
//   * No client-side pricing. Cost comes from the backend.
//   * No invented film. Without ffmpeg the edit plan is saved and the refusal
//     is shown; no placeholder file is written.
//   * A shot the backend says cannot be regenerated shows a disabled button
//     carrying the backend's own reason.

const TAURI = (typeof window !== 'undefined' && window.__TAURI__) || null;
const $ = (id) => document.getElementById(id);

// Fast while the orchestrator runs; slow otherwise, so a background render
// still lands without a manual refresh.
const LIVE_POLL_MS = 2500;
const IDLE_POLL_MS = 12000;

// Clips arrive base64 over IPC after a hash check, rather than through a
// filesystem protocol whose whole scope would have to be the media folder.
// Exactly the three levels the core has. `manual` used to sit here and in
// the dialog, but the core has no such variant: the server silently chose
// `supervised` instead, so the most conservative option produced a
// production that spends without asking.
const AUTONOMY_FALLBACK = {
  guided: 'The planning runs; nothing is rendered until you approve it.',
  supervised: 'Shots are produced and checked; revisions stay inside the limits.',
  autonomous: 'The production runs until the budget is spent. The budget is the only limit.',
};

const RATIO_CLASS = {
  '21:9': 'ar-219', '16:9': 'ar-169', '4:3': 'ar-43',
  '1:1': 'ar-11', '3:4': 'ar-34', '9:16': 'ar-916',
};

const LIVE_STATES = ['queued', 'submitted', 'processing', 'generating', 'running', 'reviewing'];
const SETTLED_STATES = ['approved', 'rendered', 'delivered', 'failed', 'rejected', 'cancelled'];

// ---------------------------------------------------------------------------
// STATE
// ---------------------------------------------------------------------------

const S = {
  booted: false,
  overview: null,
  projects: [],
  // The archived productions. Kept apart from `projects`, which is the
  // live list: an archived production is out of the way, not gone, and
  // the browser has to be able to show it and give it back.
  archived: [],
  archiveOpen: false,
  filter: '',
  projectId: null,
  view: null,
  station: 'studio',
  insp: 'controls',
  plan: null,
  busy: false,
  creating: false,
  liveTimer: null,
  pollToken: 0,
  clips: new Map(),
  fingerprint: '',
};

// ---------------------------------------------------------------------------
// HELPERS
// ---------------------------------------------------------------------------

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

function pick(obj, keys) {
  if (!obj) return undefined;
  const list = Array.isArray(keys) ? keys : [keys];
  for (const k of list) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function num(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function ago(unix) {
  const t = Number(unix);
  if (!Number.isFinite(t) || t <= 0) return '-';
  const d = Math.max(0, Math.floor(Date.now() / 1000) - t);
  if (d < 60) return 'gerade eben';
  if (d < 3600) return Math.floor(d / 60) + ' min her';
  if (d < 86400) return Math.floor(d / 3600) + ' h her';
  return Math.floor(d / 86400) + ' d her';
}

function euro(micros) {
  const n = Number(micros);
  if (!Number.isFinite(n)) return '-';
  return (n / 1e6).toFixed(2) + ' EUR';
}

function fmtBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v <= 0) return '-';
  if (v < 1024) return v + ' B';
  if (v < 1048576) return (v / 1024).toFixed(1) + ' kB';
  if (v < 1073741824) return (v / 1048576).toFixed(1) + ' MB';
  return (v / 1073741824).toFixed(2) + ' GB';
}

function meter(fraction, large) {
  const m = el('div', 'ms-meter' + (large ? ' ms-meter-lg' : ''));
  const cells = 20;
  const f = fraction === null || fraction === undefined ? null : Number(fraction);
  const filled = f === null || !Number.isFinite(f) ? 0 : Math.max(0, Math.min(cells, Math.round(f * cells)));
  for (let i = 0; i < cells; i++) m.appendChild(el('i', 'ms-seg' + (i < filled ? ' on' : '')));
  return m;
}

function kvList(rows) {
  const d = el('dl', 'ms-kv');
  for (const [k, v] of rows) {
    if (v === undefined || v === null || v === '') continue;
    d.appendChild(el('dt', null, k));
    d.appendChild(el('dd', null, v));
  }
  return d;
}

function empty(title, detail) {
  const w = el('div', 'ms-empty');
  w.appendChild(el('strong', null, title));
  if (detail) w.appendChild(el('span', null, detail));
  return w;
}

function pill(text, cls) {
  return el('span', 'ms-pill' + (cls ? ' ' + cls : ''), text);
}

function btn(label, onClick, cls, title) {
  const b = el('button', 'ms-btn' + (cls ? ' ' + cls : ''), label);
  b.type = 'button';
  if (title) b.title = title;
  b.addEventListener('click', onClick);
  return b;
}

function note(text, strongPrefix) {
  const n = el('div', 'ms-note');
  if (strongPrefix) n.appendChild(el('b', null, strongPrefix));
  n.appendChild(document.createTextNode(String(text)));
  return n;
}

function notice(text, ms, action) {
  const n = $('ms-notice');
  if (!n) return;
  clear(n);
  // The text sits in its own span so the toast can hold a button beside
  // it without the button pulling the words into a flex line.
  n.appendChild(el('span', null, String(text)));
  // An optional action. The toast is the only place that can offer an
  // undo for something the user just did that has no other way back -
  // archiving takes a production out of the list, and without this the
  // list is a one-way door.
  if (action && action.label && typeof action.run === 'function') {
    n.appendChild(btn(action.label, action.run, 'tiny'));
  }
  n.hidden = false;
  if (notice.timer) clearTimeout(notice.timer);
  notice.timer = setTimeout(() => { n.hidden = true; }, ms || 8000);
}

function sErr(e) {
  return typeof e === 'string' ? e : String((e && e.message) || e);
}

// Every command takes one camelCase struct under the key `args`. Wrong shape
// here fails as "missing field", which is quiet, so it is written once.
function invoke(cmd, args) {
  if (!TAURI || !TAURI.core || typeof TAURI.core.invoke !== 'function') {
    return Promise.reject(new Error('No Tauri context. The studios only run in the desktop app.'));
  }
  return TAURI.core.invoke(cmd, { args: args || {} });
}

// ---------------------------------------------------------------------------
// IN-SURFACE MOUNTING
// ---------------------------------------------------------------------------
//
// The studios used to own a second window. They are the same module now,
// mounted into a panel of the workbench - and the markup they draw into
// is still the markup in `milo-studios.html`, because that file is the
// single description of what a studio looks like.
//
// So the panel does not carry a second copy of that markup: it FETCHES
// the page and imports the `#ms-root` element from it. One description,
// two hosts, no drift. `importNode` is used rather than `innerHTML`, so
// nothing in the fetched file is ever executed or parsed as markup by
// this document.

const PANEL_ID = 'view-studios';
const HOST_ID = 'ms-root-host';

function inSurface() {
  return !!document.getElementById(PANEL_ID);
}

function panelVisible() {
  const p = document.getElementById(PANEL_ID);
  return !!p && !p.hidden;
}

async function ensureRoot() {
  if (document.getElementById('ms-root')) return true;
  const host = document.getElementById(HOST_ID);
  if (!host) return false;
  try {
    const res = await fetch('milo-studios.html', { credentials: 'same-origin' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
    const src = doc.getElementById('ms-root');
    if (!src) throw new Error('no #ms-root in milo-studios.html');
    host.appendChild(document.importNode(src, true));
    return true;
  } catch (e) {
    notice('The studios could not be loaded: ' + sErr(e), 12000);
    return false;
  }
}

// ---------------------------------------------------------------------------
// BOOT
// ---------------------------------------------------------------------------

async function boot() {
  if (S.booted) return;
  if (inSurface() && !(await ensureRoot())) return;
  S.booted = true;
  wire();
  await refreshOverview();
  try {
    if (TAURI && TAURI.event && typeof TAURI.event.listen === 'function') {
      await TAURI.event.listen('milo-studio://state', (ev) => {
        const id = Number(pick((ev && ev.payload) || {}, ['projectId', 'project_id']) || 0);
        if (!id || id === S.projectId) reopen();
        else refreshOverviewQuiet();
      });
    }
  } catch (_) {}
  window.addEventListener('beforeunload', stopPolling);
}

function wire() {
  $('ms-new').addEventListener('click', openNewModal);
  $('ms-new-cancel').addEventListener('click', closeNewModal);
  $('ms-new-go').addEventListener('click', submitNew);
  $('ms-run').addEventListener('click', () => runProduction(false));
  $('ms-pause').addEventListener('click', pauseProduction);

  const filter = $('ms-project-filter');
  if (filter) filter.addEventListener('input', () => { S.filter = filter.value.trim().toLowerCase(); renderProjects(); });

  const brief = $('ms-new-brief');
  const counter = $('ms-new-brief-count');
  if (brief && counter) {
    brief.addEventListener('input', () => { counter.textContent = brief.value.length + ' / ' + briefLimit(); });
    // The markup carries a `maxlength` so the textarea is bounded before
    // the overview arrives; the core's number replaces it as soon as the
    // capabilities are known.
    applyBriefLimit();
  }

  const auto = $('ms-new-autonomy');
  const autoNote = $('ms-new-autonomy-note');
  if (auto && autoNote) {
    const sync = () => { autoNote.textContent = AUTONOMY_FALLBACK[auto.value] || ''; };
    auto.addEventListener('change', sync);
    sync();
  }

  const title = $('ms-title');
  title.addEventListener('dblclick', beginRename);
  title.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); commitRename(); }
    if (e.key === 'Escape') { e.preventDefault(); renderBar(); }
  });
  title.addEventListener('blur', commitRename);

  for (const tab of document.querySelectorAll('.ms-insp-tab')) {
    tab.addEventListener('click', () => {
      S.insp = tab.dataset.insp;
      for (const t of document.querySelectorAll('.ms-insp-tab')) {
        t.setAttribute('aria-selected', String(t.dataset.insp === S.insp));
      }
      renderInspector();
    });
  }

  const inspToggle = $('ms-insp-toggle');
  if (inspToggle) {
    inspToggle.addEventListener('click', () => {
      const root = $('ms-root');
      root.dataset.insp = root.dataset.insp === 'open' ? 'closed' : 'open';
    });
  }

  const themeBtn = $('ms-theme');
  if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

  document.addEventListener('keydown', (e) => {
    // In the workbench the studios are ONE view among many, and the
    // workbench owns the keyboard. A Ctrl+Shift+N here would steal the
    // chord from every other view, and Escape here would close a
    // workbench dialog at the same time as it closed a studio dialog.
    // The panel that is not on screen does not get the keyboard.
    if (inSurface() && !panelVisible()) return;
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.shiftKey && String(e.key).toLowerCase() === 'n') {
      e.preventDefault();
      openNewModal();
      return;
    }
    if (e.key === 'Escape') {
      if (!$('ms-new-modal').hidden) { closeNewModal(); return; }
      const root = $('ms-root');
      if (root.dataset.nav === 'open') { root.dataset.nav = 'closed'; return; }
      if (root.dataset.insp === 'open') { root.dataset.insp = 'closed'; return; }
    }
  });

  window.addEventListener('unhandledrejection', (e) => {
    notice('Unexpected error: ' + sErr(e.reason));
  });
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('milo-theme', next); } catch (_) {}
}

function applyStoredTheme() {
  try {
    const t = localStorage.getItem('milo-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (_) {}
}

// ---------------------------------------------------------------------------
// OVERVIEW
// ---------------------------------------------------------------------------

function caps() {
  return (S.overview && S.overview.capabilities) || {};
}

/**
 * The longest brief the core will keep.
 *
 * It is the CORE's number, delivered with the overview, because the core
 * clips the brief when the project is created and when it is changed. The
 * window used to carry its own - 8000 - while the core clips at 4000, so
 * everything past 4000 was discarded without a word and the film was
 * planned from a different prompt than the one the user could still see.
 *
 * `FALLBACK_BRIEF_LIMIT` is only what the textarea allows before the
 * overview has arrived. It is deliberately the CORE's limit too, not a
 * second guess: a pre-load fallback that is wrong in the permissive
 * direction is a window that briefly accepts text the core will drop.
 */
const FALLBACK_BRIEF_LIMIT = 4000;

function briefLimit() {
  const n = Number(caps().maxBriefChars);
  return Number.isFinite(n) && n > 0 ? n : FALLBACK_BRIEF_LIMIT;
}

/** Put the brief limit the core reports on the textarea and the counter. */
function applyBriefLimit() {
  const brief = $('ms-new-brief');
  const counter = $('ms-new-brief-count');
  if (!brief) return;
  const limit = briefLimit();
  if (brief.maxLength !== limit) brief.maxLength = limit;
  if (counter) counter.textContent = brief.value.length + ' / ' + limit;
}

// The new-production form offers exactly what the configured model tier
// accepts.
//
// The options used to be hard-coded, including `480p` — a resolution the
// economy tier (the default) rejects with a 400 and never substitutes.
// Choosing it produced a production that planned and storyboarded, then
// came to a halt at the estimate with a message about a setting the form
// itself had offered. The overview already carries the resolved lists, so
// the form reads them instead of restating them: a value the tier does not
// have cannot be selected at all.
//
// The signature check keeps a poll from rebuilding the lists (and closing
// an open dropdown) while the user is choosing.
let NEW_OPTIONS_SIG = '';

function renderNewOptions() {
  const c = caps();
  const ratios = Array.isArray(c.aspectRatios) ? c.aspectRatios : [];
  const resolutions = Array.isArray(c.resolutions) ? c.resolutions : [];
  const ratioSel = $('ms-new-ratio');
  const resSel = $('ms-new-res');
  if (!ratioSel || !resSel) return;

  const sig = JSON.stringify([ratios, resolutions]);
  if (sig === NEW_OPTIONS_SIG) return;
  NEW_OPTIONS_SIG = sig;

  if (ratios.length) {
    const keep = ratioSel.value;
    clear(ratioSel);
    for (const r of ratios) {
      const id = String(pick(r, 'id') || '');
      // `adaptive` is a single-clip choice: the model picks each shot's
      // shape. A production is assembled into one film, so offering it
      // here would invite a set of clips that cannot share a frame.
      if (!id || id === 'adaptive') continue;
      const o = el('option', null, pick(r, 'label') || id);
      o.value = id;
      ratioSel.appendChild(o);
    }
    const ids = Array.from(ratioSel.options).map((o) => o.value);
    ratioSel.value = ids.indexOf(keep) !== -1
      ? keep
      : (ids.indexOf('16:9') !== -1 ? '16:9' : ids[0]);
  }

  if (resolutions.length) {
    const keep = resSel.value;
    clear(resSel);
    for (const r of resolutions) {
      const id = String(r);
      if (!id) continue;
      const o = el('option', null, id);
      o.value = id;
      resSel.appendChild(o);
    }
    const ids = Array.from(resSel.options).map((o) => o.value);
    // 1080p is the production default when the tier has it; otherwise take
    // the best value the tier actually offers rather than a missing one.
    resSel.value = ids.indexOf(keep) !== -1
      ? keep
      : (ids.indexOf('1080p') !== -1 ? '1080p' : ids[ids.length - 1]);
  }
}

// The archived productions.
//
// A failure here is not worth interrupting the user for: the live list is
// the thing they are working on, and an archive that could not be read
// must not block it. The section simply stays as it was.
async function refreshArchived() {
  try {
    const a = await invoke('milo_studio_projects_archived');
    S.archived = Array.isArray(a) ? a : [];
  } catch (_) {
    S.archived = S.archived || [];
  }
}

async function refreshOverview() {
  let ov;
  try {
    ov = await invoke('milo_studio_overview');
  } catch (e) {
    clear($('ms-readiness')).appendChild(note('The overview could not be read: ' + sErr(e)));
    return;
  }
  S.overview = ov;
  S.projects = Array.isArray(ov.projects) ? ov.projects : [];
  // The brief limit arrives with the capabilities, so it is applied here
  // rather than once at boot: before the overview there is nothing to
  // apply but the fallback.
  applyBriefLimit();
  // The archive comes with the overview: it is part of the same list of
  // the user's productions, and asking for it separately would mean the
  // browser could show a production as gone while it is still there.
  await refreshArchived();
  renderReadiness();
  renderProjects();
  renderMiniBudget();
  const ids = S.projects.map((p) => Number(p.id));
  if (S.projectId === null || ids.indexOf(Number(S.projectId)) === -1) {
    if (ids.length) await openProject(ids[0]);
    else { S.projectId = null; S.view = null; renderAll(); }
  }
}

async function refreshOverviewQuiet() {
  try {
    const ov = await invoke('milo_studio_overview');
    S.overview = ov;
    S.projects = Array.isArray(ov.projects) ? ov.projects : [];
    renderReadiness();
    renderProjects();
  } catch (_) {}
}

function renderReadiness() {
  renderNewOptions();
  const host = clear($('ms-readiness'));
  const ov = S.overview || {};
  const c = ov.capabilities || {};
  const r = ov.readiness || {};

  const row = (ok, name, detail) => {
    const n = el('div', 'ms-rd ' + (ok ? 'ok' : 'off'));
    n.appendChild(el('i', 'ms-rd-dot'));
    const t = el('span');
    t.appendChild(el('b', null, name));
    if (detail) t.appendChild(document.createTextNode(' - ' + detail));
    n.appendChild(t);
    host.appendChild(n);
  };

  // `disclosure` is whatever the backend derived from the host it is actually
  // calling: model label including the configured tier (Seedance 2.5 Eco),
  // the model vendor, the reseller holding the money and the terms URL.
  // Hardcoding "Seedance / ByteDance" would be half true the moment an
  // operator points MILO_VIDEO_BASE_URL at a different reseller tier.
  //
  // The disclosure describes WHO the provider is; the reason tells the
  // user WHAT TO DO. When the provider is not ready the reason is the
  // actionable one - it names the variable to set - so it must not be
  // masked by a description of the provider. A first run without a key
  // showed "Seedance 2.5 (ByteDance), provided via ReAPI" and nothing
  // else, which is true and useless: the user learns which variable to
  // set only when a render is refused.
  const providerReady = r.state === 'ready';
  row(providerReady, 'Provider',
    providerReady
      ? String(c.disclosure || r.reason || 'not configured')
      : String(r.reason || c.disclosure || 'not configured'));

  row(!!ov.stages && ov.stages.length > 0, 'Planning model',
    'from the chat provider; see the log for every run');

  row(c.toolchainReady !== false && !!S.view && S.view.toolchainReady !== false, 'Editing tool',
    (S.view && S.view.toolchainReady === false)
      ? 'ffmpeg is missing - the edit is planned, but not rendered'
      : (S.view ? 'ffmpeg ready' : 'no production opened yet'));

  if (Array.isArray(r.warnings) && r.warnings.length) {
    for (const w of r.warnings) host.appendChild(note(String(w)));
  }
}

function renderProjects() {
  const host = clear($('ms-project-list'));
  const list = S.projects.filter((p) => {
    if (!S.filter) return true;
    return String(p.title || '').toLowerCase().includes(S.filter);
  });

  if (!list.length) {
    host.appendChild(el('div', 'ms-hint', S.projects.length ? 'No matches.' : 'No production yet.'));
  }

  for (const p of list) {
    const id = Number(p.id);
    const row = el('button', 'ms-proj' + (id === Number(S.projectId) ? ' on' : ''));
    row.type = 'button';

    const top = el('div', 'ms-proj-t');
    let cls = '';
    if (p.errorMessage) cls = 'bad';
    else if (p.blockedReason) cls = 'wait';
    else if (p.live) cls = 'run';
    top.appendChild(el('i', 'ms-dot ' + cls));
    top.appendChild(el('span', 'n', p.title || 'Untitled'));
    row.appendChild(top);

    const sub = el('div', 'ms-proj-s');
    sub.appendChild(el('span', null, p.stageLabel || p.stage || '-'));
    sub.appendChild(el('span', null, num(p.shotsDone, 0) + '/' + num(p.shotsTotal, 0) + ' Shots'));
    row.appendChild(sub);

    row.addEventListener('click', () => openProject(id));
    host.appendChild(row);
  }

  // The archive. Archiving takes a production out of the list, so the
  // list has to give it back - otherwise the two are the same action,
  // and "I do not want this one right now" is indistinguishable from "I
  // have lost it".
  const archived = (S.archived || []).filter((p) => !S.filter
    || String(p.title || '').toLowerCase().includes(S.filter));
  if (!archived.length) return;

  const head = el('button', 'ms-proj-archive-head');
  head.type = 'button';
  head.appendChild(el('span', null, 'Archiviert (' + archived.length + ')'));
  head.addEventListener('click', () => {
    S.archiveOpen = !S.archiveOpen;
    renderProjects();
  });
  host.appendChild(head);

  if (!S.archiveOpen) return;
  for (const p of archived) {
    const row = el('div', 'ms-proj archived');
    const top = el('div', 'ms-proj-t');
    top.appendChild(el('i', 'ms-dot'));
    top.appendChild(el('span', 'n', p.title || 'Untitled'));
    row.appendChild(top);
    row.appendChild(el('div', 'ms-proj-s',
      (p.stageLabel || p.stage || '-') + ' | ' + num(p.shotsDone, 0) + '/' + num(p.shotsTotal, 0) + ' Shots'));
    row.appendChild(btn('Restore', () => restoreArchived(Number(p.id)), 'tiny'));
    host.appendChild(row);
  }
}

async function restoreArchived(id) {
  if (S.busy) return;
  S.busy = true;
  try {
    await invoke('milo_studio_project_unarchive', { projectId: id });
    await refreshOverview();
    await refreshArchived();
    notice('The production was restored.', 6000);
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

function renderMiniBudget() {
  const host = clear($('ms-budget-mini'));
  if (!S.view) return;
  const v = S.view;

  const top = el('div', 't');
  top.appendChild(el('span', null, 'Budget'));
  top.appendChild(el('b', null, euro(v.budgetCeilingMicros)));
  host.appendChild(top);

  const ceiling = num(v.budgetCeilingMicros, 0);
  if (ceiling > 0) {
    const used = num(v.spentMicros, 0) + num(v.heldMicros, 0);
    host.appendChild(meter(Math.min(1, used / ceiling)));
  }

  const d = el('div', 'd' + (num(v.remainingMicros, 0) <= 0 ? ' short' : ''));
  d.textContent = 'verbraucht ' + euro(v.spentMicros) +
    ' | reserviert ' + euro(v.heldMicros) +
    ' | project free ' + euro(v.remainingMicros);
  host.appendChild(d);

  // The CREDIT balance is a different money from the project budget: it is
  // what the installation can actually spend, and every production shares
  // it. It used to live only in the inspector, while the budget line said
  // "free" - which reads as "what I have left" - and the two are not the
  // same number. An empty balance with a healthy project budget plans the
  // film and then fails on every shot, so it is stated HERE, where the
  // question is asked.
  const wallet = num(v.walletAvailableMicros, 0);
  const w = el('div', 'd' + (wallet <= 0 ? ' short' : ''));
  w.textContent = 'guthaben ' + euro(wallet) +
    (wallet <= 0 ? ' - without a balance nothing is rendered' : '');
  host.appendChild(w);
}

// ---------------------------------------------------------------------------
// PROJECT
// ---------------------------------------------------------------------------

const STATIONS = [
  { id: 'studio', label: 'Studio' },
  { id: 'story', label: 'Story' },
  { id: 'bible', label: 'Bible' },
  { id: 'scenes', label: 'Scenes' },
  { id: 'shots', label: 'Shots' },
  { id: 'queue', label: 'Warteschlange' },
  { id: 'clips', label: 'Clips' },
  { id: 'quality', label: 'Qualitaet' },
  { id: 'edit', label: 'Schnitt' },
  { id: 'film', label: 'Film' },
  { id: 'log', label: 'Log' },
];

function stageList() {
  const fromView = S.view && Array.isArray(S.view.stages) ? S.view.stages : null;
  const fromOv = S.overview && Array.isArray(S.overview.stages) ? S.overview.stages : null;
  return (fromView && fromView.length) ? fromView : (fromOv || []);
}

// Stage ids and station ids are two different vocabularies.
//
// `Stage::wire()` in the core sends `storyboard`, `estimating`,
// `awaiting_approval`, `rendering`, `reviewing`, `assembling`,
// `delivering`. The left rail uses `scenes`, `shots`, `queue`, `clips`,
// `edit`, `film`. This function is the only translation between them,
// and it had drifted: it still matched `scenes`/`shots`/`assembly`/
// `delivered`, which the core has not sent for a while, so every stage
// from rendering onward fell through to the Studio tab. Opening a film
// that was rendering showed the briefing — the production looked idle at
// the exact moment it was spending money.
//
// The legacy aliases are kept below the real ids so a hand-built fixture
// or an older view still lands somewhere sensible instead of the default.
function stationForStage(stage) {
  const s = String(stage || '');
  if (s === 'intake') return 'studio';
  if (s === 'planning') return 'story';
  if (s === 'bible') return 'bible';
  if (s === 'storyboard') return 'scenes';
  if (s === 'estimating') return 'shots';
  if (s === 'awaiting_approval') return 'studio';
  if (s === 'rendering') return 'queue';
  if (s === 'reviewing') return 'clips';
  if (s === 'assembling') return 'edit';
  if (s === 'delivering' || s === 'complete') return 'film';
  // Paused and halted are states, not stations: the work stays where the
  // user can act on it, and `renderProgress` already shows why it stopped.
  if (s === 'paused' || s === 'halted') return 'studio';
  // Legacy aliases.
  if (s === 'story') return 'story';
  if (s === 'scenes') return 'scenes';
  if (s === 'shots' || s === 'continuity' || s === 'costing') return 'shots';
  if (s === 'approval') return 'studio';
  if (s === 'generating') return 'queue';
  if (s === 'review') return 'clips';
  if (s === 'assembly') return 'edit';
  if (s === 'delivered') return 'film';
  return 'studio';
}

async function openProject(id) {
  if (S.busy) return;
  S.busy = true;
  try {
    adopt(await invoke('milo_studio_project_get', { projectId: Number(id) }));
  } catch (e) {
    notice('The production could not be opened: ' + sErr(e));
  } finally {
    S.busy = false;
    renderBar();
  }
}

async function reopen() {
  if (S.projectId === null) return;
  try {
    const view = await invoke('milo_studio_project_get', { projectId: Number(S.projectId) });
    const fp = fingerprint(view);
    if (fp === S.fingerprint) return;
    adopt(view);
  } catch (_) {}
}

function adopt(view) {
  if (!view || typeof view !== 'object') return;
  const changedProject = Number(pick(view, 'id')) !== Number(S.projectId);
  S.view = view;
  if (changedProject) {
    S.clips.clear();
    S.plan = null;
    S.station = stationForStage(view.stage);
  }
  S.projectId = Number(pick(view, 'id'));
  S.fingerprint = fingerprint(view);
  renderAll();
  startPolling();
}

function fingerprint(v) {
  const shots = (v.shots || []).map((s) => [
    s.id, s.state, s.qaState, s.assetId, s.approved, s.locked,
    s.attempts, s.chargedMicros, s.progress, s.canRegenerate,
    // The reason belongs in the fingerprint too: it can change while the
    // answer stays "no" - a shot that was locked AND in a running
    // production says "locked" first, and after unlocking it says "the
    // production is running" - and a button that keeps the old reason
    // points at the wrong thing.
    s.canRegenerateReason,
  ].join(':')).join('|');
  const edit = v.edit || {};
  return [
    v.stage, v.runState, v.autonomy, v.bibleVersion,
    v.budgetCeilingMicros, v.spentMicros, v.heldMicros, v.estimatedMicros,
    v.blockedReason, v.errorMessage, v.canRun, v.canExport, v.exportBlockedReason,
    (v.scenes || []).length, (v.activity || []).length,
    edit.state, edit.outputPath, edit.verified, shots,
  ].join('~');
}

function renderAll() {
  renderProjects();
  renderBar();
  renderProgress();
  renderStages();
  renderStation();
  renderInspector();
  renderMiniBudget();
}

function runState() {
  return S.view ? String(pick(S.view, 'runState') || '') : '';
}

function isLiveShot(shot) {
  return LIVE_STATES.indexOf(String(shot.state || '')) !== -1;
}

function isSettled(state) {
  return SETTLED_STATES.indexOf(String(state || '')) !== -1;
}

function renderBar() {
  const title = $('ms-title');
  const sub = $('ms-sub');
  const rs = $('ms-run-state');
  const run = $('ms-run');
  const pause = $('ms-pause');
  const v = S.view;

  if (!v) {
    title.textContent = 'No production';
    title.removeAttribute('contenteditable');
    sub.textContent = 'One sentence is enough. MYLO Studios writes a film from it - shot by shot, inside the budget.';
    rs.hidden = true;
    run.disabled = true;
    pause.disabled = true;
    return;
  }

  if (title.getAttribute('contenteditable') !== 'true') title.textContent = v.title || 'Untitled';
  sub.textContent = (v.stageLabel || v.stage || '-') + ' | ' + (v.runStateLabel || runState() || '-') +
    ' | ' + (v.aspectRatio || '16:9') + ' | ' + (v.resolution || '-') + ' | ' + num(v.frameRate, 0) + ' fps';

  const st = runState();
  rs.hidden = false;
  rs.textContent = v.runStateLabel || st || '-';
  // `waiting_approval` is the RunStatus wire id (`awaiting_approval` is
  // the STAGE id). Matching the stage spelling here meant a run stopped
  // for approval never got the blocked styling — the one state where the
  // user has to act looked like an ordinary paused run.
  rs.className = 'ms-run' + (st === 'running' ? ' live' : (st === 'waiting_approval' || st === 'blocked' ? ' blocked' : ''));

  run.disabled = S.busy || st === 'running' || v.needsApproval === true || v.canRun !== true;
  run.title = v.needsApproval === true
    ? 'The production is waiting for your approval in the note above.'
    : (st === 'running'
      ? 'The production is running right now. Pause it first.'
      : (v.canRun === true ? 'Produce, or continue a run'
        // The backend's own reason, and only then a generic sentence. The
        // window used to stop at the generic one, so a production that had
        // stopped with a recorded cause showed "cannot run right now" and
        // not the cause.
        : (v.blockedReason || v.errorMessage || 'The production cannot run right now')));
  pause.disabled = S.busy || st !== 'running';
}

function renderProgress() {
  const host = $('ms-progress');
  clear(host);
  const v = S.view;
  if (!v) { host.className = 'ms-progress'; return; }

  if (v.errorMessage) host.appendChild(note(v.errorMessage, 'Error: '));

  if (v.needsApproval) {
    const bar = el('div', 'ms-note act');
    const t = el('span');
    t.appendChild(el('b', null, 'Waiting for your approval. '));
    t.appendChild(document.createTextNode(
      v.pendingApprovalMicros !== undefined && v.pendingApprovalMicros !== null
        ? ' Reserviert dafuer: ' + euro(v.pendingApprovalMicros) + '.'
        : (String(v.stage || '') === 'delivering'
          ? ' The edit is ready; after the approval the film is rendered and checked.'
          : ' Only then are shots produced.')));
    bar.appendChild(t);
    bar.appendChild(btn('Approve', () => control('approve', 'Approved. The production is rendering now.'), 'solid'));
    host.appendChild(bar);
  }

  if (v.blockedReason) {
    const bar = el('div', 'ms-note act');
    const t = el('span');
    t.appendChild(el('b', null, 'Blocked: '));
    t.appendChild(document.createTextNode(String(v.blockedReason)));
    bar.appendChild(t);
    if (runState() !== 'running') bar.appendChild(btn('Resume', () => control('resume', 'Resume. The run continues from the last checkpoint.'), 'solid'));
    host.appendChild(bar);
  }

  const total = num(v.shotsTotal, 0);
  if (!total) { host.className = 'ms-progress'; return; }

  host.className = 'ms-progress on';
  const top = el('div', 'ms-progress-top');
  const left = el('span');
  left.appendChild(el('b', null, num(v.shotsDone, 0) + ' / ' + total));
  left.appendChild(document.createTextNode(' shots approved'));
  top.appendChild(left);

  const bits = [];
  if (num(v.shotsRunning, 0)) bits.push(num(v.shotsRunning, 0) + ' in progress');
  if (num(v.shotsFailed, 0)) bits.push(num(v.shotsFailed, 0) + ' fehlgeschlagen');
  if (num(v.shotsReview, 0)) bits.push(num(v.shotsReview, 0) + ' in Pruefung');
  top.appendChild(el('span', null, bits.join(' | ')));
  host.appendChild(top);
  host.appendChild(meter(num(v.shotsDone, 0) / total, true));
}

function renderStages() {
  const host = clear($('ms-stages'));
  if (!S.view) return;
  const v = S.view;
  const shots = v.shots || [];
  const counts = {
    bible: (v.characters && v.characters.length ? 1 : 0) || null,
    scenes: num(v.sceneCount, 0) || null,
    shots: num(v.shotsTotal, 0) || null,
    queue: num(v.shotsRunning, 0) || null,
    clips: num(v.shotsApproved, 0) || null,
    quality: num(v.shotsReview, 0) || null,
  };

  STATIONS.forEach((st, i) => {
    const b = el('button', 'ms-stage-btn');
    b.type = 'button';
    b.setAttribute('role', 'tab');
    // The current station is marked by `aria-selected`, and the
    // stylesheet reads exactly that. A second marker class for the same
    // fact would be a second place to keep in step, and nothing reads
    // it.
    b.setAttribute('aria-selected', String(st.id === S.station));
    b.appendChild(el('span', 'idx', String(i + 1)));
    b.appendChild(el('span', 'lbl', st.label));
    const c = counts[st.id];
    if (c) b.appendChild(el('span', 'ct', String(c)));
    b.addEventListener('click', () => { S.station = st.id; renderStages(); renderStation(); });
    host.appendChild(b);
  });
}

// A station rebuild must not restart the clip the user is watching.
//
// The live poll re-renders the whole station whenever the view changes,
// and while a production is running the view changes every couple of
// seconds. A rebuilt `<video>` is a NEW element, and a new element
// starts at zero, so a clip could not be watched while the production
// that made it was still running. The position is carried across the
// rebuild instead.
//
// The clip is identified by its asset id, which the grid puts on the
// element as `data-asset`.
function capturePlayingClips() {
  const out = [];
  for (const v of document.querySelectorAll('#ms-stage video[data-asset]')) {
    // A clip the user PAUSED at 30s has a position worth keeping too, so
    // the paused state is recorded as well and only a clip that was
    // actually playing is resumed.
    if (v.currentTime > 0) {
      out.push({ asset: v.dataset.asset, time: v.currentTime, playing: !v.paused });
    }
  }
  return out;
}

// The seek happens before the play, and the play is a request: the click
// that started the clip belonged to the element that is being replaced,
// so the browser may refuse it under its autoplay policy. If it does,
// the frame the user was on is still on screen.
//
// A freshly built element has no metadata yet, and a seek on such an
// element is dropped. So the seek waits for the metadata and the play
// follows it.
function restorePlayingClips(saved) {
  if (!saved.length) return;
  for (const s of saved) {
    for (const v of document.querySelectorAll('#ms-stage video[data-asset]')) {
      if (v.dataset.asset !== s.asset) continue;
      const resume = () => {
        try { v.currentTime = s.time; } catch (_) { }
        if (!s.playing) return;
        const p = v.play();
        if (p && typeof p.catch === 'function') p.catch(() => { });
      };
      if (v.readyState >= 1) resume();
      else v.addEventListener('loadedmetadata', resume, { once: true });
      break;
    }
  }
}

function renderStation() {
  const playing = capturePlayingClips();
  const host = clear($('ms-stage'));
  if (!S.view) {
    host.appendChild(empty('No production is open.', 'Create a production on the left.'));
    host.appendChild(btn('New production', openNewModal, 'solid'));
    return;
  }
  const fn = RENDER[S.station] || RENDER.studio;
  try {
    host.appendChild(fn());
    restorePlayingClips(playing);
  } catch (e) {
    host.appendChild(note('The view could not be built: ' + sErr(e)));
  }
}

// ---------------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------------

async function runProduction(regenerate) {
  if (!S.view || S.busy) return;

  const hasWork = !!(S.view.logline
    || num(S.view.bibleVersion, 0) > 0
    || num(S.view.sceneCount, 0) > 0
    || num(S.view.shotsTotal, 0) > 0);

  // A production that already has a plan resumes from that document. Asking
  // the planner again would charge for a second plan and could replace the
  // film the user is already making. Only "Replan" sets `regenerate`.
  if (hasWork && !regenerate) {
    await control('resume', 'The production keeps running. The checkpoint is kept.');
    return;
  }

  S.busy = true;
  renderBar();
  try {
    const r = await invoke('milo_studio_plan', {
      projectId: Number(S.projectId),
      regenerate: !!regenerate,
    });

    const issues = (r && Array.isArray(r.issues)) ? r.issues : [];
    const declined = !!(r && r.reason);
    const plan = (r && pick(r, 'plan')) ? r.plan : null;

    if (issues.length || declined || !plan) {
      S.plan = null;
      if (issues.length) {
        notice('Plan created, with ' + issues.length + ' Objections are welcome. See the Story station.', 9000);
      } else if (declined) {
        notice(String(r && r.reason), 12000);
      } else {
        notice('The plan could not be created.', 10000);
      }
      await reopen();
      await refreshOverviewQuiet();
      return;
    }

    // Preview, not a run. "Uebernehmen" in the Story station writes the
    // bible and starts the driver; no render is authorised before that click.
    S.plan = plan;
    S.station = 'story';
    renderAll();
    notice('The plan and the price are here. Only "Apply" releases the first render.', 10000);
    await refreshOverviewQuiet();
  } catch (e) {
    notice('Create the plan: ' + sErr(e));
    await refreshOverviewQuiet();
  } finally {
    S.busy = false;
    renderBar();
  }
}

async function applyPlan() {
  if (!S.view || S.busy) return;
  S.busy = true;
  try {
    const v = await invoke('milo_studio_plan_apply', { projectId: Number(S.projectId) });
    S.plan = null;
    adopt(v);
    await refreshOverviewQuiet();
    notice('Plan applied. The production continues its run.', 6000);
  } catch (e) {
    notice('Apply the plan: ' + sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

async function pauseProduction() {
  await control('pause', 'Paused. The checkpoint is kept - Resume continues where it stopped.');
}

async function control(action, okMsg) {
  if (!S.view || S.busy) return;
  S.busy = true;
  try {
    const v = await invoke('milo_studio_control', { projectId: Number(S.projectId), action });
    if (v) adopt(v);
    await refreshOverviewQuiet();
    if (okMsg) notice(okMsg, 8000);
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

/** Most mutating commands return the refreshed project document. */
async function act(cmd, args, okMsg) {
  if (S.busy) return;
  S.busy = true;
  try {
    const v = await invoke(cmd, Object.assign({ projectId: Number(S.projectId) }, args || {}));
    if (v && typeof v === 'object' && v.id) adopt(v);
    else await reopen();
    await refreshOverviewQuiet();
    if (okMsg) notice(okMsg, 5000);
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

function beginRename() {
  if (!S.view) return;
  const t = $('ms-title');
  t.setAttribute('contenteditable', 'true');
  t.focus();
  const sel = window.getSelection();
  if (sel && t.firstChild) sel.selectAllChildren(t);
}

function commitRename() {
  const t = $('ms-title');
  if (t.getAttribute('contenteditable') !== 'true') return;
  t.removeAttribute('contenteditable');
  const next = (t.textContent || '').trim();
  if (!next || next === String(pick(S.view, 'title') || '')) { renderBar(); return; }
  act('milo_studio_project_settings', { title: next });
}

function openNewModal() {
  $('ms-new-error').hidden = true;
  $('ms-new-modal').hidden = false;
  $('ms-new-brief').focus();
}

function closeNewModal() {
  $('ms-new-modal').hidden = true;
}

async function submitNew() {
  if (S.creating) return;
  const err = $('ms-new-error');
  err.hidden = true;

  const title = $('ms-new-name').value.trim() || 'Untitled';
  const brief = $('ms-new-brief').value.trim();
  if (!brief) {
    err.hidden = false;
    err.textContent = 'A creative direction is needed - one sentence is enough.';
    return;
  }
  // The engine refuses a brief under twelve characters at the intake stage.
  // Saying so here is the difference between a field the user fixes and a
  // production that is created only to halt on its first tick.
  if (brief.length < 12) {
    err.hidden = false;
    err.textContent = 'The creative direction is too short. One sentence of at least 12 characters is enough.';
    return;
  }

  const go = $('ms-new-go');
  go.disabled = true;
  S.creating = true;
  try {
    const r = await invoke('milo_studio_project_new', {
      title,
      brief,
      autonomy: $('ms-new-autonomy').value,
      targetDurationSecs: num($('ms-new-duration').value, 30),
      aspectRatio: $('ms-new-ratio').value,
      resolution: $('ms-new-res').value,
      budgetMicros: Math.round(Math.max(0, num($('ms-new-budget').value, 0)) * 1e6),
    });
    closeNewModal();
    $('ms-new-brief').value = '';
    $('ms-new-brief-count').textContent = '0 / ' + briefLimit();
    await refreshOverview();
    const id = Number(pick(r, 'id') || S.projectId);
    if (id) await openProject(id);
    notice('Production created. "Produce" creates the plan and names the price before anything is rendered.', 9000);
  } catch (e) {
    err.hidden = false;
    err.textContent = sErr(e);
  } finally {
    S.creating = false;
    go.disabled = false;
  }
}

async function deleteProject() {
  const title = String(pick(S.view, 'title') || 'this production');
  if (!window.confirm('Production "' + title + '" for real? The clips and the edit files disappear with it.')) return;
  if (S.busy) return;
  S.busy = true;
  try {
    await invoke('milo_studio_project_delete', { projectId: Number(S.projectId) });
    stopPolling();
    S.projectId = null;
    S.view = null;
    S.plan = null;
    S.fingerprint = '';
    await refreshOverview();
    renderAll();
    notice('The production was deleted.', 5000);
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

// ---------------------------------------------------------------------------
// POLLING
// ---------------------------------------------------------------------------

function startPolling() {
  stopPolling();
  const ms = runState() === 'running' ? LIVE_POLL_MS : IDLE_POLL_MS;
  const token = ++S.pollToken;
  S.liveTimer = setInterval(() => {
    if (token === S.pollToken) reopen();
  }, ms);
}

function stopPolling() {
  if (S.liveTimer) clearInterval(S.liveTimer);
  S.liveTimer = null;
  S.pollToken++;
}

// ---------------------------------------------------------------------------
// STATIONS
// ---------------------------------------------------------------------------

const RENDER = {};

RENDER.studio = function studio() {
  const w = el('div');
  const v = S.view;

  w.appendChild(el('h2', 'ms-head', 'Studio'));
  w.appendChild(el('p', 'ms-lede',
    'A production is an object of its own, with its own budget, its own cast and its own edit. ' +
    'The plan is made with the same model as the chat, the clip with Seedance 2.5 through the provider from the Video Studio.'));

  if (v.stageDetail) w.appendChild(note(v.stageDetail));

  const g = el('div');
  g.appendChild(el('div', 'ms-grp-t', 'Creative Idee'));
  g.appendChild(el('p', 'ms-prose', String(v.brief || '-')));

  if (v.logline) {
    const lg = el('div');
    lg.appendChild(el('div', 'ms-grp-t', 'Logline'));
    lg.appendChild(el('p', 'ms-prose', String(v.logline)));
    g.appendChild(lg);
  }
  if (v.synopsis) {
    const sy = el('div');
    sy.appendChild(el('div', 'ms-grp-t', 'Synopsis'));
    sy.appendChild(el('p', 'ms-prose', String(v.synopsis)));
    g.appendChild(sy);
  }
  w.appendChild(g);

  const m = el('div');
  m.appendChild(el('div', 'ms-grp-t', 'Frame'));
  m.appendChild(kvList([
    ['Genre', String(v.genre || '-')],
    ['Tone', String(v.tone || '-')],
    ['Target length', num(v.targetDurationSecs, 0) + ' s'],
    ['Format', String(v.aspectRatio || '-') + ' | ' + String(v.resolution || '-') + ' | ' + num(v.frameRate, 0) + ' fps'],
    ['Autonomy', String(v.autonomy || '-')],
    ['Bible', num(v.bibleVersion, 0) > 0 ? 'Version ' + v.bibleVersion : 'none yet'],
    ['Scenes', String(num(v.sceneCount, 0))],
    ['Shots', num(v.shotsTotal, 0) + ' (of which ' + num(v.shotsApproved, 0) + ' approved)'],
    ['Cost', euro(v.spentMicros) + ' of ' + euro(v.budgetCeilingMicros)],
  ]));
  w.appendChild(m);
  return w;
};

RENDER.story = function story() {
  const w = el('div');
  const v = S.view;
  w.appendChild(el('h2', 'ms-head', 'Story'));

  const p = S.plan;
  if (p) {
    const g = el('div', 'ms-note');
    g.appendChild(el('b', null, 'Proposal - not rendered yet. '));
    g.appendChild(document.createTextNode('Cost ' + euro(p.estimatedMicros) +
      ' for ' + num((p.shots || []).length, 0) + ' shots. Only "Apply" writes the bible.'));
    w.appendChild(g);

    if (p.logline) {
      const lg = el('div');
      lg.appendChild(el('div', 'ms-grp-t', 'Logline'));
      lg.appendChild(el('p', 'ms-prose', String(p.logline)));
      w.appendChild(lg);
    }
    if (p.genre || p.tone) {
      w.appendChild(kvList([['Genre', String(p.genre || '-')], ['Tone', String(p.tone || '-')],
        ['Bible', 'Version ' + num(p.bibleVersion, 0)]]));
    }

    if (Array.isArray(p.openQuestions) && p.openQuestions.length) {
      const q = el('div');
      q.appendChild(el('div', 'ms-grp-t', 'Open questions'));
      const ul = el('ul', 'ms-bullets');
      for (const x of p.openQuestions) ul.appendChild(el('li', null, String(x)));
      q.appendChild(ul);
      w.appendChild(q);
    }

    if (Array.isArray(p.scenes) && p.scenes.length) {
      const sg = el('div');
      sg.appendChild(el('div', 'ms-grp-t', 'Planned scenes'));
      for (const s of p.scenes) {
        const row = el('div', 'ms-shot');
        const h = el('div', 'ms-shot-h');
        h.appendChild(el('span', 'n', String(pick(s, 'key') || '')));
        h.appendChild(el('span', 't', String(pick(s, 'title') || 'Szene')));
        h.appendChild(el('span', 'd', num(pick(s, 'durationSecs'), 0) + ' s'));
        row.appendChild(h);
        const syn = pick(s, 'synopsis');
        if (syn) row.appendChild(el('p', 'ms-shot-p', String(syn)));
        sg.appendChild(row);
      }
      w.appendChild(sg);
    }

    const bar = el('div', 'ms-shot-f');
    bar.appendChild(btn('Uebernehmen', applyPlan, 'solid'));
    bar.appendChild(btn('Ausblenden', () => { S.plan = null; renderStation(); }));
    w.appendChild(bar);
    return w;
  }

  const done = v.logline || num(v.bibleVersion, 0) > 0 || num(v.sceneCount, 0) > 0;
  if (!done) {
    w.appendChild(empty('No story yet.',
      'It is written in the first production run from your creative idea - with the same model that also writes code. ' +
      'The plan is shown to you first, with prices, before anything is rendered.'));
    w.appendChild(btn('Create the plan', () => runProduction(true), 'solid'));
    return w;
  }

  if (v.logline) {
    const lg = el('div');
    lg.appendChild(el('div', 'ms-grp-t', 'Logline'));
    lg.appendChild(el('p', 'ms-prose', String(v.logline)));
    w.appendChild(lg);
  }
  if (v.synopsis) {
    const sy = el('div');
    sy.appendChild(el('div', 'ms-grp-t', 'Synopsis'));
    sy.appendChild(el('p', 'ms-prose', String(v.synopsis)));
    w.appendChild(sy);
  }
  w.appendChild(btn('Replan', () => {
    // A new plan is a new film. The backend drops the old storyboard and
    // every shot derived from it, so this is the one pre-production action
    // that needs an explicit yes once real work exists.
    if (num(v.shotsTotal, 0) > 0 && !window.confirm(
      'Replanning discards the storyboard and every setting of this production ' +
      '(the clips already paid for stay in the video library). Continue?')) return;
    runProduction(true);
  }));
  return w;
};

RENDER.bible = function bible() {
  const w = el('div');
  const v = S.view;
  w.appendChild(el('h2', 'ms-head', 'Production Bible'));
  w.appendChild(el('p', 'ms-lede',
    'The bible is the source of continuity. Every shot says which version it came from.'));

  const chars = Array.isArray(v.characters) ? v.characters : [];
  const locs = Array.isArray(v.locations) ? v.locations : [];

  if (!chars.length && !locs.length) {
    w.appendChild(empty('No bible yet.',
      'It is written as soon as a plan is applied. From then on every generation reads exactly this version.'));
    return w;
  }

  w.appendChild(note('Version ' + num(v.bibleVersion, 0), 'Bible '));

  if (chars.length) {
    const g = el('div');
    g.appendChild(el('div', 'ms-grp-t', 'Besetzung'));
    for (const c of chars) g.appendChild(namedCard(c));
    w.appendChild(g);
  }
  if (locs.length) {
    const g = el('div');
    g.appendChild(el('div', 'ms-grp-t', 'Orte'));
    for (const l of locs) g.appendChild(namedCard(l));
    w.appendChild(g);
  }
  return w;
};

function namedCard(n) {
  const card = el('div', 'ms-card');
  const h = el('div', 'ms-card-h');
  h.appendChild(el('span', 't', String(pick(n, 'name') || pick(n, 'key') || '-')));
  // The key is an identifier, not a second heading. `ms-sm` is the
  // stylesheet's own "small and dim" class; the key used to carry a
  // class of its own that no rule matched.
  h.appendChild(el('span', 'ms-sm', String(pick(n, 'key') || '')));
  card.appendChild(h);
  const d = pick(n, 'description');
  if (d) card.appendChild(el('p', 'ms-card-b', String(d)));
  return card;
}

RENDER.scenes = function scenes() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Scenes'));
  const list = S.view.scenes || [];
  if (!list.length) {
    w.appendChild(empty('No scenes yet.', 'The director agent breaks the script into scenes with an intention of their own.'));
    return w;
  }

  for (const sc of list) {
    const block = el('div', 'ms-scene');
    const h = el('div', 'ms-scene-h');
    h.appendChild(el('span', 'n', String(pick(sc, 'key') || sc.id || '?')));
    // The stylesheet's scene header expects a <strong> for the title and
    // an `ms-sm` for the duration, which is what puts the duration at
    // the end of the line. The title and the duration used to carry
    // classes of their own that no rule matched, so the header was three
    // undifferentiated spans.
    h.appendChild(el('strong', null, String(pick(sc, 'title') || 'Szene')));
    h.appendChild(el('span', 'ms-sm', num(pick(sc, 'durationSecs'), 0) + ' s'));
    block.appendChild(h);

    const meta = [];
    if (pick(sc, 'location')) meta.push('Ort: ' + String(pick(sc, 'location')));
    if (pick(sc, 'timeOfDay')) meta.push(String(pick(sc, 'timeOfDay')));
    if (pick(sc, 'mood')) meta.push(String(pick(sc, 'mood')));
    if (meta.length) block.appendChild(el('p', 'ms-hint', meta.join(' | ')));

    const intent = pick(sc, ['purpose', 'synopsis']);
    if (intent) block.appendChild(el('p', 'ms-scene-intent', String(intent)));

    const own = Array.isArray(sc.shots) ? sc.shots : [];
    if (own.length) {
      const box = el('div', 'ms-shots');
      for (const s of own) box.appendChild(shotRow(s));
      block.appendChild(box);
    } else {
      block.appendChild(el('p', 'ms-hint', 'No shots planned yet.'));
    }
    w.appendChild(block);
  }
  return w;
};

function shotRow(shot) {
  const state = String(shot.state || '');
  const row = el('div', 'ms-shot');
  // The stylesheet reads these three attributes off the row: a failed
  // shot gets a stronger border, a locked shot a different one, and a
  // selected shot a raised background. The classes that used to carry
  // these facts had no rules, so a failed shot looked like a pending
  // one.
  row.dataset.state = state;
  if (shot.approved) row.dataset.selected = 'true';
  if (shot.locked) row.dataset.locked = 'true';

  const h = el('div', 'ms-shot-h');
  h.appendChild(el('span', 'n', '#' + num(shot.ordinal, num(pick(shot, 'shotKey'), 0))));
  h.appendChild(el('span', 't', shot.purpose || 'Shot'));
  h.appendChild(el('span', 'd', num(shot.durationSecs, 0) + ' s'));
  h.appendChild(pill(shot.stateLabel || state || '-', isLiveShot(shot) ? 'on' : 'hollow'));
  if (shot.approved) h.appendChild(pill('approved', 'on'));
  if (shot.locked) h.appendChild(pill('locked', ''));
  row.appendChild(h);

  if (shot.prompt) row.appendChild(el('p', 'ms-shot-p', shot.prompt));

  const craft = [];
  if (shot.framing) craft.push('Framing: ' + shot.framing);
  if (shot.lighting) craft.push('Licht: ' + shot.lighting);
  if (shot.audioIntent) craft.push('Ton: ' + shot.audioIntent);
  if (craft.length) row.appendChild(el('p', 'ms-hint', craft.join(' | ')));

  if (shot.errorMessage) row.appendChild(el('div', 'ms-clip-e', 'Error: ' + shot.errorMessage));
  if (shot.jobId) row.appendChild(el('p', 'ms-hint', 'Job ' + shot.jobId + ' at the provider'));

  if (isLiveShot(shot)) {
    // The provider reports no percentage here. A null progress means the
    // window says so instead of drawing a bar that implies one.
    if (shot.progress === null || shot.progress === undefined) {
      const bar = el('div', 'ms-meter');
      for (let i = 0; i < 20; i++) bar.appendChild(el('i', 'ms-seg on'));
      row.appendChild(bar);
      row.appendChild(el('p', 'ms-hint', 'The provider reports no progress for this job.'));
    } else {
      row.appendChild(meter(num(shot.progress, 0) / 100));
      row.appendChild(el('p', 'ms-hint', num(shot.progress, 0) + ' % reported by the provider.'));
    }
  }

  row.appendChild(shotActions(shot));
  return row;
}

function shotActions(shot) {
  const bar = el('div', 'ms-shot-f');
  const id = Number(shot.id);
  // The engine holds the shot list it is reviewing. A human verdict written
  // into that window would be overwritten by the review's stale copy, so the
  // backend refuses decisions and reworks while the run is live. The buttons
  // say the same thing instead of offering a click that will bounce.
  const running = runState() === 'running';
  const pausedHint = 'The production is running right now. Pause it first, then decide.';

  if (shot.assetId) {
    bar.appendChild(btn('Watch the clip', () => { S.station = 'clips'; renderStages(); renderStation(); },
      '', 'Open in the clip overview'));
  }

  if (!shot.approved && shot.assetId) {
    const decide = btn('Approve', () =>
      act('milo_studio_shot_decide', { shotId: id, decision: 'approve' }), '', 'Shot freigeben');
    decide.disabled = running;
    if (running) decide.title = pausedHint;
    bar.appendChild(decide);
  } else if (shot.approved) {
    const undo = btn('Withdraw the approval', () =>
      act('milo_studio_shot_decide', { shotId: id, decision: 'reject' }), '', 'Back to the review');
    undo.disabled = running;
    if (running) undo.title = pausedHint;
    bar.appendChild(undo);
  }

  // `canRegenerate` and `canRegenerateReason` come from the backend, and
  // the reason is the backend's OWN - the same text the command would have
  // refused with. The window used to guess one reason for every cause
  // ("the budget or the retry limit"), so a locked shot claimed to be about
  // the budget, and a production that had used up its revision rounds
  // claimed the same thing. A wrong reason sends the user to the wrong
  // field.
  const regen = btn('Regenerate', () =>
    act('milo_studio_shot_regenerate', { shotId: id }, 'Regeneration requested.'));
  regen.disabled = shot.canRegenerate === false;
  if (shot.canRegenerate === false) {
    regen.title = shot.canRegenerateReason
      || 'This production cannot regenerate this shot right now.';
  }
  bar.appendChild(regen);

  const lockBtn = btn(shot.locked ? 'Unlock' : 'Lock', () =>
    act('milo_studio_shot_lock', { shotId: id, locked: !shot.locked }), '',
    shot.locked ? 'Release again for changes' : 'Protect against accidental overwriting');
  // Locking a shot without a clip would exclude it from every future render
  // and leave the production waiting on it forever.
  lockBtn.disabled = !shot.locked && !shot.assetId;
  if (lockBtn.disabled) lockBtn.title = 'Erst erzeugen, dann sperren.';
  bar.appendChild(lockBtn);

  const money = [];
  money.push('Versuch ' + num(shot.attempts, 0));
  if (num(shot.chargedMicros, 0) > 0) money.push('berechnet ' + euro(shot.chargedMicros));
  else if (num(shot.quotedMicros, 0) > 0) money.push('kalkuliert ' + euro(shot.quotedMicros));
  if (num(shot.bibleVersion, 0) > 0) money.push('Bible v' + shot.bibleVersion);
  bar.appendChild(el('span', 'ms-hint', money.join(' | ')));
  return bar;
}

RENDER.shots = function shotsStation() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Shots'));
  w.appendChild(el('p', 'ms-lede',
    'Every shot carries the prompt that produced it and the state it is really in.'));
  const shots = S.view.shots || [];
  if (!shots.length) {
    w.appendChild(empty('No shot list yet.', 'It is written as soon as a plan is applied.'));
    return w;
  }
  const box = el('div', 'ms-shots');
  for (const s of shots) box.appendChild(shotRow(s));
  w.appendChild(box);
  return w;
};

RENDER.queue = function queue() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Warteschlange'));
  w.appendChild(el('p', 'ms-lede',
    'Every row is a real job at the provider. What is written here is written there too - ' +
    'and what is missing there is not invented here.'));

  const all = S.view.shots || [];
  const open = all.filter((s) => !isSettled(s.state));
  if (!open.length) {
    w.appendChild(all.length
      ? el('p', 'ms-hint', 'Nothing is waiting at the moment. ' + all.length + ' shots are finished.')
      : empty('Nothing in progress.', 'As soon as the production produces shots, they appear here.'));
    return w;
  }

  for (const s of open) w.appendChild(shotRow(s));
  return w;
};

RENDER.clips = function clips() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Clips'));
  const shots = (S.view.shots || []).filter((s) => s.assetId);
  if (!shots.length) {
    w.appendChild(empty('No clips yet.', 'A clip exists only when the provider returns a real one.'));
    return w;
  }

  const grid = el('div', 'ms-clips');
  const ratio = String(S.view.aspectRatio || '16:9');
  const ratioCls = RATIO_CLASS[ratio] || 'ar-169';

  for (const s of shots) {
    // The row, not the picture. `.ms-shot` is the two-half row the
    // storyboard already uses - the text in the wide column, the
    // picture in the narrow one - and its column order is
    // `minmax(0, 1fr) auto`, so the text comes first.
    const card = el('div', 'ms-shot');
    // The stylesheet reads `data-selected` off the row, the same way it
    // does for a shot.
    if (s.approved) card.dataset.selected = 'true';

    const body = el('div', 'ms-clip-b');
    const t = el('div', 'ms-clip-t');
    t.appendChild(el('span', 'n', '#' + num(s.ordinal, num(s.shotKey, 0))));
    t.appendChild(el('span', 't', s.purpose || 'Shot'));
    body.appendChild(t);

    const f = el('div', 'ms-clip-f');
    f.appendChild(pill(s.stateLabel || s.state || '-', s.approved ? 'on' : 'hollow'));
    f.appendChild(pill('QA ' + (s.qaLabel || s.qaState || '-'), s.qaState === 'pass' ? 'on' : ''));
    body.appendChild(f);

    if (num(s.chargedMicros, 0) > 0) {
      body.appendChild(el('div', 'ms-clip-e',
        num(s.durationSecs, 0) + ' s | berechnet ' + euro(s.chargedMicros)));
    }
    body.appendChild(shotActions(s));
    card.appendChild(body);

    // The picture half, second, so it lands in the narrow column.
    //
    // The VIDEO carries the video styling - the aspect ratio, the crop,
    // the black behind the letterbox - because `object-fit` and
    // `aspect-ratio` on the wrapping div do nothing for a video inside
    // it. With the class on the div, the video was laid out at its own
    // 1280x720 and spilled out of a 320px column: measured in a browser,
    // it overflowed its holder and gave the page a horizontal scrollbar.
    const holder = el('div', 'ms-clip-media');
    const v = document.createElement('video');
    v.className = 'ms-clip ' + ratioCls;
    v.controls = true;
    v.preload = 'metadata';
    v.playsInline = true;
    // The asset id, not the data: URL, is what identifies this clip
    // across a station rebuild. The URL is tens of megabytes; comparing
    // those is not something to do on every poll tick.
    v.dataset.asset = String(s.assetId);
    holder.appendChild(v);
    const url = clipUrl(Number(s.assetId), v);
    if (url) v.src = url;
    card.appendChild(holder);

    grid.appendChild(card);
  }
  w.appendChild(grid);
  return w;
};

// Resolve a clip to a playable URL.
//
// The bytes arrive over IPC, so the first call is necessarily a miss:
// the element is created empty and the data comes back later. Two
// things could fill it in then, and only one of them works.
//
// A re-render does not: `reopen()` short-circuits when the view's
// fingerprint is unchanged, and a clip becoming available changes
// nothing in that fingerprint - the shot's state and asset id were
// already what they are. So the element that was created without a
// `src` stayed without one, and the clip never played. It only appeared
// to work because some unrelated state change - the user approving the
// shot, a QA update - re-rendered the grid later and hit the cache.
//
// So the element that asked for the clip is the element that gets the
// result. It is handed in and updated in place, which also means the
// clip is not re-fetched and an already-playing clip is not reset.
// Data URLs hold the whole clip in memory. A twelve-shot film would otherwise
// keep hundreds of megabytes alive for as long as the window is open, so the
// cache is bounded. Evicting a URL does not interrupt a video that is already
// playing: the element owns its own reference to the string.
const CLIP_CACHE_MAX = 6;

function rememberClip(assetId, url) {
  if (S.clips.has(assetId)) S.clips.delete(assetId);
  S.clips.set(assetId, url);
  while (S.clips.size > CLIP_CACHE_MAX) {
    const oldest = S.clips.keys().next();
    if (oldest.done) break;
    S.clips.delete(oldest.value);
  }
}

function clipUrl(assetId, target) {
  if (S.clips.has(assetId)) {
    const cached = S.clips.get(assetId);
    // A cached empty string is a remembered 404, not a clip. Returning it
    // silently left a black <video> behind on every re-render instead of
    // the dashed \"file is gone\" box the stylesheet has for this case.
    if (!cached) {
      if (target) showVoidClip(target);
      return null;
    }
    if (target) target.removeAttribute('data-state');
    return cached;
  }
  // The bytes are on their way. The stylesheet has a state for that
  // (`data-state="loading"`), and using it is the difference between
  // "the clip is coming" and "there is no clip here".
  if (target) target.setAttribute('data-state', 'loading');
  invoke('milo_studio_asset_bytes', { assetId })
    .then((r) => {
      const url = r && r.base64
        ? 'data:' + (r.mime || 'video/mp4') + ';base64,' + r.base64
        : '';
      rememberClip(assetId, url);
      // `isConnected` guards the case where the shot was re-rendered
      // away while the bytes were in flight; the new element picks the
      // clip up from the cache on its own.
      if (url && target && target.isConnected) {
        target.src = url;
        target.removeAttribute('data-state');
      } else if (!url && target && target.isConnected) {
        showVoidClip(target);
      }
    })
    .catch(() => {
      // A transport failure is not proof that the file is gone, so it is not
      // remembered as one. The grid is not rebuilt unless the view changes,
      // so this does not turn into a fetch loop.
      if (target && target.isConnected) showVoidClip(target);
    });
  return null;
}

// The clip's file is gone.
//
// The stylesheet has a statement for this - a dashed box that says so -
// and it exists because a black rectangle would look like a black frame:
// a viewer would read it as a rendered shot rather than as a failure.
// It was never used, so a missing clip showed as an empty black box.
function showVoidClip(target) {
  const holder = target.parentElement;
  if (!holder) return;
  const v = el('div', 'ms-void');
  v.appendChild(el('div', null, 'This file does not exist any more.'));
  holder.replaceChild(v, target);
}

RENDER.quality = function quality() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Qualitaet'));
  w.appendChild(el('p', 'ms-lede',
    'A verdict that could not be produced is "unknown" - not "passed".'));

  const shots = S.view.shots || [];
  if (!shots.length) {
    w.appendChild(empty('No shots yet.', 'Quality is checked as soon as shots exist.'));
    return w;
  }

  const buckets = new Map();
  for (const s of shots) {
    const k = String(s.qaLabel || s.qaState || 'unknown');
    if (!buckets.has(k)) buckets.set(k, []);
    buckets.get(k).push(s);
  }

  for (const [label, group] of buckets) {
    const g = el('div', 'ms-grp');
    g.appendChild(el('div', 'ms-grp-t', label + ' - ' + group.length));
    for (const s of group) {
      const row = el('div', 'ms-shot');
      const h = el('div', 'ms-shot-h');
      h.appendChild(el('span', 'n', '#' + num(s.ordinal, num(s.shotKey, 0))));
      h.appendChild(el('span', 't', s.purpose || 'Shot'));
      h.appendChild(pill(s.qaLabel || '-', s.qaState === 'pass' ? 'on' : ''));
      row.appendChild(h);
      if (num(s.bibleVersion, 0) > 0) row.appendChild(el('p', 'ms-hint', 'Aus Bible-Version ' + s.bibleVersion));
      g.appendChild(row);
    }
    w.appendChild(g);
  }
  return w;
};

RENDER.edit = function edit() {
  const w = el('div');
  const v = S.view;
  w.appendChild(el('h2', 'ms-head', 'Schnitt'));

  if (v.toolchainReady === false) {
    w.appendChild(note('ffmpeg was not found. The edit plan is saved, but no file is produced - ' +
      'and no placeholder file that pretends a film exists.'));
  }

  const e = v.edit;
  if (!e) {
    w.appendChild(empty('No edit plan yet.',
      'The plan is made from the approved clips. Shots without an approval are not rendered.'));
    const b = btn('Render the film', assemble, 'solid');
    b.disabled = v.canExport !== true;
    // The EXPORT's own reason. The production's `blockedReason` is a
    // different problem, and putting it here sent the user to a completely
    // different field.
    if (v.canExport !== true) b.title = v.exportBlockedReason || 'There is no approved, rendered clip yet.';
    w.appendChild(b);
    return w;
  }

  w.appendChild(note(ago(e.createdAt) + ' produced.',
    (e.stateLabel || e.state || '-') + ' - '));

  if (e.errorMessage) w.appendChild(note(e.errorMessage, 'Error: '));

  w.appendChild(kvList([
    ['Clips', num(e.clipCount, 0)],
    ['Laenge', num(e.durationSecs, 0).toFixed(2) + ' s'],
    ['Output', String(e.outputPath || '-')],
    ['Groesse', fmtBytes(e.outputBytes)],
    ['Geprueft', e.verified ? 'ja' : 'no'],
  ]));

  const bar = el('div', 'ms-shot-f');
  const b = btn('Render again', assemble, 'solid');
  b.disabled = v.canExport !== true;
  // The EXPORT's own reason, not the production's.
  if (v.canExport !== true) b.title = v.exportBlockedReason || 'Export is not possible right now.';
  bar.appendChild(b);
  w.appendChild(bar);
  return w;
};

async function assemble() {
  if (S.busy) return;
  S.busy = true;
  try {
    const r = await invoke('milo_studio_export', { projectId: Number(S.projectId) });
    await reopen();
    if (r && r.ok) {
      notice('Film rendered: ' + num(r.durationSecs, 0).toFixed(2) + ' s, ' +
        fmtBytes(r.outputBytes) + '. Saved under ' + r.outputPath, 12000);
    } else {
      const why = (r && (r.reason || '')) || ((r && r.findings) || []).join(' ') || 'see the Edit station.';
      notice('The edit is not complete: ' + why, 14000);
    }
  } catch (e) {
    notice('Schnitt: ' + sErr(e), 12000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

RENDER.film = function film() {
  const w = el('div');
  const v = S.view;
  const e = v.edit || {};
  w.appendChild(el('h2', 'ms-head', 'Film'));

  const out = v.outputPath || e.outputPath;
  const verified = v.renderVerified === true || e.verified === true;

  if (!out || !verified) {
    w.appendChild(empty('No finished film yet.',
      'A film exists only when the clips are approved, cut and the file has been checked. ' +
      'Until then nothing is shown here that would look like a result.'));
    if (out) {
      w.appendChild(note('An output file is recorded, but it did not pass the check. It is not delivered as a film.'));
    }
    const total = num(v.shotsTotal, 0);
    if (total) w.appendChild(el('p', 'ms-hint', num(v.shotsApproved, 0) + ' of ' + total + ' shots approved.'));
    return w;
  }

  w.appendChild(kvList([
    ['File', String(out)],
    ['Groesse', fmtBytes(e.outputBytes)],
    ['Duration', num(e.durationSecs, 0).toFixed(2) + ' s'],
    ['Clips', num(e.clipCount, 0)],
    ['Geprueft', 'ja'],
  ]));

  if (!v.deliveryApproved) {
    w.appendChild(note('The film is rendered, but not yet released as a delivery.'));
    w.appendChild(btn('Lieferung freigeben', () => control('approve', 'Released as a delivery.'), 'solid'));
  }
  return w;
};

RENDER.log = function log() {
  const w = el('div');
  w.appendChild(el('h2', 'ms-head', 'Log'));
  w.appendChild(el('p', 'ms-lede',
    'Every agent run, every error, every decision. That is the audit trail of the production.'));

  const acts = S.view.activity || [];
  if (!acts.length) {
    w.appendChild(empty('No entries yet.', 'The first production run writes its steps here.'));
    return w;
  }

  const box = el('div', 'ms-log');
  for (const a of acts) {
    const row = el('div', 'ms-log-row');
    row.appendChild(el('span', 'ms-log-kind', String(pick(a, 'kind') || '-')));
    const bd = el('div', 'ms-log-detail');
    const d = pick(a, 'detail');
    if (d) bd.appendChild(el('div', 'ms-sm', String(d).slice(0, 600)));
    row.appendChild(bd);
    row.appendChild(el('span', 'ms-log-time', ago(pick(a, 'at'))));
    box.appendChild(row);
  }
  w.appendChild(box);
  return w;
};

// ---------------------------------------------------------------------------
// INSPECTOR
// ---------------------------------------------------------------------------

function group(title) {
  const g = el('div', 'ms-grp');
  g.appendChild(el('div', 'ms-grp-t', title));
  return g;
}

function field(label, control, hint) {
  const f = el('div', 'ms-field');
  f.appendChild(el('label', null, label));
  f.appendChild(control);
  if (hint) f.appendChild(el('span', 'ms-hint', hint));
  return f;
}

function segControl(items, current, onPick) {
  const box = el('div', 'ms-seg-ctl');
  for (const it of items) {
    const val = String(pick(it, 'id') || it);
    const label = String(pick(it, 'label') || val);
    const b = el('button', null, label);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(val === current));
    b.addEventListener('click', () => { if (val !== current) onPick(val); });
    box.appendChild(b);
  }
  return box;
}

function numInput(value, fallback, min, max, onChange) {
  const i = el('input');
  i.type = 'number';
  i.min = String(min);
  i.max = String(max);
  i.value = String(num(value, fallback));
  i.addEventListener('change', () => {
    const n = Math.max(min, Math.min(max, num(i.value, fallback)));
    i.value = String(n);
    onChange(n);
  });
  return i;
}

function autonomyEntries() {
  const raw = (S.overview && S.overview.autonomyHelp) || [];
  const out = [];
  for (const entry of raw) {
    if (Array.isArray(entry)) out.push({ id: String(entry[0]), label: String(pick(entry[1], 'label') || entry[0]), help: String(pick(entry[1], 'help') || '') });
    else if (entry && typeof entry === 'object') out.push(entry);
  }
  return out;
}

function renderInspector() {
  const host = clear($('ms-insp-body'));
  if (!S.view) {
    host.appendChild(el('p', 'ms-hint', 'No production is open.'));
    return;
  }
  if (S.insp === 'agents') return inspectorAgents(host);
  if (S.insp === 'cost') return inspectorCost(host);
  inspectorControls(host);
}

function inspectorControls(host) {
  const v = S.view;
  const c = caps();

  // Autonomy. The vocabulary comes from the backend, so a mode the engine
  // does not have cannot be offered here.
  const g1 = group('Autonomy');
  const entries = autonomyEntries();
  const current = String(v.autonomy || '');
  const help = el('span', 'ms-hint',
    (entries.find((e) => String(e.id) === current) || {}).help || AUTONOMY_FALLBACK[current] || '');

  // The fallback must be the core's own set. It used to include `manual`,
  // which the core rejects — a button that could only produce an error.
  const list = entries.length ? entries
    : ['guided', 'supervised', 'autonomous'].map((id) => ({ id, label: id }));
  const seg = el('div', 'ms-seg-ctl');
  for (const e of list) {
    const b = el('button', null, e.label || e.id);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(String(e.id) === current));
    b.addEventListener('click', () => {
      if (String(e.id) === current) return;
      act('milo_studio_project_settings', { autonomy: String(e.id) });
    });
    b.addEventListener('mouseenter', () => { help.textContent = e.help || AUTONOMY_FALLBACK[e.id] || ''; });
    seg.appendChild(b);
  }
  g1.appendChild(field('Modus', seg));
  g1.appendChild(help);
  host.appendChild(g1);

  // Format. Only values the capability table offers are selectable.
  const g2 = group('Format');
  const ratios = Array.isArray(c.aspectRatios) ? c.aspectRatios : [];
  g2.appendChild(field('Seitenverhaeltnis',
    segControl(ratios, String(v.aspectRatio || ''),
      (val) => act('milo_studio_project_settings', { aspectRatio: val }))));
  g2.appendChild(field('Resolution',
    segControl(Array.isArray(c.resolutions) ? c.resolutions : [], String(v.resolution || ''),
      (val) => act('milo_studio_project_settings', { resolution: val }))));

  const dur = numInput(v.targetDurationSecs, 30, num(c.minDurationSecs, 4), num(c.maxDurationSecs, 600),
    (n) => act('milo_studio_project_settings', { targetDurationSecs: n }));
  g2.appendChild(field('Zieldauer (s)', dur));

  const audio = el('span', 'ms-hint');
  audio.textContent = c.supportsAudio === true
    ? ('Sound is produced with it. ' + String(c.audioNote || ''))
    : ('This model does not produce sound. ' + String(c.audioUnsupportedReason || ''));
  g2.appendChild(audio);
  g2.appendChild(el('span', 'ms-hint',
    'Format and duration only affect shots that are not produced yet. Approved clips stay until you discard them.'));
  host.appendChild(g2);

  // Bounds
  const g3 = group('Grenzen');
  const eur = el('input');
  eur.type = 'number';
  eur.min = '0';
  eur.max = '100000';
  eur.step = '0.5';
  eur.value = (num(v.budgetCeilingMicros, 0) / 1e6).toFixed(2);
  eur.addEventListener('change', () =>
    act('milo_studio_project_settings', { budgetMicros: Math.round(Math.max(0, num(eur.value, 0)) * 1e6) }));
  g3.appendChild(field('Budget (EUR)', eur, 'A hard limit. It is never exceeded.'));

  const r1 = el('div', 'ms-row2');
  r1.appendChild(field('Parallel', numInput(v.maxConcurrentJobs, 2, 1, 8,
    (n) => act('milo_studio_project_settings', { maxConcurrentJobs: n }))));
  r1.appendChild(field('Retries je Shot', numInput(v.maxRetriesPerShot, 2, 1, 10,
    (n) => act('milo_studio_project_settings', { maxRetriesPerShot: n }))));
  g3.appendChild(r1);
  g3.appendChild(field('Korrekturrunden', numInput(v.maxRevisionRounds, 3, 0, 8,
    (n) => act('milo_studio_project_settings', { maxRevisionRounds: n }))));
  host.appendChild(g3);

  // Run control
  const g4 = group('Run');
  const row = el('div', 'ms-shot-f');
  const run = btn('Produce', () => runProduction(false), 'solid');
  run.disabled = v.canRun !== true || v.needsApproval === true || S.busy;
  if (v.needsApproval === true) run.title = 'Waiting for the approval in the note above.';
  else if (v.canRun !== true) {
    // The backend's reason first. `blockedReason` is the sentence, and
    // `errorMessage` the raw cause behind it; the generic text is the last
    // resort, not the first.
    run.title = v.blockedReason || v.errorMessage || 'The production cannot run right now.';
  }
  row.appendChild(run);
  row.appendChild(btn('Pause', pauseProduction));
  g4.appendChild(row);

  if (v.needsApproval) {
    g4.appendChild(btn('Approve', () => control('approve', 'Approved.'), 'solid'));
  }
  g4.appendChild(btn('Stop', () => control('stop',
    'Stopped. The checkpoint and the approved clips are kept.')));
  host.appendChild(g4);

  const g5 = group('Production');
  const danger = el('div', 'ms-shot-f');
  danger.appendChild(btn('Archivieren', archiveProduction));
  danger.appendChild(btn('Loeschen', deleteProject));
  g5.appendChild(danger);
  host.appendChild(g5);
}

// Archiving takes the production out of the list, so it asks first and
// says what it does - the same courtesy `deleteProject` gives, for a
// less permanent act.
//
// The toast it leaves behind carries the way back. Without that, the
// list is a one-way door: a mis-click costs the user the production,
// because nothing in the window can ask for an archived one.
async function archiveProduction() {
  const title = String(pick(S.view, 'title') || 'this production');
  if (!window.confirm('Production "' + title + '" for real? It disappears from the list; ' +
    'Script, bible, clips and the history are kept.')) return;
  if (S.busy) return;
  S.busy = true;
  const archivedId = Number(S.projectId);
  try {
    await invoke('milo_studio_project_archive', { projectId: archivedId });
    stopPolling();
    // Kept so the toast's undo knows what to bring back: the production
    // is out of the list, so there is nothing else holding its id.
    S.lastArchivedId = archivedId;
    S.projectId = null;
    S.view = null;
    S.plan = null;
    S.fingerprint = '';
    await refreshOverview();
    renderAll();
    notice('The production was archived. It is in the archive, not in the bin.', 12000, {
      label: 'Rueckgaengig',
      run: unarchiveProduction,
    });
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

async function unarchiveProduction() {
  const id = S.lastArchivedId;
  if (!id) return;
  if (S.busy) return;
  S.busy = true;
  try {
    const v = await invoke('milo_studio_project_unarchive', { projectId: Number(id) });
    await refreshOverview();
    if (v && typeof v === 'object' && v.id) adopt(v);
    else await reopen();
    notice('The production was restored.', 6000);
  } catch (e) {
    notice(sErr(e), 10000);
  } finally {
    S.busy = false;
    renderBar();
  }
}

function inspectorAgents(host) {
  const acts = S.view.activity || [];
  if (!acts.length) {
    host.appendChild(el('p', 'ms-hint', 'No agent runs yet.'));
    return;
  }
  const box = el('div', 'ms-log');
  for (const a of acts.slice(0, 50)) {
    const row = el('div', 'ms-log-row');
    row.appendChild(el('span', 'ms-log-kind', String(pick(a, 'kind') || '-')));
    const bd = el('div', 'ms-log-detail');
    const d = pick(a, 'detail');
    if (d) bd.appendChild(el('div', 'ms-sm', String(d).slice(0, 300)));
    row.appendChild(bd);
    row.appendChild(el('span', 'ms-log-time', ago(pick(a, 'at'))));
    box.appendChild(row);
  }
  host.appendChild(box);
}

function inspectorCost(host) {
  const v = S.view;

  const g = group('Budget');
  const box = el('div', 'ms-money');
  const add = (label, value, cls) => {
    const r = el('div', 'ms-money-row' + (cls === 'total' ? ' total' : ''));
    r.appendChild(el('span', null, label));
    r.appendChild(el('b', cls === 'short' ? 'short' : null, euro(value)));
    box.appendChild(r);
  };
  add('Obergrenze', v.budgetCeilingMicros);
  add('Verbraucht', v.spentMicros);
  add('Reserviert', v.heldMicros);
  add('Free', v.remainingMicros, num(v.remainingMicros, 0) <= 0 ? 'short' : 'total');
  g.appendChild(box);
  host.appendChild(g);

  const g2 = group('Vorhersage');
  g2.appendChild(kvList([
    ['Kalkuliert gesamt', euro(v.estimatedMicros)],
    ['Shots planned', num(v.shotsTotal, 0)],
    ['Balance', euro(v.walletAvailableMicros)],
  ]));
  host.appendChild(g2);

  const g3 = group('Provider');
  const c = caps();
  g3.appendChild(kvList([
    ['Model', String(c.modelId || '-')],
    ['Tiers', (c.models || []).map((m) => m.label).join(' · ') || '-'],
    ['Offenlegung', String(c.disclosure || '-')],
    ['Duration', num(c.minDurationSecs, 0) + ' - ' + num(c.maxDurationSecs, 0) + ' s'],
    // The model accepts reference images, but this installation cannot
    // DELIVER one: the reseller takes public URLs only and publishes no
    // upload endpoint, so `video_studio::validate` refuses any request
    // carrying them. Print the truth here rather than "30" next to a
    // control that cannot be used - the same number without the second
    // fact is a promise the clip cannot keep.
    [
      'Referenzbilder',
      c.referenceMediaReady !== true
        ? 'not available'
        : String(num(c.maxReferenceImages, 0)),
    ],
    ['Dokumentation', String(c.sourceUrl || '-')],
  ]));
  if (c.referenceMediaReady !== true && c.referenceMediaReason) {
    g3.appendChild(note(String(c.referenceMediaReason)));
  }
  host.appendChild(g3);
}

// ---------------------------------------------------------------------------
// GO
// ---------------------------------------------------------------------------

applyStoredTheme();

// In the workbench the panel is mounted into a view, and it boots the
// first time that view is entered. In its own window there is no view to
// enter, so it boots immediately.
if (inSurface()) {
  window.__myloStudios = {
    boot,
    onView() {
      boot().catch((e) => {
        notice('The studios could not start: ' + sErr(e), 12000);
      });
    },
  };
} else {
  boot().catch((e) => {
    notice('The studios could not start: ' + sErr(e), 12000);
  });
}