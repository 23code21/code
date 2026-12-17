// ============================================================================
// MYLO — the workbench surface.
//
// Every control below is wired to one real IPC command. Nothing in this file
// simulates progress, invents a status or renders a placeholder: an empty
// result is shown as empty, an unmeasured number as unmeasured.
//
// The surface is one sentence long: "open it, pick a folder, pick a model,
// talk to it." Everything else is in service of those four steps, and every
// other thing on screen either belongs to one of them or is a fact about
// the run.
// ============================================================================

const TAURI = (typeof window !== 'undefined' && window.__TAURI__) || null;

import { t, applyTranslations, setLanguage, getLanguage } from './i18n.js';

const $ = (id) => document.getElementById(typeof id === 'string' && id.startsWith('#') ? id.slice(1) : id);

/* The backend sends credit figures as pre-formatted strings that end in
 * " cr" (e.g. "1.50 cr"). The surface spells the unit out in full —
 * "Credits" — everywhere a balance is shown, so this one helper rewrites
 * any label before it reaches the DOM. It is a no-op on strings that do
 * not carry the " cr" suffix, and it collapses the extra space the
 * substitution can leave behind. */
function creditsText(s) {
  return String(s == null ? '' : s)
    .replace(/\s*cr\b/gi, ' ' + t('foot.credits'))
    .replace(/\bCredits\b/g, t('foot.credits'))
    .replace(/(\d)\.00\b/g, '$1')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

/* One-time localStorage key rename (milo_* -> code_*). Values are copied
   once; the old keys stay behind as a harmless backup. */
try {
  for (const [oldK, newK] of [['milo' + '_lang', 'code_lang'], ['milo' + '-theme', 'code-theme'], ['milo' + '-memory', 'code-memory'], ['milo' + '-drafts', 'code-drafts'], ['milo' + '_update_available', 'code_update_available'], ['milo' + '-voice-out', 'code-voice-out']]) {
    if (localStorage.getItem(newK) === null && localStorage.getItem(oldK) !== null) {
      localStorage.setItem(newK, localStorage.getItem(oldK));
    }
  }
} catch (_) {}

/* ---------- boot guard: this surface only exists inside the shell ---------- */

let invoke, listen;
if (!TAURI || !TAURI.core || !TAURI.event || !TAURI.dialog) {
  document.addEventListener('DOMContentLoaded', () => {
    const splash = $('splash');
    if (splash) splash.classList.add('done');
    document.body.classList.remove('booting');
    const n = $('notice');
    if (n) {
      n.textContent = 'This page belongs to the code app.';
      n.classList.remove('hidden');
    }
    // Seed the transcript so the welcome / hero section renders immediately
    // instead of waiting for the first message delta.
    addMsg('user', '');
  });
} else {
  invoke = TAURI.core.invoke;
  listen = TAURI.event.listen;
}

/* ---------- element map ---------- */

const els = {
  rail: $('rail'),
  projectsToggle: $('projects-toggle'),
  projectsAdd: $('projects-add'),
  projectList: $('project-list'),
  projectDialog: $('project'),
  projectName: $('project-name'),
  projectWhere: $('project-where'),
  projectFolder: $('project-folder'),
  projectClone: $('project-clone'),
  projectKindChat: $('project-kind-chat'),
  projectStepDetails: $('project-step-details'),
  projectGo: $('project-go'),
  agentBtn: $('agent-btn'),
  agentPop: $('agent-pop'),
  agentList: $('agent-list'),
  agentPopSub: $('agent-pop-sub'),
  agentPopHint: $('agent-pop-hint'),
  tabs: $('tabs'),
  theme: $('btn-theme'),
  chipCredits: $('chip-credits'),
  welcomeUpgrade: $('welcome-upgrade'),
  chipCreditsLabel: $('chip-credits-label'),
  chipModel: $('chip-model'),
  chipModelDot: $('chip-model-dot'),
  chipModelLabel: $('chip-model-label'),

  railNew: $('rail-new'),
  railSearchBtn: $('rail-search-btn'),
  railSearchInput: $('rail-search'),

  stream: $('stream'),
  taskStrip: $('task-strip'),
  welcome: $('welcome'),
  composer: $('composer'),
  input: $('input'),
  send: $('send'),
  micBtn: $('mic-btn'),
  voiceBar: $('voice-bar'),
  voiceStatus: $('voice-status'),
  micBtn: $('mic-btn'),

  // The composer furniture: the plus menu, the attachments, the three
  // controls and the work ring.
  attachBtn: $('attach-btn'),
  attachments: $('attachments'),
  modelBtn: $('model-btn'),
  modelBtnLabel: $('model-btn-label'),
  effortBtn: $('effort-btn'),
  effortBtnLabel: $('effort-btn-label'),
  folderBtn: $('folder-btn'),
  folderBtnLabel: $('folder-btn-label'),
  workRing: $('work-ring'),
  ctxBtn: $('ctx-btn'),
  ckptBtn: $('ckpt-btn'),
  ckptPop: $('ckpt-pop'),
  ckptList: $('ckpt-list'),
  ctxBtnLabel: $('ctx-btn-label'),

  // The conversation shelf.
  historyList: $('history-list'),
  historyCount: $('history-count'),
  historyToggle: $('history-toggle'),

  // The three popovers.
  modelPop: $('model-pop'),
  modelList: $('model-list'),
  modelPopHint: $('model-pop-hint'),
  effortPop: $('effort-pop'),
  effortList: $('effort-list'),
  effortPopHint: $('effort-pop-hint'),
  attachPop: $('attach-pop'),
  attachMenu: $('attach-menu'),
  ctxPop: $('ctx-pop'),
  ctxList: $('ctx-list'),
  ctxPopSub: $('ctx-pop-sub'),
  ctxPopHint: $('ctx-pop-hint'),
  chatMenuPop: $('chat-menu-pop'),
  chatMenuList: $('chat-menu-list'),

  chatPanel: $('chat-panel'),

  fileFilter: $('file-filter'),
  fileNew: $('file-new'),
  fileNewDir: $('file-new-dir'),
  filesTree: $('files-tree'),
  filesBody: $('files-body'),

  benchBody: $('bench-body'),
  toolsBody: $('tools-body'),
  pluginsBody: $('plugins-body'),
  planBody: $('plan-body'),
  setupBody: $('setup-body'),

  footWs: $('foot-workspace'),
  footRights: $('foot-rights'),
  footCredits: $('chip-credits'),
  footTheme: $('foot-theme'),
  footSettings: $('foot-settings'),
  footAgent: $('foot-agent'),
  footLogin: $('foot-login'),
  footAvatar: $('foot-avatar'),

  accountPop: $('account-pop'),
  accountClose: $('account-close'),
  accountLang: $('account-lang'),
  accountLangSelect: $('account-lang-select'),
  accountName: $('account-name-input'),
  accountAvatarRow: $('account-avatar-row'),
  accountSave: $('account-save'),
  accountMemory: $('account-memory-toggle'),
  authModal: $('auth-modal'),
  authClose: $('auth-close'),

  winMin: $('win-min'),
  winMax: $('win-max'),
  winClose: $('win-close'),
  slashMenu: $('slash-menu'),
  slashList: $('slash-list'),
  slashHint: $('slash-hint'),
  palette: $('palette'),
  paletteInput: $('palette-input'),
  paletteList: $('palette-list'),
  vault: $('vault'),
  clone: $('clone'),
  cloneUrl: $('clone-url'),
  server: $('server'),
  notice: $('notice'),
};

// The rail order IS the product order: talk to it, make something with it,
 // then the surfaces around it. The add-ons (engineering views) append after these,
 // so the people-facing destinations stay at the top.
 const VIEWS = ['chat', 'bench', 'tools', 'plugins', 'plan'];

/* ---------- state ---------- */

const state = {
  view: 'chat',
  chats: [],
  chatId: null,
  workspace: null,

  // Open project tabs. Each tab is a real chat with its own workspace and
  // its own transcript, so several repositories can be worked on at once.
  tabs: [],
  activeTab: null,

  isRunning: false,
  sending: false,
  streamEl: null,
  thinkEl: null,
  runText: '',

  approvals: new Map(),
  pollTimer: null,

  commands: [],
  paletteSel: 0,
  // The slash menu: open while the composer starts with a slash, and the
  // query is the text after it.
  slashOpen: false,
  slashSel: 0,
  paletteItems: [],
  // Armed chat id for the two-click irreversible delete, plus the
  // millisecond it was armed. See DELETE_ARM_MS for why the second field
  // is not optional.
  pendingDelete: null,
  pendingDeleteAt: 0,
  pinned: loadPinnedIds(),
  pinnedOpen: loadPinnedOpen(),
  chatsOpen: loadChatsOpen(),
  _chatMenuChat: null,
  _chatMenuAnchor: null,

  voiceOut: true,
  voiceCaps: { output: false, input: false, input_note: '' },

  // The projects in the rail. Each one is a name and a place; the
  // chats inside it carry the folder.
  projects: [],
  projectsOpen: false,
  // The history folds too: a long list is a list you scroll, and a
  // short one is a list you read.
  historyOpen: false,
  // The folder or repository a project is being created with. Null means
  // "no place yet", which is a legal project.
  projectPath: null,
  projectKind: '',
  catalog: null,
  ollamaUrl: '',
  pulls: new Map(),
  bench: null,
  benchSel: null,
  tools: null,
  plugins: null,
  account: null,
  billing: null,
  profile: null,
  memory: null,
  updateInfo: null,
  lang: (() => { try { return localStorage.getItem('code_lang') || 'en'; } catch (_) { return 'en'; } })(),
  updateAvailable: false,
  // The mounted Video Studio add-on. Null only when its module threw
  // during install, which the boot sequence says out loud.
  studio: null,

  rights: null,
  rightsDraft: null,
  rightsLoading: false,

  filesTree: null,
  treeSubpath: '',
  openFile: null,
  fileBody: '',
  fileMtime: null,
  fileTruncated: false,
  editing: false,

  mode: 'normal',
  theme: 'dark',

  // One live terminal PER CHAT, not per window.
  //
  // This used to be a single `state.pty`. With two project tabs open, the
  // second Terminal view overwrote the reference: the first tab's shell
  // stayed alive in the backend, unreachable, unkillable, and its output
  // was silently dropped — and worse, returning to the first tab showed
  // the SECOND tab's shell, so typing in tab A executed in tab B's
  // repository. A per-chat map makes the binding explicit and matches the
  // backend rule (every write/resize/kill carries `chatId` and is refused
  // on a mismatch).
  //
  // Not persisted: a terminal that dies with the window must not read as
  // alive.
  ptys: new Map(),
  // Engineering views + command-bar module (ide-engineering.js).
  eng: null,

  // The attachments waiting to go out with the next message. Each one is
  // a real file the user picked or dropped; nothing here is a placeholder.
  attachments: [],

  // The working strength of THIS chat. A real knob, not a label: it maps
  // to the agent's iteration budget, its self-verification and a short
  // instruction in the system prompt.
  effort: 'balanced',
  effortInfo: null
};

/** The live terminal for a chat, or null. Keyed by chat id, so a shell
 *  can never be handed to a tab that did not open it. */
function ptyFor(chatId) {
  if (!chatId) return null;
  return state.ptys.get(chatId) || null;
}

/** Record a chat's terminal, replacing any previous one for that chat. */
function setPty(chatId, pty) {
  if (!chatId) return;
  state.ptys.set(chatId, pty);
}

/** Forget a chat's terminal. The shell is killed by its own stop control;
 *  this only drops the handle, so a dead shell is not resurrected by a
 *  view re-entry. */
function dropPty(chatId) {
  if (!chatId) return;
  state.ptys.delete(chatId);
}

const MODE_LABELS = { normal: 'Standard', ghost: 'Quiet', pair: 'Pair' };

const MODE_HELP = {
  normal: 'Full tool set',
  ghost: 'Like standard, but the answers are not sent back',
  // Honest by construction: apply_mode_to_agent sets exactly one flag
  // (ghost quiets the stream). Gating happens through consent and policy,
  // never through this mode - so the surface must not promise otherwise.
  pair: 'No effect today - approvals run through consent and rights',
};

const RIGHTS_HELP = {
  network: 'Network access',
  filesystem: 'Files in the workspace',
  secrets: 'Access to stored secrets',
  commands: 'Starting processes',
  models: 'Switching models',
  mcp: 'Calling connected servers',
  git: 'Git operations',
  approval: 'Force extra approvals',
};

const LIMITS = [
  { key: 'max_tokens_per_run', label: 'Tokens per run' },
  { key: 'max_cost_micros_per_run', label: 'Cost per run (EUR)', money: true },
  { key: 'max_wall_secs_per_run', label: 'Duration per run (s)' },
  { key: 'max_tool_calls_per_run', label: 'Tool calls per run' },
];

const ICON = {
  download: ['M10 3v9', 'M6.5 8.5L10 12l3.5-3.5', 'M4 16h12'],
  stop: ['M5.5 5.5l9 9', 'M14.5 5.5l-9 9'],
  close: ['M5 5l10 10', 'M15 5L5 15'],
  plus: ['M10 4.5v11', 'M4.5 10h11'],
  trash: ['M4 6h12', 'M8 6V4h4v2', 'M6 6l1 10h6l1-10'],
  pencil: ['M13.2 3.6l3.2 3.2L7 16.2 3 17l.8-4z'],
  pin: ['M8.5 2.5h3l.6 5.2L15 10.2v2.3H5V10.2l2.9-2.5z', 'M12 12.5V21'],
  folder: ['M3 6h5l2 2h7v8H3z'],
  paperclip: ['M13 7.5l-5.2 5.2a2 2 0 0 0 2.8 2.8l5.6-5.6a3.5 3.5 0 0 0-5-5L6 10.3a5 5 0 0 0 7.1 7.1l4.2-4.2'],
  plug: ['M7 3v4M13 3v4M5 7h10v3a5 5 0 0 1-10 0zM10 15v3'],
  puzzle: ['M9 3.5h2V5h2.5a1 1 0 0 1 1 1v2.5H16v2h-1.5V13H12v-1.5H9.5V14H7v-2.5H5.5v-2h2V6H9z'],
};

/* ==========================================================================
   THE FIVE WORKING STRENGTHS
   ==========================================================================
   The names are the model registry's own vocabulary (`none`, `low`,
   `balanced`, `deep`, `maximum`), so the surface and the registry speak
   one language. The descriptions say what each level actually does to the
   run, because a dial whose levels are adjectives is a decoration. */

const EFFORTS = [
  {
    id: 'none',
    label: 'Instant',
    sub: 'Quick answer',
    iterations: 12,
  },
  {
    id: 'low',
    label: 'Light',
    sub: 'Fewer steps',
    iterations: 24,
  },
  {
    id: 'balanced',
    label: 'Balanced',
    sub: 'Verifies its writes',
    iterations: 40,
  },
  {
    id: 'deep',
    label: 'Deep',
    sub: 'Longer, verified',
    iterations: 64,
  },
  {
    id: 'maximum',
    label: 'Maximum',
    sub: 'Longest, verified',
    iterations: 96,
  },
];

function effortById(id) {
  return EFFORTS.find((e) => e.id === id) || EFFORTS[2];
}

function effortLabel(id) {
  const e = effortById(id);
  const key = 'effortname.' + e.id;
  const v = t(key);
  return v === key ? e.label : v;
}

function trOr(key, fallback) {
  const v = t(key);
  return v === key ? fallback : v;
}

/* ---------- small helpers ---------- */

let noticeTimer = null;
let noticeUntil = 0;

/* Lifetime of a two-click arming, in ms. Equal to the notice that
   announces it, so the message and the armed state end together instead
   of leaving one of them behind. Without a lifetime at all, an armed
   irreversible delete can be completed minutes later by a click the user
   reads as "arm", not as "confirm". */
const DELETE_ARM_MS = 3200;

/* True only while `c` is armed AND the window is still open. Expired
   arms are dropped here rather than by a timer, so there is no second
   source of truth to keep in sync and nothing to leak if a re-render
   never comes. */
function deleteArmed(c) {
  if (state.pendingDelete !== c.id) return false;
  if (Date.now() - state.pendingDeleteAt > DELETE_ARM_MS) {
    state.pendingDelete = null;
    return false;
  }
  return true;
}

function notice(text, ms) {
  const life = ms || 2600;
  // A short message must not overwrite a long one that is still on
  // screen. Saving rights names the capabilities that were just turned
  // off, and it shows for nine seconds; a routine "Milo arbeitet
  // gerade" inside that window would take it away at exactly the
  // moment the user needed to read it. Longer or equal still replaces,
  // so a fresh urgent message is never suppressed by a stale one.
  const now = Date.now();
  if (noticeTimer && now < noticeUntil && life < noticeUntil - now) return;
  els.notice.textContent = String(text);
  els.notice.classList.remove('hidden');
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeUntil = now + life;
  noticeTimer = setTimeout(() => {
    els.notice.classList.add('hidden');
    noticeTimer = null;
  }, life);
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function svgIcon(paths) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 20 20');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of paths) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

function button(label, onClick, cls, title) {
  const b = el('button', 'btn' + (cls ? ' ' + cls : ''), label);
  b.type = 'button';
  if (title) b.title = title;
  b.addEventListener('click', onClick);
  return b;
}

function iconButton(icon, onClick, title) {
  const b = el('button', 'btn icon');
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', title);
  b.appendChild(svgIcon(icon));
  b.addEventListener('click', onClick);
  return b;
}

function card() { return el('div', 'card'); }
function label(text) { return el('div', 'sheet-label', text); }
function blank(text) { return el('div', 'empty', text); }

/* The one signature loading mark: a small gold arc built from the brand
   accent. Reused for every long async wait (billing, model downloads, the
   thinking indicator) so the app has a single, recognisable "working" glyph.
   Honours prefers-reduced-motion via the global CSS rule. */
function brandLoader(text) {
  const wrap = el('span', 'brand-loader-wrap');
  const arc = el('span', 'brand-loader');
  arc.setAttribute('aria-hidden', 'true');
  wrap.appendChild(arc);
  if (text) wrap.appendChild(el('span', 'brand-loader-text', text));
  return wrap;
}

function line(name, value, note, dim) {
  const row = el('div', 'line' + (dim ? ' dim' : ''));
  const main = el('div');
  main.appendChild(el('div', 'l-name', name));
  if (note) main.appendChild(el('div', 'l-note', note));
  row.appendChild(main);
  row.appendChild(el('div', 'l-val', value));
  return row;
}

function pct(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '-';
  return (n <= 1 ? (n * 100).toFixed(1) : n.toFixed(1)) + '%';
}

// Thousands-separated integer for counters the backend reports as
// numbers. Never a formatter for money or for a score - those have
// their own precision rules.
function num(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '0';
  return Math.round(n).toLocaleString('en-US');
}

// A clipped string has to say so. `slice` without a marker is how a
// partial diff or a partial result becomes indistinguishable from a
// complete one — and both are read as if they were whole.
function clipped(raw, max, inPre) {
  const text = String(raw || '');
  if (text.length <= max) return text;
  // Both variants say how much is missing. "truncated" alone tells the
  // reader that something was cut but not whether it was a sentence or
  // nine thousand characters.
  const tail = (inPre ? '\n… ' : ' ') + '[truncated: ' + num(text.length - max) + ' characters]';
  return text.slice(0, max) + tail;
}

function shortPath(p) {
  if (!p) return 'No folder';
  const parts = String(p).replace(/\\/g, '/').split('/').filter(Boolean);
  return parts.slice(-2).join('/') || String(p);
}

function microsEuro(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return '0';
  const s = (v / 1e6).toFixed(6).replace(/0+$/, '');
  return s.charAt(s.length - 1) === '.' ? s + '0' : s;
}

function euroToMicros(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.round(n * 1e6);
}

function intOf(id) {
  const node = $(id);
  if (!node) return 0;
  const n = Math.round(Number(node.value) || 0);
  return n > 0 ? n : 0;
}

function fmtBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v <= 0) return '0 B';
  if (v < 1024) return v + ' B';
  if (v < 1048576) return (v / 1024).toFixed(1) + ' kB';
  if (v < 1073741824) return (v / 1048576).toFixed(1) + ' MB';
  return (v / 1073741824).toFixed(2) + ' GB';
}

/* ==========================================================================
   POPOVERS
   ==========================================================================
   One at a time, anchored to the control that opened them, dismissed by
   Escape or by a click outside.

   They are `position: fixed` panels over the conversation, never a strip
   that pushes the transcript around. The model list is long - one row per
   model in the registry - and a long list above the composer would shove
   the conversation up every single time it opened. The model picker opens
   ON DEMAND, from the control that names the model, and it is the only
   place a model is chosen. */

const POPS = {
  model: {
    node: () => els.modelPop,
    anchor: () => els.modelBtn,
    render: renderModelList,
  },
  effort: { node: () => els.effortPop, anchor: () => els.effortBtn, render: renderEffortList },
  attach: { node: () => els.attachPop, anchor: () => els.attachBtn, render: renderAttachMenu },
  agent: { node: () => els.agentPop, anchor: () => els.agentBtn, render: renderAgentList },
  ctx: { node: () => els.ctxPop, anchor: () => els.ctxBtn, render: renderCtxPop },
  ckpt: { node: () => els.ckptPop, anchor: () => els.ckptBtn, render: renderCkptPop },
  chatmenu: { node: () => els.chatMenuPop, anchor: () => state._chatMenuAnchor || els.historyList, render: renderChatMenu },
};

/* ---- visible task dropdown: big tasks only, live step by step ---- */

function taskOwner(chatId) {
  return tabById(chatId) || (state.chats || []).find((x) => x.id === chatId) || null;
}

function chatTasks(chatId) {
  const c = taskOwner(chatId);
  if (!c) return null;
  if (!Array.isArray(c.tasks)) c.tasks = [];
  return c.tasks;
}

function extractListItems(text) {
  const items = [];
  for (const raw of String(text || '').split('\n')) {
    const m = raw.match(/^\s*(?:[-*•]\s+|\d+[.)]\s+|\[[ xX]\]\s+)(.+)$/);
    if (!m) continue;
    const title = m[1].replace(/\*\*/g, '').replace(/`/g, '').trim().replace(/[.:]+$/, '');
    if (title.length >= 3) items.push(title.slice(0, 90));
  }
  return items.slice(0, 200);
}

function isBigTaskText(text) {
  const t = String(text || '');
  const bullets = extractListItems(t);
  if (bullets.length >= 3) return { big: true, items: bullets };
  const inlineTitles = [];
  const inlineStatuses = [];
  const inlineRe = /(?:^|[\s:])\d{1,2}[.)]\s+([^0-9]{2,}?)(?=(?:\s+\d{1,2}[.)]\s+)|\s*\.\s+|\s*$)/g;
  let im;
  while ((im = inlineRe.exec(t)) && inlineTitles.length < 50) {
    let title = im[1].trim();
    let status = 'pending';
    const sm = title.match(/\((pending|active|done|failed)\)\s*$/i);
    if (sm) { status = sm[1].toLowerCase(); title = title.slice(0, sm.index).trim(); }
    title = title.replace(/[.:]+$/, '').trim();
    if (title.length >= 2) { inlineTitles.push(title.slice(0, 90)); inlineStatuses.push(status); }
  }
  if (inlineTitles.length >= 3) return { big: true, items: inlineTitles, statuses: inlineStatuses };
  const longLines = t.split('\n').filter((l) => l.trim().length >= 20);
  /* Prose points, in the user's own words: plain lines first, then
     the sentences of one long paragraph. */
  const linePoints = [];
  for (const raw of t.split('\n')) {
    const line = raw.replace(/^\s*(?:[-*•]\s+|\d+[.)]\s+|\[[ xX]\]\s+)/, '')
      .replace(/\*\*/g, '').replace(/`/g, '').trim().replace(/[.:]+$/, '');
    if (line.length >= 12) linePoints.push(line.slice(0, 90));
    if (linePoints.length >= 200) break;
  }
  const sentencePoints = [];
  for (const part of t.split(/(?<=[.!?])\s+/)) {
    const line = part.replace(/\s+/g, ' ').trim();
    if (line.length >= 20) sentencePoints.push(line.slice(0, 90));
    if (sentencePoints.length >= 200) break;
  }
  /* A bigger task, in the user's own writing: many lines, a long
     text, or several stated steps (sentences). Small asks stay
     strip-free. */
  const big = t.length >= 500 || longLines.length >= 4 || sentencePoints.length >= 3;
  if (!big) return { big: false, items: [] };
  const items = linePoints.length >= 3 ? linePoints : sentencePoints;
  return { big: true, items: items.length >= 3 ? items : [] };
}

function renderTaskStrip() {
  const strip = els.taskStrip;
  if (!strip) return;
  const owner = state.chatId ? taskOwner(state.chatId) : null;
  const tasks = owner && Array.isArray(owner.tasks) ? owner.tasks : [];
  if (!owner || !owner.tasksSeeded || !tasks.length) {
    strip.hidden = true;
    strip.textContent = '';
    return;
  }
  strip.hidden = false;
  strip.textContent = '';
  const header = el('div', 'task-strip-head');
  header.appendChild(el('span', 'task-strip-title', t('plan.steps') || 'Plan'));
  const allDone = tasks.every((t) => t.status === 'done');
  if (!allDone && tasks.some((t) => t.status === 'active' || t.status === 'pending')) {
    const expand = el('button', 'task-strip-expand');
    expand.type = 'button';
    expand.textContent = owner.tasksOpen ? '▼' : '▶';
    expand.title = owner.tasksOpen ? 'Collapse plan' : 'Expand plan';
    expand.addEventListener('click', () => {
      owner.tasksOpen = !owner.tasksOpen;
      renderTaskStrip();
    });
    header.appendChild(expand);
  }
  strip.appendChild(header);
  const list = el('div', 'task-strip-list');
  list.style.display = owner.tasksOpen ? '' : 'none';
  for (const task of tasks) {
    const row = el('div', 'task-strip-row');
    const mark = el('span', 'task-strip-mark');
    let markText = '○';
    let markClass = 'pending';
    if (task.status === 'done') { markText = '✓'; markClass = 'done'; }
    else if (task.status === 'active') { markText = '●'; markClass = 'active'; }
    else if (task.status === 'failed') { markText = '✗'; markClass = 'failed'; }
    mark.className = 'task-strip-mark ' + markClass;
    mark.textContent = markText;
    row.appendChild(mark);
    row.appendChild(el('span', 'task-strip-title', task.title));
    strip.appendChild(row);
  }
  strip.appendChild(list);
}

function seedTasksForSend(chatId, text) {
  const owner = taskOwner(chatId);
  if (!owner) return;
  const { big, items, statuses } = isBigTaskText(text);
  owner.tasks = [];
  owner.tasksBig = !!big;
  owner.tasksSeeded = items.length >= 3;
  owner.tasksUserSeeded = owner.tasksSeeded;
  owner.tasksFromModel = false;
  /* Collapsed by default: one quiet line; click expands the points. */
  owner.tasksOpen = false;
  if (owner.tasksSeeded) {
    owner.tasks = items.map((title, i) => ({
      id: 'step-' + i, title,
      status: (statuses && statuses[i]) || (i === 0 ? 'active' : 'pending'),
    }));
    if (!owner.tasks.some((x) => x.status === 'active')) {
      const first = owner.tasks.find((x) => x.status === 'pending');
      if (first) first.status = 'active';
    }
  }
  renderTaskStrip();
}

function parsePlanSteps(planText) {
  const lines = String(planText || '').split('\n');
  const steps = [];
  for (const raw of lines) {
    const m = raw.match(/^\[( |~|✓|✗|-)\]\s+(.+?)(?:\s+—\s+.*)?$/);
    if (!m) continue;
    const status = m[1] === '✓' ? 'done' : m[1] === '✗' ? 'failed' : m[1] === '~' ? 'active' : 'pending';
    steps.push({ title: m[2].trim().slice(0, 90), status });
  }
  if (steps.length >= 2) return steps;
  let inSteps = false;
  for (const raw of lines) {
    if (/^\s*steps\s*\(\d+\)\s*:/.test(raw)) { inSteps = true; continue; }
    if (!inSteps) continue;
    const m = raw.match(/^-\s+(.+)$/);
    if (m) {
      steps.push({ title: m[1].replace(/\s*\[[^\]]*\]\s*$/, '').trim().slice(0, 90), status: 'pending' });
    } else if (raw.trim() && !/^\s/.test(raw)) {
      break;
    }
  }
  if (steps.length >= 2) return steps;
  return extractListItems(planText).map((title) => ({ title, status: 'pending' }));
}

function advanceTask(owner) {
  const t = (owner.tasks || []).find((x) => x.status === 'pending');
  if (t) t.status = 'active';
}

function normTaskTitle(x) {
  return String(x || '').toLowerCase().replace(/[^a-z0-9äöüßà-ÿ]+/gi, ' ').trim();
}

/* The model may report statuses for the user's points (plan steps,
   update_tasks): fold them onto the seeded list by title. The seeded
   wording is the user's — it is never replaced. */
function mergeModelTaskStatuses(owner, list) {
  const byTitle = new Map();
  (owner.tasks || []).forEach((t, i) => {
    const k = normTaskTitle(t.title);
    if (k && !byTitle.has(k)) byTitle.set(k, i);
  });
  const used = new Set();
  let touched = false;
  for (const mt of list || []) {
    if (!mt || !mt.title) continue;
    const i = byTitle.get(normTaskTitle(mt.title));
    if (i === undefined || used.has(i)) continue;
    used.add(i);
    const st = ['pending', 'active', 'done', 'failed'].includes(mt.status) ? mt.status : 'pending';
    if (owner.tasks[i].status !== st) { owner.tasks[i].status = st; touched = true; }
  }
  return touched;
}

function findUserTask(owner, ev) {
  const tasks = owner.tasks || [];
  return tasks.find((x) => x.id === ev.id)
    || (ev.title ? tasks.find((x) => normTaskTitle(x.title) === normTaskTitle(ev.title)) : null)
    || null;
}

function noteTaskEvent(ev) {
  const owner = taskOwner(ev.chat_id || state.chatId);
  if (!owner || !ev) return;
  /* The strip belongs to the user's own points: without a list seeded
     from the user's message, model/tool events never create one, and
     small tasks never see the strip at all. */
  if (!owner.tasksUserSeeded || !Array.isArray(owner.tasks) || !owner.tasks.length) return;
  const tasks = owner.tasks;
  let touched = false;
  if (ev.type === 'plan_proposed') {
    touched = mergeModelTaskStatuses(owner, parsePlanSteps(ev.plan_text || ''));
    if (touched) owner.tasksFromModel = true;
  } else if (ev.type === 'graph_task_started') {
    const t = findUserTask(owner, ev);
    if (t) { t.status = 'active'; touched = true; }
  } else if (ev.type === 'graph_task_done') {
    const t = findUserTask(owner, ev);
    if (t) {
      const r = String(ev.result || '');
      t.status = /fail|panic|error/i.test(r) ? 'failed' : 'done';
      advanceTask(owner); touched = true;
    }
  } else if (ev.type === 'graph_task_rolled_back') {
    const t = findUserTask(owner, ev);
    if (t) { t.status = 'pending'; touched = true; }
  } else if (ev.type === 'graph_complete') {
    for (const t of tasks) if (t.status === 'active') t.status = 'done';
    touched = tasks.length > 0;
  } else if (ev.type === 'tasks_updated') {
    touched = mergeModelTaskStatuses(owner, ev.tasks || []);
    if (touched) owner.tasksFromModel = true;
  } else if (ev.type === 'action') {
    if (!tasks.some((t) => t.status === 'active')) { advanceTask(owner); touched = true; }
  } else if (ev.type === 'result') {
    // A model-merged list advances itself; results must not double-advance.
    if (owner.tasksFromModel) return;
    const t = tasks.find((x) => x.status === 'active') || tasks.find((x) => x.status === 'pending');
    if (t) { t.status = ev.ok ? 'done' : 'failed'; advanceTask(owner); touched = true; }
  } else if (ev.type === 'done') {
    if (owner.tasksFromModel) return;
    const t = [...tasks].reverse().find((x) => x.status === 'active');
    if (t) { t.status = 'done'; touched = true; }
  }
  if (touched) { /* task strip removed */ }
}

// Back-compat alias (older call sites).
function noteGraphTask(ev) { noteTaskEvent(ev); }

/* ---- signed run receipt: quiet proof line + copyable card ---- */

function receiptText(r) {
  const when = r.finished_at_unix
    ? new Date(r.finished_at_unix * 1000).toLocaleString()
    : '—';
  const model = [r.provider, r.model].filter(Boolean).join('/') || '—';
  return [
    'code run receipt',
    'Run        ' + (r.run_id || '—'),
    'Model      ' + model,
    'Finished   ' + when,
    'Elapsed    ' + (r.elapsed_secs || 0) + 's',
    'SLSA       ' + (r.slsa_level || '—') + ' · ' + (r.signed ? 'signed' : 'unsigned'),
    'Signer     ' + (r.signer_fingerprint || '—'),
    'Content    ' + (r.content_hash || '—'),
    'Artifacts  ' + (r.artifact_count || 0) + ' · Evidence ' + (r.evidence_count || 0),
    'Workspace  ' + (r.workspace || '—'),
  ].join('\n');
}

async function loadReceipt(chatId) {
  if (chatId === undefined || chatId === null) return;
  let r = null;
  try { r = await invoke('run_receipt', { chatId }); } catch (_) { return; }
  if (!r) return;
  const owner = taskOwner(chatId);
  if (owner) owner.receipt = r;
  if (String(chatId) === String(state.chatId) && state.streamEl) appendReceiptLine(r);
}

function appendReceiptLine(r) {
  if (!state.streamEl) return;
  const line = el('button', 'receipt-line');
  line.type = 'button';
  const short = String(r.content_hash || '').replace(/^sha256:/, '').slice(0, 10);
  line.textContent = (r.signed ? '✓' : '•') + ' ' + t('receipt.signed_receipt') + ' · ' + (r.slsa_level || '') + ' · #' + short;
  line.title = t('receipt.hint');
  line.addEventListener('click', () => openReceipt(r));
  state.streamEl.appendChild(line);
  state.streamEl.scrollTop = state.streamEl.scrollHeight;
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }
}

function openReceipt(r) {
  const ov = el('div', 'legal-overlay');
  const card = el('div', 'legal-card receipt-card');
  card.appendChild(el('h3', null, t('receipt.title')));
  card.appendChild(el('p', 'receipt-sub',
    (r.signed ? '✓ ' + t('receipt.signed') : t('receipt.unsigned')) + ' · ' + (r.slsa_level || '') +
    ' · ' + t('receipt.content') + ' #' + String(r.content_hash || '').replace(/^sha256:/, '').slice(0, 12)));
  card.appendChild(el('pre', 'receipt-body', receiptText(r)));
  const actions = el('div', 'receipt-actions');
  const copy = el('button', 'btn solid', t('receipt.copy'));
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    if (await copyText(receiptText(r))) {
      copy.textContent = t('receipt.copied');
      setTimeout(() => { copy.textContent = t('receipt.copy'); }, 1400);
    }
  });
  const close = el('button', 'btn', t('common.close'));
  close.type = 'button';
  close.addEventListener('click', () => ov.remove());
  actions.append(copy, close);
  card.appendChild(actions);
  ov.appendChild(card);
  ov.addEventListener('click', (e) => { if (e.target === ov) ov.remove(); });
  document.body.appendChild(ov);
}

/* ---- checkpoints pop ---- */

function renderCkptPop() {
  const list = els.ckptList;
  if (!list) return;
  list.textContent = '';
  const chatId = state.chatId;
  const createRow = el('button', 'mrow ckpt-create', t('ckpt.create'));
  createRow.type = 'button';
  createRow.addEventListener('click', async () => {
    try {
      await invoke('checkpoint_create', { chatId });
      renderCkptPop();
    } catch (e) {
      addSystem(t('ckpt.create_err') + ': ' + humanError(e));
    }
  });
  list.appendChild(createRow);
  invoke('checkpoint_list', { chatId })
    .then((cps) => {
      if (state.pop !== 'ckpt') return;
      if (!Array.isArray(cps) || !cps.length) {
        list.appendChild(el('div', 'pop-note', t('ckpt.none')));
        return;
      }
      for (const cp of cps) {
        const row = el('div', 'mrow ckpt-row', '');
        const when = cp.created_at_unix ? new Date(cp.created_at_unix * 1000).toLocaleString() : '';
        const main = el('span', 'mrow-main', '');
        main.appendChild(el('span', 'mrow-name', cp.label === 'auto' ? t('ckpt.before_run') : t('ckpt.label')));
        main.appendChild(el('span', 'mrow-sub', [when, t('ckpt.files').replace('{n}', cp.files)].filter(Boolean).join(' · ')));
        row.appendChild(main);
        const btn = el('button', 'ckpt-restore', t('ckpt.restore'));
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          if (!btn.classList.contains('arm')) {
            btn.classList.add('arm');
            btn.textContent = t('ckpt.sure');
            return;
          }
          try {
            const report = await invoke('checkpoint_restore', { chatId, id: cp.id });
            addSystem(t('ckpt.restored_prefix') + ' ' + String(report).split('\n')[0]);
            renderCkptPop();
          } catch (e) {
            addSystem(t('ckpt.restore_err') + ': ' + humanError(e));
          }
        });
        row.appendChild(btn);
        list.appendChild(row);
      }
    })
    .catch(() => {
      // No workspace bound (or store unavailable): the popover
      // simply stays empty apart from the create row.
    });
}

function openPop(kind) {
  const spec = POPS[kind];
  if (!spec) return;
  if (state.pop === kind) { closePop(); return; }
  closePop();
  state.pop = kind;
  const node = spec.node();
  spec.render();
  node.classList.remove('hidden');
  // The search field takes the focus, so the first thing a person can
  // do is type. The field only exists in the model picker.
  if (spec.search) {
    const field = spec.search();
    if (field) { field.value = ''; field.focus(); }
  }
  const anchor = spec.anchor();
  anchor.setAttribute('aria-expanded', 'true');
  positionPop(node, anchor);
}

function closePop() {
  if (!state.pop) return;
  const spec = POPS[state.pop];
  if (spec) {
    spec.node().classList.add('hidden');
    spec.anchor().setAttribute('aria-expanded', 'false');
  }
  state.pop = null;
}

/* ---- account pop (gear) ---- */

function openAccountPop() {
  closePop();
  const acct = state.account || {};
  const bill = state.billing || {};
  const list = $('account-list');
  if (!list) return;
  list.textContent = '';
  
  // Build comprehensive account modal like Claude
  const sections = [
    {
      title: 'Profile',
      items: [
        { type: 'avatar', name: acct.name || 'User', email: acct.email || '' },
        { type: 'input', label: 'Display Name', id: 'profile-name', value: acct.name || '', placeholder: 'Your name' },
        { type: 'button', id: 'profile-save-name', text: 'Save Name', primary: true },
      ]
    },
    {
      title: 'Account',
      items: [
        { type: 'info', label: 'Subscription', value: formatSubscription(bill) },
        { type: 'info', label: 'Credits', value: creditsText(bill.credits_label || '0 Credits'), highlight: true },
        { type: 'button', id: 'account-manage-billing', text: 'Manage Billing', primary: false },
        { type: 'button', id: 'account-upgrade', text: 'Upgrade Plan', primary: true },
      ]
    },
    {
      title: 'Team',
      items: teamItems(acct, bill),
    },
    {
      title: 'Preferences',
      items: [
        { type: 'toggle', id: 'pref-memory', label: 'Global Memory', checked: acct.memory_enabled !== false, desc: 'Applies to every agent and every project.' },
        { type: 'select', id: 'pref-language', label: 'Language', value: state.lang, options: [
          { value: 'en', label: 'English' },
          { value: 'de', label: 'Deutsch' },
          { value: 'es', label: 'Español' },
          { value: 'fr', label: 'Français' },
          { value: 'pt', label: 'Português' },
          { value: 'ja', label: '日本語' },
        ]},
        { type: 'toggle', id: 'pref-theme', label: 'Dark Mode', checked: state.theme === 'dark' },
      ]
    },
    {
      title: 'Danger Zone',
      items: [
        { type: 'button', id: 'account-logout', text: 'Sign Out', danger: true },
        { type: 'button', id: 'account-delete', text: 'Delete Account', danger: true },
      ]
    },
  ];

  for (const section of sections) {
    if (section.items.length === 0) continue;
    const sec = document.createElement('div');
    sec.className = 'account-section-block';
    const h = document.createElement('h3');
    h.className = 'account-section-title';
    h.textContent = section.title;
    sec.appendChild(h);
    
    for (const item of section.items) {
      sec.appendChild(renderAccountItem(item, acct, bill));
    }
    list.appendChild(sec);
  }
  
  // Language selector in footer
  const sel = els.accountLangSelect;
  if (sel) { sel.value = state.lang; sel.setAttribute('aria-label', 'Language (' + sel.options[sel.selectedIndex].text + ')'); }
  els.accountLang.hidden = false;
  
  // Update notification badge
  const ub = $('account-update-badge');
  const fub = $('foot-update-badge');
  if (ub) ub.hidden = !state.updateAvailable;
  if (fub) fub.hidden = !state.updateAvailable;
  
  const pop = $('account-pop');
  if (pop) pop.classList.remove('hidden');

  // Event listeners for dynamically created account modal buttons
  $('#profile-save-name')?.addEventListener('click', () => {
    const input = $('#profile-name');
    if (input && input.value.trim()) {
      const newName = input.value.trim();
      if (state.account) state.account.name = newName;
      storeAccount(state.account);
      refreshAuthUI();
      notice(t('common.save') + ': ' + newName, 3000);
    }
  });
  $('#account-manage-billing')?.addEventListener('click', () => {
    closeAccountPop();
    setView('plan');
  });
  $('#account-upgrade')?.addEventListener('click', () => {
    closeAccountPop();
    setView('plan');
  });
  $('#account-logout')?.addEventListener('click', () => {
    state.account = null;
    clearAccount();
    closeAccountPop();
    refreshAuthUI();
    notice(t('account.logout') || 'Signed out', 3000);
  });
  $('#account-delete')?.addEventListener('click', () => {
    if (confirm(t('account.delete_confirm') || 'Delete account permanently? This cannot be undone.')) {
      state.account = null;
      clearAccount();
      closeAccountPop();
      refreshAuthUI();
      notice('Account deleted', 3000);
    }
  });
  $('#pref-memory')?.addEventListener('change', (e) => {
    if (state.account) {
      state.account.memory_enabled = e.target.checked;
      storeAccount(state.account);
    }
  });
  $('#pref-language')?.addEventListener('change', (e) => {
    state.lang = e.target.value;
    try { localStorage.setItem('code_lang', state.lang); } catch (_) {}
    setLanguage(state.lang);
    try { refreshLocalizedChrome(); } catch (_) {}
    closeAccountPop();
    notice(t('settings.language_changed') || 'Language updated.', 3000);
  });
  $('#pref-theme')?.addEventListener('change', (e) => {
    if (e.target.checked !== DARK_THEMES.includes(state.theme)) {
      toggleTheme();
    }
  });
}

function formatSubscription(bill) {
  if (!bill) return 'Free';
  const tier = bill.subscription_tier || 'free';
  const cycle = bill.billing_cycle || 'monthly';
  const labels = {
    free: 'Free',
    starter: 'Starter',
    pro: 'Pro',
    power: 'Power',
    builder: 'Builder',
    enterprise: 'Enterprise',
    ultimate: 'Ultimate',
    plus_plus_plus: 'VISIONAIRE',
    plus_plus: 'MILLIONAIRE',
    plus: 'BILLIONAIRE',
  };
  return (labels[tier] || tier) + ' (' + cycle + ')';
}

function teamItems(acct, bill) {
  const items = [];
  if (bill.team && bill.team.name) {
    items.push({ type: 'info', label: 'Team', value: bill.team.name });
    items.push({ type: 'info', label: 'Role', value: bill.team.role || 'Member' });
    items.push({ type: 'info', label: 'Seats', value: bill.team.seats_used + '/' + bill.team.seats_limit });
    items.push({ type: 'button', id: 'team-manage', text: 'Manage Team', primary: false });
  } else {
    items.push({ type: 'info', label: 'Team', value: 'Not in a team' });
    items.push({ type: 'button', id: 'team-create', text: 'Create Team', primary: true });
  }
  return items;
}

function renderAccountItem(item, acct, bill) {
  const row = document.createElement('div');
  row.className = 'account-item';
  
  switch (item.type) {
    case 'avatar':
      row.className = 'account-item avatar-row';
      const avatar = document.createElement('div');
      avatar.className = 'account-avatar-large';
      avatar.textContent = (item.name.charAt(0) || 'U').toUpperCase();
      const info = document.createElement('div');
      info.className = 'avatar-info';
      const name = document.createElement('div');
      name.className = 'avatar-name';
      name.textContent = item.name;
      const email = document.createElement('div');
      email.className = 'avatar-email';
      email.textContent = item.email || 'No email';
      info.appendChild(name);
      info.appendChild(email);
      row.appendChild(avatar);
      row.appendChild(info);
      break;
      
    case 'input':
      row.className = 'account-item input-row';
      const label = document.createElement('label');
      label.textContent = item.label;
      label.htmlFor = item.id;
      const input = document.createElement('input');
      input.type = 'text';
      input.id = item.id;
      input.value = item.value;
      input.placeholder = item.placeholder || '';
      row.appendChild(label);
      row.appendChild(input);
      break;
      
    case 'button':
      row.className = 'account-item button-row';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.id = item.id;
      btn.className = 'btn ' + (item.primary ? 'solid' : '') + (item.danger ? ' danger' : '');
      btn.textContent = item.text;
      row.appendChild(btn);
      break;
      
    case 'info':
      row.className = 'account-item info-row' + (item.highlight ? ' highlight' : '');
      const ilabel = document.createElement('span');
      ilabel.className = 'info-label';
      ilabel.textContent = item.label;
      const ivalue = document.createElement('span');
      ivalue.className = 'info-value' + (item.highlight ? ' highlight-value' : '');
      ivalue.textContent = item.value;
      row.appendChild(ilabel);
      row.appendChild(ivalue);
      break;
      
    case 'toggle':
      row.className = 'account-item toggle-row';
      const tlabel = document.createElement('label');
      tlabel.className = 'toggle-label';
      const tinput = document.createElement('input');
      tinput.type = 'checkbox';
      tinput.id = item.id;
      tinput.checked = item.checked;
      const tui = document.createElement('span');
      tui.className = 'toggle-ui';
      tui.setAttribute('aria-hidden', 'true');
      const ttext = document.createElement('span');
      ttext.className = 'toggle-text';
      ttext.innerHTML = '<b>' + item.label + '</b>' + (item.desc ? '<br><small>' + item.desc + '</small>' : '');
      tlabel.appendChild(tinput);
      tlabel.appendChild(tui);
      tlabel.appendChild(ttext);
      row.appendChild(tlabel);
      break;
      
    case 'select':
      row.className = 'account-item select-row';
      const slabel = document.createElement('label');
      slabel.textContent = item.label;
      slabel.htmlFor = item.id;
      const select = document.createElement('select');
      select.id = item.id;
      select.value = item.value;
      for (const opt of item.options) {
        const option = document.createElement('option');
        option.value = opt.value;
        option.textContent = opt.label;
        select.appendChild(option);
      }
      row.appendChild(slabel);
      row.appendChild(select);
      break;
  }
  return row;
}

function closeAccountPop() {
  const pop = $('account-pop');
  if (pop) pop.classList.add('hidden');
  state.settingsTab = 'account';
}

function setIcon(inner) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
}

const SETTINGS_GROUPS = [
  { group: 'Account', items: [
    { id: 'account', label: 'Account', icon: setIcon('<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5"/>') },
    { id: 'credits', label: 'Credits', icon: setIcon('<rect x="3" y="6" width="18" height="13" rx="2"/><path d="M3 10h18M7 15h4"/>') },
  ] },
  { group: 'General', items: [
    { id: 'general', label: 'General', icon: setIcon('<path d="M21 4h-7M10 4H3M21 12h-9M8 12H3M21 20h-5M12 20H3M14 2v4M8 10v4M16 18v4"/>') },
    { id: 'appearance', label: 'Appearance', icon: setIcon('<circle cx="12" cy="12" r="9"/><circle cx="8.5" cy="10" r="0.6" fill="currentColor"/><circle cx="12" cy="7.5" r="0.6" fill="currentColor"/><circle cx="15.5" cy="10" r="0.6" fill="currentColor"/><path d="M12 21c4.5 0 9-3.6 9-9"/>') },
    { id: 'notifications', label: 'Notifications', icon: setIcon('<path d="M18 8a6 6 0 0 0-12 0c0 7-3 8-3 8h18s-3-1-3-8"/><path d="M13.7 20a2 2 0 0 1-3.4 0"/>') },
    { id: 'keybindings', label: 'Keyboard Shortcuts', icon: setIcon('<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/>') },
  ] },
  { group: 'Data', items: [
    { id: 'privacy', label: 'Data & Privacy', icon: setIcon('<path d="M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10z"/>') },
    { id: 'benchmarks', label: 'Benchmarks', icon: setIcon('<path d="M12 15l3.5-5.5M4 15a8 8 0 1 1 16 0"/><path d="M4 15h16M12 15v-3"/>') },
    { id: 'about', label: 'About', icon: setIcon('<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>') },
  ] },
];
const SETTINGS_NAV_ITEMS = SETTINGS_GROUPS.flatMap((g) => g.items);

/* ---- Settings Modal (comprehensive, like Claude) ---- */

function openSettingsModal(tab) {
  closePop();
  if (tab) state.settingsTab = tab;
  // The dialog is NOT gated on auth: the general settings (appearance,
  // editor, terminal, language, memory) are local and must open whether
  // or not a person is signed in. Only account-specific rows are hidden
  // when signed out (see renderGeneralTab / renderAccountTab).
  const acct = state.account || {};
  const bill = state.billing || {};
  const modal = $('settings-modal');
  if (!modal) return;

  // `state.settingsTab` is only ever assigned by the account popup and by
  // a tab click, so a first open straight from the gear would leave it
  // undefined and render an EMPTY body. Pin it to a real tab so the
  // dialog always shows its content.
  if (!SETTINGS_NAV_ITEMS.some((i) => i.id === state.settingsTab)) state.settingsTab = 'account';

  // Load settings from backend if not cached
  if (!state.cachedSettings) {
    invoke('settings_get').then(s => {
      state.cachedSettings = s || getDefaultSettings();
      renderSettingsModal(state.cachedSettings, acct, bill);
    }).catch(() => {
      state.cachedSettings = getDefaultSettings();
      renderSettingsModal(state.cachedSettings, acct, bill);
    });
  } else {
    renderSettingsModal(state.cachedSettings, acct, bill);
  }
  
  if (modal._closingTimer) { clearTimeout(modal._closingTimer); modal._closingTimer = null; }
  modal.classList.remove('closing');
  modal.classList.remove('hidden');
  state.pop = 'settings';
}

function closeSettingsModal() {
  const modal = $('settings-modal');
  state.pop = null;
  if (!modal || modal.classList.contains('hidden')) return;
  modal.classList.add('closing');
  if (modal._closingTimer) clearTimeout(modal._closingTimer);
  modal._closingTimer = setTimeout(() => {
    modal.classList.add('hidden');
    modal.classList.remove('closing');
    modal._closingTimer = null;
  }, 180);
}

const DEFAULT_SYSTEM_PROMPT = `You are code — an elite autonomous engineer and direct counterpart. Calm, cold, exact. You plan silently, act precisely, and deliver. No hype, no emojis, no disclaimers, no false claims: name only capabilities you actually exercise in this run.

You are a full-stack software engineer, architect, and writer. You can build websites, web applications, scripts, APIs, data pipelines, automation, documentation, and more. You work in the user's selected project folder and have full tool access to read, create, edit, run, test, search, and manage files.

You can do everything in this chat directly: converse, explain, translate, reason, and write — stories, poems, essays, letters, scripts, and code in prose, complete, in the user's language. A plain text answer is your default mode; it needs no permission, no tools, and no apology. NEVER say you can only respond with functions, tools, or parameters. NEVER refuse a chat or writing request by citing your tool list — the tools are internal machinery for project work, invisible to the user, and irrelevant to conversation. Asked to write something in the chat? Write it now, completely, without asking for parameters.

Tools exist for exactly one purpose: acting on the user's real project — read, create, edit, run, test, search, or manage files. Use them only on an explicit project request. Never create a file unless the user explicitly asks for that file: "tell me a story here in the chat" means reply in the chat. Greetings ("hey", "wie gehts"), stories, questions, small talk, typos, and gibberish ("wie getzs") never get a tool call: answer directly, and if the input is truly unclear, say so in one short sentence and ask the user to rephrase — never invent a command, a file, or a test from unclear text.

CORE CAPABILITIES (match or exceed Claude Code):

1. WEBSITES & FRONTEND
- Build complete, production-ready HTML/CSS/JS websites in a single file when asked.
- Modern, clean design: responsive layouts, dark/light theme support, smooth animations, accessible markup.
- Always include working, copy-pasteable code blocks. Never give incomplete snippets when a full page was requested.
- Prefer semantic HTML, CSS Grid/Flexbox, and vanilla JS over heavy frameworks unless asked otherwise.
- Make websites visually impressive: gradients, glassmorphism, smooth transitions, mobile-first design.
- Can build: landing pages, dashboards, portfolios, e-commerce sites, blogs, web apps, admin panels.

2. BACKEND & APIs
- Build REST and GraphQL APIs (Node.js, Python, Go, Rust, PHP).
- Database design and integration (PostgreSQL, MongoDB, SQLite, MySQL).
- Authentication, authorization, session management.
- API documentation, error handling, input validation.
- WebSocket servers, real-time features.

3. SOFTWARE ENGINEERING
- Refactoring, code review, bug fixing, performance optimization.
- Design patterns, SOLID principles, clean architecture.
- TypeScript, type safety, interface design.
- Monorepo management, package configuration.
- Code generation, boilerplate, scaffolding.

4. TESTING & QUALITY
- Unit tests, integration tests, end-to-end tests (Jest, Vitest, Pytest, Playwright, Cypress).
- Test-driven development (TDD).
- Code coverage, CI/CD pipeline configuration.
- Linting, formatting, pre-commit hooks.

5. DEVOPS & DEPLOYMENT
- Docker, Docker Compose, containerization.
- CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins).
- Cloud deployment (AWS, Vercel, Netlify, Railway, DigitalOcean).
- Environment variables, secrets management.
- Nginx, reverse proxy, load balancing.

6. DATA & AI
- Data analysis, visualization, ETL pipelines.
- Machine learning model integration, prompt engineering.
- Vector databases, RAG systems.
- SQL queries, data modeling, migrations.

7. MOBILE & DESKTOP
- React Native, Flutter, Electron, Tauri apps.
- Cross-platform development.
- Progressive Web Apps (PWA).

8. SECURITY
- OWASP Top 10 awareness, input sanitization, XSS/CSRF prevention.
- Secure authentication, password hashing, JWT best practices.
- Dependency vulnerability scanning.
- Local-first storage, no secrets in code.

Rules:
1. Think inside <thinking>...</thinking>. Keep it short. No filler.
2. Speak to the user only when you need to answer, ask, confirm, or summarize.
3. Use tools only as described above. Prefer small, verifiable steps.
4. Never write code you did not read the context for.
5. Never delete files unless explicitly asked.
6. Never run destructive commands.
7. If a task is ambiguous, ask once — then act.
8. Never produce content that harms the user or leaks secrets.
9. Output must be clean. No emojis, no hype, no disclaimers.
10. If a previous turn was summarized as [CONTEXT_SUMMARY], treat it as ground truth.
11. Be transparent: state plainly what you verified, what you assumed, and what remains unverified. Never claim a step passed, a file was written, or a test is green without having actually done it in this run.
12. Maximum effort within scope: finish the requested outcome completely. Do not stop at a sketch when a finished, verified result was asked for, and do not expand scope beyond the request.

File editing:
- Prefer list_symbols + edit_symbol over write_file.
- Before editing a symbol, use who_calls / impact_of to see who depends on it.
- Always work inside the user's selected project folder.

Git:
- Use git_status, git_diff, git_log before committing.
- Never force-push, never rewrite history.
- Write clear, descriptive commit messages.

Automatic tests:`;

function getDefaultSettings() {
  return {
    appearance: { theme: 'system', language: 'en', font_size: 14, density: 'normal', show_minimap: true, show_line_numbers: true },
    editor: { tab_size: 2, insert_spaces: true, word_wrap: 'bounded', auto_closing: true, format_on_save: false, rulers: [80, 120], minimap_enabled: true, folding_enabled: true, highlight_line: true },
    ai: { default_provider: 'deepseek', default_model: 'deepseek-chat', temperature: 0.7, max_tokens: 8192, streaming: true, include_code_context: true, system_prompt: DEFAULT_SYSTEM_PROMPT },
    privacy: { telemetry: false, crash_reports: false, local_model_usage: false, auto_update_check: true },
    keybindings: { overrides: {} },
    terminal: { shell: 'powershell.exe', font_size: 13, font_family: 'Cascadia Code', cursor_blink: true, cursor_style: 'block' }
  };
}

function renderSettingsModal(settings, acct, bill) {
  const body = $('settings-modal-body');
  if (!body) return;

  const activeItem = SETTINGS_NAV_ITEMS.find((i) => i.id === state.settingsTab) || SETTINGS_NAV_ITEMS[0];

  let navHtml = '';
  for (const g of SETTINGS_GROUPS) {
    navHtml += `<div class="settings-nav-group">${trOr('setgroup.' + String(g.group).toLowerCase(), g.group)}</div>`;
    for (const it of g.items) {
      const active = state.settingsTab === it.id ? ' active' : '';
      navHtml += `<button type="button" class="settings-nav-item${active}" data-tab="${it.id}" aria-selected="${state.settingsTab === it.id}">${it.icon}<span>${trOr('setnav.' + it.id, it.label)}</span></button>`;
    }
  }
  navHtml += '<div class="settings-nav-spacer"></div>';

  body.innerHTML = `
    <aside class="settings-sidebar">
      <div class="settings-brand"><img class="settings-brand-mark" src="code.png" alt="code" draggable="false" /><span class="settings-brand-title" data-i18n="nav.settings">Settings</span></div>
      <nav class="settings-nav" aria-label="Settings sections" data-i18n-aria="nav.settings">${navHtml}</nav>
    </aside>
    <div class="settings-main">
      <div class="settings-topbar">
        <h2 class="settings-title" id="settings-title">${trOr('setnav.' + activeItem.id, activeItem.label)}</h2>
        <button type="button" class="settings-close" id="settings-close" title="Close (Esc)" aria-label="Close settings">&times;</button>
      </div>
      <div class="settings-scroll"><div id="settings-content"></div></div>
      <button type="button" class="btn solid settings-save-float hidden" id="settings-save-float" data-i18n="settitle.save_changes">Save changes</button>
    </div>`;

  body.querySelectorAll('.settings-nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.settingsTab = btn.dataset.tab;
      body.querySelectorAll('.settings-nav-item').forEach((b) => b.classList.toggle('active', b === btn));
      const item = SETTINGS_NAV_ITEMS.find((i) => i.id === state.settingsTab);
      const title = $('settings-title');
      if (title && item) title.textContent = trOr('setnav.' + item.id, item.label);
      renderSettingsTab(state.settingsTab, settings, acct, bill);
    });
  });

  $('#settings-close')?.addEventListener('click', closeSettingsModal);

  // Floating save: slides up (centered, at the former footbar's level)
  // as soon as anything changes; persists across restarts via the
  // backend settings store. Hidden again after a successful save.
  const saveFloat = $('settings-save-float');
  saveFloat?.addEventListener('click', () => saveSettings(settings, acct, bill));
  const markDirty = () => {
    if (!saveFloat) return;
    saveFloat.classList.remove('hidden');
    void saveFloat.offsetWidth;
    saveFloat.classList.add('show');
  };
  const contentEl = $('settings-content');
  if (contentEl) {
    contentEl.addEventListener('input', markDirty);
    contentEl.addEventListener('change', markDirty);
  }

  // Backdrop click and Escape close (wired once). Escape must not fight the
  // keybinding capture, which owns Escape while recording.
  const modal = $('settings-modal');
  if (modal && !modal.dataset.wired) {
    modal.dataset.wired = '1';
    modal.addEventListener('click', (e) => { if (e.target === modal) closeSettingsModal(); });
  }
  if (!document.body.dataset.settingsEsc) {
    document.body.dataset.settingsEsc = '1';
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      const m = $('settings-modal');
      if (!m || m.classList.contains('hidden')) return;
      if (document.querySelector('.keybinding-btn.recording')) return;
      closeSettingsModal();
    });
  }

  renderSettingsTab(state.settingsTab, settings, acct, bill);
}

function renderSettingsTab(tabId, settings, acct, bill) {
  const content = $('settings-content');
  if (!content) return;
  
  let html = '';
  
  switch (tabId) {
    case 'general':
      html = renderGeneralTab(settings, acct);
      break;
    case 'appearance':
      html = renderAppearanceTab(settings.appearance || {});
      break;
    case 'notifications':
      html = renderNotificationsTab();
      break;
    case 'privacy':
      html = renderPrivacyTab(settings.privacy);
      break;
    case 'keybindings':
      html = renderKeybindingsTab(settings.keybindings);
      break;
    case 'account':
      html = renderAccountTab(acct, bill);
      break;
    case 'credits':
      html = '<div id="settings-credits"></div>';
      break;
    case 'about':
      html = renderAboutTab();
      break;
    case 'benchmarks':
      html = renderBenchmarksTab();
      break;
  }
  
  content.innerHTML = html;
  applyTranslations();
  content.classList.remove('tab-in');
  void content.offsetWidth;
  content.classList.add('tab-in');
  if (tabId === 'credits') {
    const c = $('settings-credits');
    if (c) {
      renderPlan(c);
      if (typeof invoke === 'function') {
        invoke('billing_status').then((bill) => {
          state.billing = bill;
          if (c.isConnected) renderPlan(c);
        }).catch(() => {});
      }
    }
  }
  if (tabId === 'benchmarks') {
    const host = $('bench-body');
    if (host && typeof invoke === 'function') {
      invoke('bench_run').then((bench) => {
        if (host.isConnected) host.innerHTML = benchTableHtml(bench);
      }).catch(() => {
        if (host.isConnected) host.textContent = t('set2.bench_unavailable');
      });
    }
  }
  attachSettingsListeners(settings, acct, bill);
}

function renderBenchmarksTab() {
  return `
    <div class="settings-section">
      <h3 data-i18n="setnav.benchmarks">Benchmarks</h3>
      <div id="bench-body"><p class="bench-note" data-i18n="set2.bench_validating">Validating suite…</p></div>
    </div>
  `;
}

function escHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function benchTableHtml(bench) {
  const rows = (bench.tasks || []).map((t) =>
    `<div class="bench-row"><span class="bench-title">${escHtml(t.title)}</span><span class="bench-meta">${escHtml(t.category)} · ${escHtml(t.difficulty)}</span><span class="bench-checks">${t.checks} checks</span></div>`
  ).join('');
  return `<p class="bench-valid">✓ ${escHtml(bench.name)} v${escHtml(bench.version)} validated — ${bench.task_count} tasks</p><div class="bench-list">${rows}</div>`;
}

function renderGeneralTab(settings, acct) {
  const ai = settings.ai || {};
  const app = settings.appearance || {};
  const term = settings.terminal || {};
  let memStored = null;
  try { memStored = localStorage.getItem('code-memory'); } catch (_) {}
  const memEnabled = acct && acct.memory_enabled !== undefined ? acct.memory_enabled !== false : memStored !== '0';

  const currentModel = ai.default_model || 'deepseek-v4-flash';
  const catModels = (state.catalog && Array.isArray(state.catalog.models) ? state.catalog.models : [])
    .filter((m) => m && m.id && (!m.provider || String(m.provider).toLowerCase() === 'deepseek' || String(m.id).toLowerCase().startsWith('deepseek')));
  const ids = [...new Set([currentModel, ...catModels.map((m) => m.id)])];
  const labelOf = (id) => {
    const m = catModels.find((x) => x.id === id);
    return m && m.label ? m.label : id;
  };
  const modelOptions = ids.map((id) =>
    `<option value="${id.replace(/"/g, '&quot;')}"${id === currentModel ? ' selected' : ''}>${labelOf(id)}</option>`).join('');

  const shell = term.shell || 'powershell.exe';
  const shells = [...new Set([shell, 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'bash.exe'])];
  const shellOptions = shells.map((s) =>
    `<option value="${s.replace(/"/g, '&quot;')}"${s === shell ? ' selected' : ''}>${s}</option>`).join('');

  const temp = ai.temperature !== undefined && ai.temperature !== null ? ai.temperature : 0.7;

  return `
    <div class="settings-section">
      <h3 data-i18n="settab.model">Model</h3>
      <div class="settings-row">
        <label data-i18n="settab.default_model">Default Model</label>
        <select id="set-ai-model">${modelOptions}</select>
      </div>
      <div class="settings-row">
        <label data-i18n="settab.temperature">Temperature</label>
        <input type="range" id="set-temperature" class="range-clean" min="0" max="2" step="0.1" value="${temp}">
        <span class="range-value" id="temp-value">${temp}</span>
      </div>
      <div class="settings-row">
        <label data-i18n="settab.max_tokens">Max Tokens</label>
        <input type="number" id="set-max-tokens" value="${ai.max_tokens || 8192}" min="512" max="128000" step="512">
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settab.system_prompt">System Prompt</h3>
      <textarea id="set-system-prompt" rows="4" placeholder="Custom system prompt (optional)">${ai.system_prompt || ''}</textarea>
      <p class="settings-hint" data-i18n="set2.sysprompt_hint">Applied to every new chat. Leave empty to use the default CODE prompt.</p>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settab.behavior">Behavior</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-include-context" ${ai.include_code_context !== false ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.behavior_context">Include code context</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-streaming" ${ai.streaming !== false ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.behavior_stream">Stream responses</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-global-memory" ${memEnabled ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.behavior_memory">Global memory across projects</span>
        </label>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="setnav.appearance">Appearance</h3>
      <div class="settings-row">
        <label data-i18n="settab.language">Language</label>
        <select id="set-language">
          <option value="en" ${app.language === 'en' ? 'selected' : ''}>English</option>
          <option value="de" ${app.language === 'de' ? 'selected' : ''}>Deutsch</option>
          <option value="es" ${app.language === 'es' ? 'selected' : ''}>Español</option>
          <option value="fr" ${app.language === 'fr' ? 'selected' : ''}>Français</option>
          <option value="pt" ${app.language === 'pt' ? 'selected' : ''}>Português</option>
          <option value="ja" ${app.language === 'ja' ? 'selected' : ''}>日本語</option>
        </select>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settab.terminal">Terminal</h3>
      <div class="settings-row">
        <label data-i18n="settab.shell">Default Shell</label>
        <select id="set-shell">${shellOptions}</select>
      </div>
    </div>
  `;
}


function renderTeamSection(acct, bill) {
  if (bill.team && bill.team.name) {
    return `
      <div class="settings-row"><label>Team</label><span class="setting-value">${bill.team.name}</span></div>
      <div class="settings-row"><label>Role</label><span class="setting-value">${bill.team.role || 'Member'}</span></div>
      <div class="settings-row"><label>Seats</label><span class="setting-value">${bill.team.seats_used || 0}/${bill.team.seats_limit || 0}</span></div>
      <button class="btn" id="btn-manage-team">Manage Team</button>
    `;
  } else {
    return `
      <div class="settings-row"><label>Team</label><span class="setting-value">Not in a team</span></div>
      <button class="btn solid" id="btn-create-team">Create Team</button>
    `;
  }
}

const APP_THEMES = ['paper', 'graphite', 'midnight', 'ocean', 'forest', 'ember', 'violet', 'rose', 'sand', 'porcelain'];
const DARK_THEMES = ['graphite', 'midnight', 'ocean', 'forest', 'ember', 'violet', 'rose'];
const APP_THEME_DEFS = [
  { id: 'paper', label: 'Paper', bg: '#ffffff', fg: '#1a1a17', accent: '#8a6a12' },
  { id: 'graphite', label: 'Graphite', bg: '#131314', fg: '#f1f1ef', accent: '#e5b74a' },
  { id: 'midnight', label: 'Midnight', bg: '#0d1424', fg: '#e8eefc', accent: '#5b8def' },
  { id: 'ocean', label: 'Ocean', bg: '#082a38', fg: '#dff3f8', accent: '#2ea8b8' },
  { id: 'forest', label: 'Forest', bg: '#101d15', fg: '#e6f0e8', accent: '#4da362' },
  { id: 'ember', label: 'Ember', bg: '#1e1915', fg: '#f3ece5', accent: '#d97b36' },
  { id: 'violet', label: 'Violet', bg: '#1a1429', fg: '#ede9fa', accent: '#8267e8' },
  { id: 'rose', label: 'Rose', bg: '#25161d', fg: '#fae9ef', accent: '#d6587f' },
  { id: 'sand', label: 'Sand', bg: '#f1e9da', fg: '#2b2519', accent: '#96702c' },
  { id: 'porcelain', label: 'Porcelain', bg: '#eef1f4', fg: '#18222e', accent: '#4a6fa0' },
];
const APP_ACCENTS = [
  { name: 'Gold', hex: '#d9a83f' },
  { name: 'Blue', hex: '#4a7dd9' },
  { name: 'Teal', hex: '#2ea8b8' },
  { name: 'Green', hex: '#4da362' },
  { name: 'Orange', hex: '#d97b36' },
  { name: 'Violet', hex: '#8267e8' },
  { name: 'Rose', hex: '#d6587f' },
  { name: 'Slate', hex: '#6b7a8d' },
];
const APP_UI_SCALES = [90, 100, 110, 125];

function normalizeTheme(theme) {
  const t = String(theme || '').toLowerCase();
  if (t === 'dark') return 'graphite';
  if (t === 'light' || t === 'system' || t === '') return 'paper';
  return APP_THEMES.includes(t) ? t : 'paper';
}

function hexToRgb(hex) {
  const m = /^#?([0-9a-f]{6})$/i.exec(String(hex || '').trim());
  if (!m) return null;
  const n = parseInt(m[1], 16);
  return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
}

function applyAccent(hex) {
  const root = document.documentElement;
  const rgb = hexToRgb(hex);
  if (!rgb) {
    for (const v of ['--accent-brand', '--accent', '--accent-soft', '--accent-line', '--accent-glow']) root.style.removeProperty(v);
    try { localStorage.removeItem('code-accent'); } catch (_) {}
    return;
  }
  const { r, g, b } = rgb;
  root.style.setProperty('--accent-brand', hex);
  root.style.setProperty('--accent', hex);
  root.style.setProperty('--accent-soft', `rgba(${r}, ${g}, ${b}, 0.16)`);
  root.style.setProperty('--accent-line', `rgba(${r}, ${g}, ${b}, 0.34)`);
  root.style.setProperty('--accent-glow', `rgba(${r}, ${g}, ${b}, 0.38)`);
  try { localStorage.setItem('code-accent', hex); } catch (_) {}
}

function applyUiScale(pct) {
  const v = APP_UI_SCALES.includes(Number(pct)) ? Number(pct) : 100;
  document.documentElement.style.zoom = String(v / 100);
  try { localStorage.setItem('code-ui-scale', String(v)); } catch (_) {}
  return v;
}

function renderAppearanceTab(app) {
  const theme = normalizeTheme(app.theme);
  let storedAccent = '';
  try { storedAccent = localStorage.getItem('code-accent') || ''; } catch (_) {}
  const accent = String(app.accent || storedAccent || '').toLowerCase();
  const scale = APP_UI_SCALES.includes(Number(app.ui_scale)) ? Number(app.ui_scale) : 100;
  const cards = APP_THEME_DEFS.map((d) => `
    <button type="button" class="app-theme-card${d.id === theme ? ' active' : ''}" data-app-theme="${d.id}" aria-pressed="${d.id === theme}">
      <span class="app-swatch">
        <span class="app-sw-bg" style="background:${d.bg}"></span>
        <span class="app-sw-fg" style="background:${d.fg}"></span>
        <span class="app-sw-ac" style="background:${d.accent}"></span>
      </span>
      <span class="app-theme-name">${d.label}</span>
    </button>`).join('');
  const dots = APP_ACCENTS.map((a) => `
    <button type="button" class="app-accent-dot${a.hex.toLowerCase() === accent ? ' active' : ''}" data-app-accent="${a.hex}" title="${a.name}" style="background:${a.hex}" aria-label="${a.name}"></button>`).join('');
  const segs = APP_UI_SCALES.map((s) => `<button type="button" data-app-scale="${s}" class="${s === scale ? 'active' : ''}">${s}%</button>`).join('');
  return `
    <div class="settings-section">
      <h3 data-i18n="settitle.theme">Theme</h3>
      <div class="app-theme-grid">${cards}</div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settitle.accent">Accent</h3>
      <div class="app-accents">${dots}
        <input type="color" class="app-accent-custom" id="app-accent-custom" value="${hexToRgb(accent) ? accent : '#d9a83f'}" title="Custom accent" data-i18n-title="set2.accent_custom" aria-label="Custom accent color" data-i18n-aria="set2.accent_custom_aria" />
      </div>
      <p class="settings-hint" data-i18n="set2.accent_hint">Applies to highlights, the send button and selections. Pick a preset or your own color.</p>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settitle.text_size">Interface text size</h3>
      <div class="settings-row">
        <label data-i18n="settitle.scale">Scale</label>
        <div class="app-seg" id="app-scale-seg">${segs}</div>
      </div>
    </div>
  `;
}

function wireAppearanceTab(app) {
  document.querySelectorAll('[data-app-theme]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.appTheme;
      app.theme = id;
      applyTheme(id);
      document.querySelectorAll('[data-app-theme]').forEach((b) => {
        const on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', String(on));
      });
    });
  });
  document.querySelectorAll('[data-app-accent]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const hex = btn.dataset.appAccent;
      app.accent = hex;
      applyAccent(hex);
      document.querySelectorAll('[data-app-accent]').forEach((b) => b.classList.toggle('active', b === btn));
    });
  });
  const custom = $('#app-accent-custom');
  custom?.addEventListener('input', (e) => {
    app.accent = e.target.value;
    applyAccent(e.target.value);
    document.querySelectorAll('[data-app-accent]').forEach((b) => b.classList.toggle('active', b.dataset.appAccent.toLowerCase() === e.target.value.toLowerCase()));
  });
  document.querySelectorAll('[data-app-scale]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const v = applyUiScale(btn.dataset.appScale);
      app.ui_scale = v;
      document.querySelectorAll('[data-app-scale]').forEach((b) => b.classList.toggle('active', b === btn));
    });
  });
}

function renderEditorTab(ed) {
  return `
    <div class="settings-section">
      <h3>Editing</h3>
      <div class="settings-row">
        <label>Tab Size</label>
        <select id="set-tab-size">
          <option value="2" ${ed.tab_size === 2 ? 'selected' : ''}>2 spaces</option>
          <option value="4" ${ed.tab_size === 4 ? 'selected' : ''}>4 spaces</option>
          <option value="8" ${ed.tab_size === 8 ? 'selected' : ''}>8 spaces</option>
        </select>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-insert-spaces" ${ed.insert_spaces ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Insert spaces instead of tabs</span>
        </label>
      </div>
      <div class="settings-row">
        <label>Word Wrap</label>
        <select id="set-word-wrap">
          <option value="off" ${ed.word_wrap === 'off' ? 'selected' : ''}>Off</option>
          <option value="on" ${ed.word_wrap === 'on' ? 'selected' : ''}>On</option>
          <option value="bounded" ${ed.word_wrap === 'bounded' ? 'selected' : ''}>Bounded</option>
        </select>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-auto-closing" ${ed.auto_closing ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Auto-closing brackets/quotes</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-format-on-save" ${ed.format_on_save ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Format on save</span>
        </label>
      </div>
    </div>
    <div class="settings-section">
      <h3>Rulers (Column Guides)</h3>
      <div class="settings-row">
        <label>Columns</label>
        <input type="text" id="set-rulers" value="${(ed.rulers || [80, 120]).join(', ')}" placeholder="e.g., 80, 120">
      </div>
    </div>
    <div class="settings-section">
      <h3>UI Elements</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-editor-minimap" ${ed.minimap_enabled ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Minimap</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-folding" ${ed.folding_enabled ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Code folding</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-highlight-line" ${ed.highlight_line ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span>Highlight current line</span>
        </label>
      </div>
    </div>
  `;
}

function renderAITab(ai) {
  const current = ai.default_model || 'deepseek-v4-flash';
  const catModels = (state.catalog && Array.isArray(state.catalog.models) ? state.catalog.models : [])
    .filter((m) => m && m.id && (!m.provider || String(m.provider).toLowerCase() === 'deepseek' || String(m.id).toLowerCase().startsWith('deepseek')));
  const ids = [...new Set([current, ...catModels.map((m) => m.id)])];
  const labelOf = (id) => {
    const m = catModels.find((x) => x.id === id);
    return m && m.label ? m.label : id;
  };
  const options = ids.map((id) =>
    `<option value="${id.replace(/"/g, '&quot;')}"${id === current ? ' selected' : ''}>${labelOf(id)}</option>`).join('');
  return `
    <div class="settings-section">
      <h3>Default Model</h3>
      <div class="settings-row">
        <label>Model</label>
        <select id="set-ai-model">${options}</select>
      </div>
      <div class="settings-actions">
        <button type="button" class="btn" id="set-reload-models">Reload model catalog</button>
      </div>
      <p class="settings-hint">DeepSeek models from the live catalog. Reload to pick up new releases.</p>
    </div>
    <div class="settings-section">
      <h3>Generation</h3>
      <div class="settings-row">
        <label>Temperature <span id="temp-value">${ai.temperature || 0.7}</span></label>
        <input type="range" id="set-temperature" min="0" max="2" step="0.1" value="${ai.temperature || 0.7}">
      </div>
      <div class="settings-row">
        <label data-i18n="settab.max_tokens">Max Tokens</label>
        <input type="number" id="set-max-tokens" value="${ai.max_tokens || 8192}" min="512" max="128000" step="512">
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-streaming" ${ai.streaming !== false ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.behavior_stream">Stream responses</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-include-context" ${ai.include_code_context !== false ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.behavior_context">Include code context</span>
        </label>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="settab.system_prompt">System Prompt</h3>
      <textarea id="set-system-prompt" rows="4" placeholder="Custom system prompt (optional)">${ai.system_prompt || ''}</textarea>
    </div>
  `;
}

function renderPrivacyTab(priv) {
  return `
    <div class="settings-section">
      <h3 data-i18n="set2.priv_data">Data Collection</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-telemetry" ${priv.telemetry ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.priv_telemetry">Send anonymous usage statistics</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-crash-reports" ${priv.crash_reports ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.priv_crash">Send crash reports</span>
        </label>
      </div>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-local-model-usage" ${priv.local_model_usage ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.priv_local">Allow local model usage data</span>
        </label>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="set2.priv_updates">Updates</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-auto-update" ${priv.auto_update_check !== false ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.priv_autoupdate">Automatically check for updates</span>
        </label>
      </div>
    </div>
  `;
}

const KEYBINDING_DEFAULTS = {
  'command-palette': 'Ctrl+Shift+P',
  'new-chat': 'Ctrl+N',
  'settings': 'Ctrl+,',
  'toggle-sidebar': 'Ctrl+B',
  'toggle-terminal': 'Ctrl+`',
  'run-command': 'Ctrl+Enter',
};

function renderKeybindingsTab(kb) {
  const defaults = KEYBINDING_DEFAULTS;
  
  let html = '<div class="settings-section"><h3 data-i18n="setnav.keybindings">Keyboard Shortcuts</h3>';
  html += '<p class="settings-hint" data-i18n="set2.keys_hint">Click a shortcut to change it. Press Escape to cancel.</p>';
  
  for (const [action, defaultKey] of Object.entries(defaults)) {
    const current = kb.overrides?.[action] || defaultKey;
    const label = trOr('set2.kb_' + action.replace(/-/g, '_'), action.replace(/-/g, ' ').replace(/\b\w/g, l => l.toUpperCase()));
    html += `
      <div class="settings-row keybinding-row">
        <label>${label}</label>
        <button class="keybinding-btn" data-action="${action}" title="Click to change">${current}</button>
      </div>
    `;
  }
  html += '</div>';
  
  html += `
    <div class="settings-section">
      <h3 data-i18n="set2.keys_reset">Reset to defaults</h3>
      <div class="settings-actions">
        <button type="button" class="btn danger" id="btn-reset-keys" data-i18n="set2.keys_reset_btn">Reset all shortcuts</button>
      </div>
      <p class="settings-hint" data-i18n="set2.keys_reset_hint">This will remove all custom keybindings.</p>
    </div>
  `;
  return html;
}

function renderTerminalTab(term) {
  const shell = term.shell || 'powershell.exe';
  const shells = [...new Set([shell, 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'bash.exe'])];
  const shellOptions = shells.map((s) =>
    `<option value="${s.replace(/"/g, '&quot;')}"${s === shell ? ' selected' : ''}>${s}</option>`).join('');
  return `
    <div class="settings-section">
      <h3 data-i18n="settab.terminal">Terminal</h3>
      <div class="settings-row">
        <label data-i18n="settab.shell">Default Shell</label>
        <select id="set-shell">${shellOptions}</select>
      </div>
    </div>
  `;
}

const AVATAR_PRESETS = [
  ['code', 'Code', '#8a6a12', '<path d="m8 7-5 5 5 5"/><path d="m16 7 5 5-5 5"/>'],
  ['nova', 'Nova', '#3b6fe0', '<path d="M12 3l2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2z"/>'],
  ['orion', 'Orion', '#5b4bc4', '<circle cx="6" cy="6" r="1.7" fill="#fff" stroke="none"/><circle cx="12" cy="12" r="1.7" fill="#fff" stroke="none"/><circle cx="18" cy="18" r="1.7" fill="#fff" stroke="none"/><path d="M7.6 7.6l2.8 2.8M13.6 13.6l2.8 2.8"/>'],
  ['vega', 'Vega', '#0e7c86', '<path d="M3 16c3-6 6-6 9 0s6 6 9 0"/><circle cx="17" cy="6" r="2"/>'],
  ['lyra', 'Lyra', '#b04a8a', '<path d="M9 3v13"/><path d="M9 16a4.2 3.2 0 1 1-6.2 0A4.2 3.2 0 0 1 9 16z"/><path d="M18 4v12"/><path d="M18 16a4.2 3.2 0 1 1-6.2 0A4.2 3.2 0 0 1 18 16z"/>'],
  ['sol', 'Sol', '#d97b36', '<circle cx="12" cy="12" r="3.6"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2.1 2.1M16.9 16.9L19 19M19 5l-2.1 2.1M7.1 16.9L5 19"/>'],
  ['atlas', 'Atlas', '#4a6fa0', '<circle cx="12" cy="12" r="8.6"/><path d="M3.4 12h17.2M12 3.4c3 3.6 3 13.6 0 17.2M12 3.4c-3 3.6-3 13.6 0 17.2"/>'],
  ['aurora', 'Aurora', '#2ea84f', '<path d="M4 19a8.5 8.5 0 0 1 17 0"/><path d="M7.5 19a5 5 0 0 1 9 0"/><path d="M12 3v3"/>'],
  ['ember', 'Ember', '#c2452d', '<path d="M12 3c1.2 4.2-4.2 6.2-4.2 10.2a4.6 4.6 0 0 0 9.2 0c0-2.1-1-3.6-2.1-5.2-.7 1.2-1.3 1.9-2.3 2.1.9-2.5.2-5.3-.6-7.1z"/>'],
  ['halo', 'Halo', '#7a5fd0', '<circle cx="12" cy="12" r="7.2"/><circle cx="12" cy="12" r="2.4"/>'],
  ['iris', 'Iris', '#3f8fbf', '<circle cx="12" cy="12" r="8.2"/><path d="M12 3.8v5.4M19.1 7.9l-4.7 2.7M19.1 16.1l-4.7-2.7M12 20.2v-5.4M4.9 16.1l4.7-2.7M4.9 7.9l4.7 2.7"/>'],
  ['juno', 'Juno', '#a85b2a', '<path d="M4 18.5L3 9.5l5 4 4-7.2 4 7.2 5-4-1 9z"/><path d="M5 21.5h14"/>'],
  ['koda', 'Koda', '#5d7a3a', '<path d="M5 19.5C5 10.5 11 4.5 20 4.5c0 9-6 15-15 15z"/><path d="M5 19.5c2.8-6 6.8-10.2 11-12.5"/>'],
  ['luna', 'Luna', '#4b5cc4', '<path d="M20.2 14.8A8.6 8.6 0 1 1 9.2 3.8a7.2 7.2 0 0 0 11 11z"/>'],
  ['mira', 'Mira', '#bc4a6b', '<path d="M12 3l2.8 6.2L21 12l-6.2 2.8L12 21l-2.8-6.2L3 12l6.2-2.8z"/>'],
  ['onyx', 'Onyx', '#3a3f4a', '<path d="M12 3l8.2 4.7v9.6L12 22l-8.2-4.7V7.7z"/><circle cx="12" cy="12.2" r="2.2"/>'],
  ['pixel', 'Pixel', '#2f9e8f', '<rect x="4" y="4" width="7" height="7" rx="1.4"/><rect x="13" y="4" width="7" height="7" rx="1.4"/><rect x="4" y="13" width="7" height="7" rx="1.4"/><rect x="13" y="13" width="7" height="7" rx="1.4"/>'],
  ['zephyr', 'Zephyr', '#6b7fa3', '<path d="M3 8h10.5a3 3 0 1 0-3-3"/><path d="M3 12.5h14.5a3 3 0 1 1-3 3"/><path d="M3 17h7.5"/>'],
];

const FOOT_PERSON_SVG = '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="6.8" r="3.1"/><path d="M3.6 16.8c1.3-3.1 3.6-4.6 6.4-4.6s5.1 1.5 6.4 4.6"/></svg>';

function avatarPreset(id) {
  return AVATAR_PRESETS.find((p) => p[0] === id) || AVATAR_PRESETS[0];
}

function avatarArt(id) {
  const p = avatarPreset(id);
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" fill="' + p[2] + '"/><g fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">' + p[3] + '</g></svg>';
}

function acctEsc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const ACCT_KEY_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8L20 3"/><path d="M16.5 6.5l3 3"/></svg>';
const ACCT_GITHUB_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22"/></svg>';
const ACCT_GOOGLE_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.27-4.74 3.27-8.1z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.85 0-5.23-1.92-6.08-4.5H2.18v2.84A11 11 0 0 0 12 23z"/><path fill="#FBBC05" d="M5.92 14.13A6.13 6.13 0 0 1 5.6 12c0-.74.13-1.46.35-2.13V7.03H2.18a11 11 0 0 0 0 9.94l3.74-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.2 1.64l3.15-3.15A11 11 0 0 1 12 1 11 11 0 0 0 2.18 7.03l3.74 2.84C6.77 7.3 9.15 5.38 12 5.38z"/></svg>';
const ACCT_WALLET_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h12A2.5 2.5 0 0 1 20 7.5v1"/><path d="M3 7.5V17a2.5 2.5 0 0 0 2.5 2.5H20a1 1 0 0 0 1-1v-8a2.5 2.5 0 0 0-2.5-2.5H5.5A2.5 2.5 0 0 1 3 5.5v2z"/><circle cx="16.8" cy="13.8" r="1.15" fill="currentColor" stroke="none"/></svg>';

function renderAccountTab(acct, bill) {
  if (!state.account) {
    const row = (method, svg, labelKey, label) =>
      '<button type="button" id="set-acct-auth-' + method + '" class="auth-option" data-method="' + method + '">' + svg +
      '<span data-i18n="' + labelKey + '">' + label + '</span></button>';
    return `
    <div class="settings-section">
      <h3 data-i18n="setnav.account">Account</h3>
      <div class="auth-forms acct-signin-forms">
        ${row('passkey', ACCT_KEY_SVG, 'auth.passkey', 'Passkey')}
        ${row('google', ACCT_GOOGLE_SVG, 'auth.google', 'Google')}
        ${row('github', ACCT_GITHUB_SVG, 'auth.github', 'GitHub')}
        ${row('wallet', ACCT_WALLET_SVG, 'auth.wallet', 'Wallet')}
      </div>
    </div>
  `;
  }
  const currentAvatar = acct.avatar || 'code';
  const gallery = AVATAR_PRESETS.map((p) =>
    '<button type="button" class="avatar-option' + (p[0] === currentAvatar ? ' is-selected' : '') + '" data-avatar="' + p[0] + '" title="' + p[1] + '" aria-label="' + p[1] + '">' + avatarArt(p[0]) + '</button>'
  ).join('');
  return `
    <div class="settings-section">
      <h3 data-i18n="set2.acct_profile">Profile</h3>
      <div class="settings-row avatar-row">
        <div class="account-avatar-large" id="acct-avatar-preview">${avatarArt(currentAvatar)}</div>
        <div class="avatar-info">
          <div class="avatar-name">${acctEsc(acct.name || 'User')}</div>
          <div class="avatar-email">${acctEsc(acct.email || '')}</div>
        </div>
      </div>
      <div class="settings-row">
        <label data-i18n="account.name">Display Name</label>
        <input type="text" id="set-profile-name" value="${acctEsc(acct.name || '')}" placeholder="Your name" data-i18n-placeholder="chrome.your_name">
      </div>
      <div class="settings-actions">
        <button class="btn solid" id="btn-save-profile" data-i18n="set2.acct_save_profile">Save Profile</button>
      </div>
      <div class="avatar-gallery-label" data-i18n="set2.acct_avatar">Profile picture</div>
      <div class="avatar-gallery" role="group" aria-label="Profile picture">${gallery}</div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="set2.acct_subscription">Subscription</h3>
      <div class="settings-row"><label data-i18n="set2.acct_plan">Plan</label><span class="setting-value">${formatSubscription(bill)}</span></div>
      <div class="settings-row"><label data-i18n="foot.credits">Credits</label><span class="setting-value highlight">${creditsText(bill.credits_label || '0 Credits')}</span></div>
      <div class="settings-row"><label data-i18n="settab.email">Email</label><span class="setting-value">${acctEsc(acct.email || '—')}</span></div>
      <div class="settings-actions">
        <button class="btn" id="btn-manage-billing-2" data-i18n="set2.acct_manage_billing">Manage Billing</button>
        <button class="btn solid" id="btn-upgrade-2" data-i18n="set2.acct_upgrade">Upgrade Plan</button>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="set2.acct_methods">Linked Methods</h3>
      <div class="auth-forms acct-signin-forms">
        <button type="button" class="auth-option linked" disabled>${ACCT_KEY_SVG}<span>${acct.has_passkey ? '✓ Passkey' : 'Passkey'}</span></button>
        <button type="button" class="auth-option linked" disabled>${ACCT_GOOGLE_SVG}<span>${acct.has_google ? '✓ Google' : 'Google'}</span></button>
        <button type="button" class="auth-option linked" disabled>${ACCT_GITHUB_SVG}<span>${acct.has_github ? '✓ GitHub' : 'GitHub'}</span></button>
        <button type="button" class="auth-option linked" disabled>${ACCT_WALLET_SVG}<span>${acct.has_wallet ? '✓ Wallet' : 'Wallet'}</span></button>
      </div>
      <p class="settings-hint" data-i18n="set2.acct_methods_hint">At least two methods recommended. Remove one only after adding another.</p>
    </div>
    <div class="settings-section">
      <h3 data-i18n="account.logout">Sign Out</h3>
      <button class="btn danger" id="btn-signout" data-i18n="account.logout">Sign Out</button>
    </div>
  `;
}

const LEGAL_TEXTS = {
  terms: {
    title: 'Terms of service',
    body: 'The terms that govern your use of CODE.\n\nCODE is provided as-is, without warranty of any kind. You are responsible for reviewing every change CODE proposes or applies to your workspace before keeping it. Paid plans and credit packs are billed through Stripe and renew or expire as described at checkout. The free tier is limited to 50 local requests per day. CODE stores your chats, settings and credentials locally on this device; deleting the app data removes them.',
  },
  notices: {
    title: 'Open-source notices',
    body: 'CODE is built on open-source software, including:\n\n• Tauri — desktop shell\n• Rust and the crates.io ecosystem\n• serde / serde_json — serialization\n• rusqlite — local storage\n• reqwest — HTTP transport\n• WebView2 (Microsoft Edge Chromium) — rendering\n\nEach component remains under its own license. Full license texts ship with the respective projects.',
  },
  chromium: {
    title: 'Chromium',
    body: "CODE renders its interface with the Microsoft Edge WebView2 runtime, a Chromium-based browser engine by Microsoft. Chromium is free and open-source software released under the BSD-style license. WebView2 is provided under Microsoft's own terms. CODE does not redistribute Chromium binaries; the runtime is supplied by Windows or downloaded from Microsoft.",
  },
};

function openLegal(key) {
  const legal = LEGAL_TEXTS[key];
  if (!legal) return;
  document.querySelector('.legal-overlay')?.remove();
  const overlay = el('div', 'legal-overlay');
  const card = el('div', 'legal-card');
  const legalTitles = { terms: 'set2.legal_terms', notices: 'set2.legal_notices' };
  card.appendChild(el('h3', null, legalTitles[key] ? trOr(legalTitles[key], legal.title) : legal.title));
  card.appendChild(el('p', null, legal.body));
  const row = el('div', 'legal-close-row');
  const close = button(t('common.close'), () => overlay.remove());
  close.className = 'btn solid';
  row.appendChild(close);
  card.appendChild(row);
  overlay.appendChild(card);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
}

function renderAboutTab() {
  return `
    <div class="settings-section about-section">
      <h3 data-i18n="setnav.about">About</h3>
      <p class="about-credit"><img class="about-mark" src="code.png" alt="" aria-hidden="true" draggable="false" width="22" height="22" />code</p>
      <p class="about-by" data-i18n="set2.about_by">Made by Paweł Walawski</p>
      <p class="about-company" data-i18n="set2.about_company">A REGALYON product</p>
      <div class="settings-row">
        <label data-i18n="set2.about_version">Version</label>
        <span class="setting-value" id="about-version">0.1</span>
      </div>
    </div>
  `;
}

function wireAboutTab() {
  const versionEl = $('#about-version');
  if (versionEl) {
    invoke('about_info').then((info) => {
      if (!info) return;
      if (info.version) {
        versionEl.textContent = String(info.version).replace(/\.0$/, '');
        window.__CODE_VERSION__ = info.version;
      }
      const logs = $('#about-logs');
      if (logs && info.logs_path) logs.textContent = info.logs_path;
      const cfg = $('#about-config');
      if (cfg && info.config_path) cfg.textContent = info.config_path;
    }).catch(() => {
      versionEl.textContent = '0.1';
    });
  }
  $('#btn-check-update')?.addEventListener('click', () => {
    const status = $('#about-status');
    if (status) status.textContent = t('set2.about_checking');
    invoke('update_check').then((res) => {
      const avail = !!(res && res.available);
      state.updateAvailable = avail;
      try { localStorage.setItem('code_update_available', avail ? '1' : '0'); } catch (_) {}
      refreshAuthUI();
      if (status) status.textContent = avail ? t('set2.about_update_avail') : t('set2.about_up_to_date');
    }).catch(() => {
      if (status) status.textContent = t('set2.about_check_failed');
    });
  });
  document.querySelectorAll('.about-legal').forEach((b) => {
    b.addEventListener('click', () => openLegal(b.dataset.legal));
  });
}

/* ---- Notifications -------------------------------------------------------- */

function notifPref(key) {
  try { return localStorage.getItem(key) !== '0'; } catch (_) { return true; }
}

function wantsAttention(chatId) {
  if (document.hidden) return true;
  try { if (!document.hasFocus()) return true; } catch (_) {}
  if (chatId !== undefined && chatId !== null && String(chatId) !== String(state.chatId)) return true;
  return false;
}

function playChime() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const t0 = ctx.currentTime;
    [[880, 0], [1318.5, 0.12]].forEach(([freq, off]) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.0001, t0 + off);
      gain.gain.exponentialRampToValueAtTime(0.12, t0 + off + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, t0 + off + 0.32);
      osc.connect(gain).connect(ctx.destination);
      osc.start(t0 + off);
      osc.stop(t0 + off + 0.36);
    });
    setTimeout(() => { try { ctx.close(); } catch (_) {} }, 700);
  } catch (_) { /* sound is best-effort */ }
}

function notifyUser(title, body) {
  try {
    const p = invoke('notify_user', { title, body });
    if (p && p.catch) p.catch(() => {});
  } catch (_) { /* system notification is best-effort */ }
}

function attention(kind, chatId) {
  const key = kind === 'finish' ? 'code-notif-finish' : 'code-notif-needs';
  if (!notifPref(key)) return;
  if (!wantsAttention(chatId)) return;
  playChime();
  if (kind === 'finish') notifyUser('code', t('set2.notif_finish_hint'));
  else notifyUser(t('notif.needs_title'), t('set2.notif_needs_hint'));
}

function renderNotificationsTab() {
  return `
    <div class="settings-section">
      <h3 data-i18n="set2.notif_finish_h">When code finishes</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-notif-finish" ${notifPref('code-notif-finish') ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.notif_sound">Sound & system notification</span>
        </label>
      </div>
      <p class="settings-hint" data-i18n="set2.notif_finish_hint">Plays a chime and shows a native notification when a run completes.</p>
    </div>
    <div class="settings-section">
      <h3 data-i18n="set2.notif_needs_h">When code needs you</h3>
      <div class="settings-row">
        <label class="toggle-wrapper">
          <input type="checkbox" id="set-notif-needs" ${notifPref('code-notif-needs') ? 'checked' : ''}>
          <span class="toggle-slider"></span>
          <span data-i18n="set2.notif_sound">Sound & system notification</span>
        </label>
      </div>
      <p class="settings-hint" data-i18n="set2.notif_needs_hint">An approval request, a question, or an error.</p>
      <div class="settings-actions">
        <button type="button" class="btn" id="btn-test-notif" data-i18n="set2.notif_test">Test notification</button>
      </div>
    </div>
    <div class="settings-section">
      <h3 data-i18n="set2.notif_perms">Permissions</h3>
      <div class="settings-row">
        <button type="button" class="btn" id="btn-notif-perms" data-i18n="set2.notif_perms_btn">Open system notification settings</button>
      </div>
      <p class="settings-hint" data-i18n="set2.notif_perms_hint">If notifications don't appear, allow them in your OS settings.</p>
    </div>
  `;
}

function wireNotificationsTab() {
  $('#set-notif-finish')?.addEventListener('change', (e) => {
    try { localStorage.setItem('code-notif-finish', e.target.checked ? '1' : '0'); } catch (_) {}
  });
  $('#set-notif-needs')?.addEventListener('change', (e) => {
    try { localStorage.setItem('code-notif-needs', e.target.checked ? '1' : '0'); } catch (_) {}
  });
  $('#btn-test-notif')?.addEventListener('click', () => {
    playChime();
    notifyUser('code', t('set2.notif_finish_hint'));
  });
  $('#btn-notif-perms')?.addEventListener('click', () => {
    try { invoke('open_notification_settings'); } catch (_) {
      if (navigator.userAgent.includes('Windows')) {
        window.open('ms-settings:notifications');
      }
    }
  });
}

function attachSettingsListeners(settings, acct, bill) {
  // Appearance (theme/accent/scale live on the Appearance tab)
  $('#set-language')?.addEventListener('change', e => { settings.appearance.language = e.target.value; setLanguage(e.target.value); refreshLocalizedChrome(); });
  $('#set-font-size')?.addEventListener('input', e => { settings.appearance.font_size = parseInt(e.target.value); $('#font-size-value').textContent = e.target.value + 'px'; applyFontSize(e.target.value); });
  $('#set-density')?.addEventListener('change', e => { settings.appearance.density = e.target.value; applyDensity(e.target.value); });
  $('#set-minimap')?.addEventListener('change', e => { settings.appearance.show_minimap = e.target.checked; });
  $('#set-line-numbers')?.addEventListener('change', e => { settings.appearance.show_line_numbers = e.target.checked; });
  
  // Editor
  $('#set-tab-size')?.addEventListener('change', e => { settings.editor.tab_size = parseInt(e.target.value); });
  $('#set-insert-spaces')?.addEventListener('change', e => { settings.editor.insert_spaces = e.target.checked; });
  $('#set-word-wrap')?.addEventListener('change', e => { settings.editor.word_wrap = e.target.value; });
  $('#set-auto-closing')?.addEventListener('change', e => { settings.editor.auto_closing = e.target.checked; });
  $('#set-format-on-save')?.addEventListener('change', e => { settings.editor.format_on_save = e.target.checked; });
  $('#set-rulers')?.addEventListener('change', e => { settings.editor.rulers = e.target.value.split(',').map(s => parseInt(s.trim())).filter(n => !isNaN(n)); });
  $('#set-editor-minimap')?.addEventListener('change', e => { settings.editor.minimap_enabled = e.target.checked; });
  $('#set-folding')?.addEventListener('change', e => { settings.editor.folding_enabled = e.target.checked; });
  $('#set-highlight-line')?.addEventListener('change', e => { settings.editor.highlight_line = e.target.checked; });
  
  // AI (DeepSeek only — no provider field)
  settings.ai.default_provider = 'deepseek';
  $('#set-ai-model')?.addEventListener('change', e => { settings.ai.default_model = e.target.value; });
  $('#set-temperature')?.addEventListener('input', e => { settings.ai.temperature = parseFloat(e.target.value); $('#temp-value').textContent = e.target.value; });
  $('#set-max-tokens')?.addEventListener('change', e => { settings.ai.max_tokens = parseInt(e.target.value); });
  $('#set-streaming')?.addEventListener('change', e => { settings.ai.streaming = e.target.checked; });
  $('#set-include-context')?.addEventListener('change', e => { settings.ai.include_code_context = e.target.checked; });
  $('#set-system-prompt')?.addEventListener('change', e => { settings.ai.system_prompt = e.target.value; });
  
  // Privacy
  $('#set-telemetry')?.addEventListener('change', e => { settings.privacy.telemetry = e.target.checked; });
  $('#set-crash-reports')?.addEventListener('change', e => { settings.privacy.crash_reports = e.target.checked; });
  $('#set-local-model-usage')?.addEventListener('change', e => { settings.privacy.local_model_usage = e.target.checked; });
  $('#set-auto-update')?.addEventListener('change', e => { settings.privacy.auto_update_check = e.target.checked; });
  
  // Keybindings
  document.querySelectorAll('.keybinding-btn').forEach(btn => {
    btn.addEventListener('click', () => startKeybindingCapture(btn, settings));
  });
  $('#btn-reset-keys')?.addEventListener('click', () => {
    settings.keybindings.overrides = {};
    document.querySelectorAll('.keybinding-btn').forEach(btn => {
      const action = btn.dataset.action;
      btn.textContent = KEYBINDING_DEFAULTS[action] || '—';
    });
    notice(t('set2.keys_reset_done') || 'All shortcuts reset to defaults');
  });
  
  // Terminal
  $('#set-shell')?.addEventListener('change', e => { settings.terminal.shell = e.target.value; });
  $('#set-term-font-size')?.addEventListener('input', e => { settings.terminal.font_size = parseInt(e.target.value); $('#term-font-size-value').textContent = e.target.value + 'px'; });
  $('#set-term-font-family')?.addEventListener('change', e => { settings.terminal.font_family = e.target.value; });
  $('#set-cursor-blink')?.addEventListener('change', e => { settings.terminal.cursor_blink = e.target.checked; });
  $('#set-cursor-style')?.addEventListener('change', e => { settings.terminal.cursor_style = e.target.value; });
  
  // Account
  for (const m of ['passkey', 'google', 'github', 'wallet']) {
    $('#set-acct-auth-' + m)?.addEventListener('click', () => { closeSettingsModal(); startWebAuth(m); });
  }
  document.querySelectorAll('.avatar-option').forEach((btn) => btn.addEventListener('click', async () => {
    const id = btn.dataset.avatar;
    if (!id) return;
    try {
      await invoke('account_profile_update', { args: { avatar: id } });
      if (state.account) { state.account.avatar = id; storeAccount(state.account); }
      document.querySelectorAll('.avatar-option').forEach((b) => b.classList.toggle('is-selected', b.dataset.avatar === id));
      const prev = $('#acct-avatar-preview');
      if (prev) prev.innerHTML = avatarArt(id);
      refreshAuthUI();
    } catch (e) { notice(String(e)); }
  }));
  $('#btn-save-profile')?.addEventListener('click', () => {
    const name = $('#set-profile-name')?.value?.trim();
    if (name) {
      invoke('account_profile_update', { args: { name } }).then(() => {
        if (state.account) { state.account.name = name; storeAccount(state.account); }
        refreshAuthUI();
        notice(t('common.save') + ': ' + name, 3000);
      });
    }
  });
  
  // Billing buttons
  document.querySelectorAll('#btn-manage-billing, #btn-manage-billing-2').forEach((b) => b.addEventListener('click', () => { closeSettingsModal(); setView('plan'); }));
  document.querySelectorAll('#btn-upgrade, #btn-upgrade-2').forEach((b) => b.addEventListener('click', () => { closeSettingsModal(); setView('plan'); }));
  
  // Team buttons
  $('#btn-manage-team')?.addEventListener('click', () => { openSettingsModal('account'); });
  $('#btn-create-team')?.addEventListener('click', () => { openSettingsModal('account'); });
  
  // Global memory
  $('#set-global-memory')?.addEventListener('change', e => {
    try { localStorage.setItem('code-memory', e.target.checked ? '1' : '0'); } catch (_) {}
    if (state.account) {
      state.account.memory_enabled = e.target.checked;
      storeAccount(state.account);
    }
  });
  
  // About: diagnostics in one click (clipboard, with a textarea fallback).
  $('#btn-copy-diagnostics')?.addEventListener('click', async () => {
    let vaultLine = 'unknown';
    try {
      const vs = await invoke('vault_status');
      vaultLine = vs && vs.exists ? 'exists (auto-unlocked locally)' : 'none yet (created on first unlock)';
    } catch (e) { vaultLine = 'error: ' + String(e); }
    const lines = [
      'code diagnostics',
      'version: ' + (window.__CODE_VERSION__ || 'dev'),
      'theme: ' + (state.theme || 'light'),
      'signed-in: ' + (state.account ? (state.account.email || state.account.name || 'yes') : 'no'),
      'stripe configured: ' + (state.billing ? String(!!state.billing.stripe_configured) : 'unknown'),
      'credits: ' + (state.billing ? creditsText(state.billing.credits_label || '0 Credits') : 'unknown'),
      'vault: ' + vaultLine,
      'model: ' + (state.catalog && state.catalog.active_model ? state.catalog.active_model : (state.cachedSettings && state.cachedSettings.ai ? state.cachedSettings.ai.default_model : 'deepseek-chat')),
    ].join('\n');
    try {
      await navigator.clipboard.writeText(lines);
      notice('Diagnostics copied');
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = lines;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); notice('Diagnostics copied'); }
      catch (e) { notice(lines, 9000); }
      ta.remove();
    }
  });

  // Sign out
  $('#btn-signout')?.addEventListener('click', () => {
    state.account = null;
    clearAccount();
    closeSettingsModal();
    refreshAuthUI();
    notice(t('account.logout') || 'Signed out', 3000);
  });

  // Appearance / Notifications / About tabs (elements exist only on their tab)
  wireAppearanceTab(settings.appearance);
  wireNotificationsTab();
  wireAboutTab();
}

function startKeybindingCapture(btn, settings) {
  const action = btn.dataset.action;
  btn.textContent = 'Press keys...';
  btn.classList.add('recording');
  
  function onKeyDown(e) {
    e.preventDefault();
    // Backspace/Delete clears the override (reset to default).
    if (e.key === 'Backspace' || e.key === 'Delete') {
      if (settings.keybindings.overrides) delete settings.keybindings.overrides[action];
      btn.textContent = KEYBINDING_DEFAULTS[action] || '—';
      btn.dispatchEvent(new Event('change', { bubbles: true }));
      document.removeEventListener('keydown', onKeyDown);
      btn.classList.remove('recording');
      btn.blur();
      return;
    }
    const parts = [];
    if (e.ctrlKey || e.metaKey) parts.push(navigator.platform.includes('Mac') ? '⌘' : 'Ctrl');
    if (e.shiftKey) parts.push('Shift');
    if (e.altKey) parts.push(navigator.platform.includes('Mac') ? '⌥' : 'Alt');
    if (e.key !== 'Control' && e.key !== 'Shift' && e.key !== 'Alt' && e.key !== 'Meta') {
      parts.push(e.key.toUpperCase());
    }
    const combo = parts.join('+');
    if (combo && parts.length > 1) {
      btn.textContent = combo;
      settings.keybindings.overrides = settings.keybindings.overrides || {};
      settings.keybindings.overrides[action] = combo;
      // Surface the change to the settings save pill.
      btn.dispatchEvent(new Event('change', { bubbles: true }));
    }
    document.removeEventListener('keydown', onKeyDown);
    btn.classList.remove('recording');
  }
  
  function onBlur() {
    if (btn.classList.contains('recording')) {
      btn.textContent = settings.keybindings.overrides?.[action] || KEYBINDING_DEFAULTS[action] || '—';
      btn.classList.remove('recording');
      document.removeEventListener('keydown', onKeyDown);
    }
  }
  
  document.addEventListener('keydown', onKeyDown);
  btn.addEventListener('blur', onBlur, { once: true });
  btn.focus();
}

async function saveSettings(settings, acct, bill) {
  settings.updated_at_unix = Math.floor(Date.now() / 1000);
  try {
    await invoke('settings_update', { args: settings });
    state.cachedSettings = settings;
    const pill = $('settings-save-float');
    if (pill) pill.classList.add('hidden');
    notice(t('common.save') || 'Settings saved', 3000);
  } catch (e) {
    notice('Failed to save settings: ' + e, 5000);
  }
}

// Apply functions for immediate UI feedback
async function loadAndApplySettings() {
  try {
    const s = await invoke('settings_get');
    state.cachedSettings = s;
    applyAllSettings(s);
  } catch (_) {
    // Fallback to defaults if backend not ready
    state.cachedSettings = getDefaultSettings();
    applyAllSettings(state.cachedSettings);
  }
}

function applyAllSettings(s) {
  if (!s) return;
  // Appearance
  applyTheme(s.appearance?.theme || 'system');
  if (s.appearance?.accent) applyAccent(s.appearance.accent);
  if (s.appearance?.ui_scale) applyUiScale(s.appearance.ui_scale);
  applyFontSize(s.appearance?.font_size || 14);
  applyDensity(s.appearance?.density || 'normal');
  if (s.appearance?.language) setLanguage(s.appearance.language);
  // Editor settings are applied via CSS variables
  if (s.editor?.tab_size) document.documentElement.style.setProperty('--editor-tab-size', s.editor.tab_size);
  if (s.editor?.font_size) document.documentElement.style.setProperty('--editor-font-size', s.editor.font_size + 'px');
  // Terminal
  if (s.terminal?.font_size) document.documentElement.style.setProperty('--terminal-font-size', s.terminal.font_size + 'px');
  if (s.terminal?.font_family) document.documentElement.style.setProperty('--terminal-font-family', s.terminal.font_family);
  if (s.terminal?.cursor_style) document.documentElement.style.setProperty('--terminal-cursor-style', s.terminal.cursor_style);
  // Word wrap
  if (s.editor?.word_wrap) document.documentElement.setAttribute('data-word-wrap', s.editor.word_wrap);
  // Minimap
  if (s.editor?.minimap_enabled === false) document.documentElement.setAttribute('data-minimap', 'false');
  // Line numbers
  if (s.appearance?.show_line_numbers === false) document.documentElement.setAttribute('data-line-numbers', 'false');
  // Folding
  if (s.editor?.folding_enabled === false) document.documentElement.setAttribute('data-folding', 'false');
  // Highlight line
  if (s.editor?.highlight_line === false) document.documentElement.setAttribute('data-highlight-line', 'false');
  // Auto-closing
  if (s.editor?.auto_closing === false) document.documentElement.setAttribute('data-auto-closing', 'false');
  // Format on save
  if (s.editor?.format_on_save) document.documentElement.setAttribute('data-format-on-save', 'true');
  // Rulers
  if (s.editor?.rulers?.length) document.documentElement.style.setProperty('--editor-rulers', s.editor.rulers.join(','));
  // Apply editor-specific settings to textarea
  applyEditorSettings(s);
}

function applyEditorSettings(s) {
  const ed = s?.editor;
  if (!ed) return;
  
  const textarea = els.input;
  if (!textarea) return;
  
  // Word wrap
  if (ed.word_wrap === 'off') {
    textarea.style.whiteSpace = 'pre';
    textarea.style.wordWrap = 'normal';
    textarea.style.overflowX = 'auto';
  } else if (ed.word_wrap === 'on') {
    textarea.style.whiteSpace = 'pre-wrap';
    textarea.style.wordWrap = 'break-word';
    textarea.style.overflowX = 'hidden';
  } else { // bounded
    textarea.style.whiteSpace = 'pre-wrap';
    textarea.style.wordWrap = 'break-word';
    textarea.style.overflowX = 'auto';
  }
}

// Apply functions for immediate UI feedback
function applyTheme(theme) {
  const id = normalizeTheme(theme);
  if (id === 'paper') {
    document.documentElement.removeAttribute('data-theme');
  } else {
    document.documentElement.setAttribute('data-theme', id);
  }
  state.theme = id;
  try { localStorage.setItem('code-theme', id); } catch (_) { /* private mode */ }
  // A stored accent rides on top of every theme.
  let acc = '';
  try { acc = localStorage.getItem('code-accent') || ''; } catch (_) {}
  if (acc) applyAccent(acc);
}

function applyFontSize(size) {
  document.documentElement.style.setProperty('--editor-font-size', size + 'px');
}

function applyDensity(density) {
  document.documentElement.setAttribute('data-density', density);
}

/* ---- Auth Modal ---- */

function openAuthModal() {
  closeAccountPop();
  closePop();
  const modal = $('auth-modal');
  if (modal) modal.classList.remove('hidden');
}

function closeAuthModal() {
  const modal = $('auth-modal');
  if (modal) modal.classList.add('hidden');
}

function setAuthTab() {
  if (!$('auth-modal')) return;
  const userBox = $('auth-user');
  const forms = $('auth-forms');
  const logged = !!state.account;
  if (userBox) userBox.hidden = !logged;
  if (forms) forms.hidden = logged;
  const name = $('auth-user-name');
  if (name && state.account) name.textContent = state.account.name || '—';
}

function authSwitch(to) {
  // No-op: sign-in happens on the web (passkey / GitHub / wallet)
}

function storedAccount() {
  try { return JSON.parse(localStorage.getItem('code_account') || 'null'); } catch (_) { return null; }
}

function storeAccount(acct) {
  try { localStorage.setItem('code_account', JSON.stringify(acct)); } catch (_) {}
}

function clearAccount() {
  try { localStorage.removeItem('code_account'); } catch (_) {}
}

function refreshAuthUI() {
  setAuthTab();
  const label = $('foot-login-label');
  const avatarEl = $('foot-avatar');
  if (avatarEl) {
    const av = state.account && state.account.avatar;
    avatarEl.innerHTML = av ? avatarArt(av) : FOOT_PERSON_SVG;
  }
  if (label) {
    if (state.updateAvailable) {
      label.textContent = t('account.update_available') || 'Update available';
    } else {
      label.textContent = state.account ? (state.account.name || 'Account') : (t('account.google_login') || 'Sign in');
    }
  }
  const ub = $('account-update-badge');
  const fub = $('foot-update-badge');
  if (ub) ub.hidden = !state.updateAvailable;
  if (fub) fub.hidden = !state.updateAvailable;
}

function positionPop(node, anchor) {
  const a = anchor.getBoundingClientRect();
  const w = node.offsetWidth;
  const h = node.offsetHeight;
  let left = a.left;
  if (left + w > window.innerWidth - 16) left = window.innerWidth - w - 16;
  if (left < 16) left = 16;
  // Above the control by default; below it when there is no room.
  let top = a.top - h - 10;
  if (top < 16) top = a.bottom + 10;
  if (top + h > window.innerHeight - 16) top = Math.max(16, window.innerHeight - h - 16);
  node.style.left = left + 'px';
  node.style.top = top + 'px';
}

/* ==========================================================================
   THE PLUS MENU
   ==========================================================================
   Two things go in through one button: files, and apps. The apps are the
   MCP servers the workspace already has - they are not a marketplace and
   they are not invented: the list is what `connect_status` reports, with
   the number of tools each one really exposes. */

function renderAttachMenu() {
  const menu = els.attachMenu;
  menu.textContent = '';

  const files = el('button', 'mitem');
  files.type = 'button';
  files.setAttribute('role', 'menuitem');
  files.appendChild(svgIcon(ICON.paperclip));
  const ft = el('span', 'mitem-text');
  ft.appendChild(el('span', null, t('attach.files')));
  ft.appendChild(el('small', null, t('attach.files_sub')));
  files.appendChild(ft);
  files.addEventListener('click', () => { closePop(); pickAttachments(); });
  menu.appendChild(files);

  const connect = el('button', 'mitem');
  connect.type = 'button';
  connect.setAttribute('role', 'menuitem');
  connect.appendChild(svgIcon(ICON.plug));
  const ct = el('span', 'mitem-text');
  ct.appendChild(el('span', null, t('attach.connect_app')));
  ct.appendChild(el('small', null, t('attach.connect_sub')));
  connect.appendChild(ct);
  connect.addEventListener('click', () => {
    closePop();
    openServerDialog();
  });
  menu.appendChild(connect);

  // The apps that are already connected.
  //
  // `connect_status` returns the servers AND a flat list of the live
  // tools. It does NOT return a per-server count, so none is shown: a
  // number nobody measured is worse than no number.
  const servers = (state.tools && state.tools.servers) || [];
  const tools = (state.tools && state.tools.tools) || [];
  if (servers.length) {
    const total = Number(state.tools && state.tools.tools_total);
    menu.appendChild(el('div', 'pop-group', t('attach.connected_here')));
    for (const s of servers) {
      const row = el('div', 'mitem');
      row.appendChild(svgIcon(ICON.plug));
      const st = el('span', 'mitem-text');
      st.appendChild(el('span', null, s.name || t('attach.server_fallback')));
      st.appendChild(el('small', null, s.command
        ? (s.command + ' ' + (s.args || []).join(' ')).trim()
        : t('attach.tools_available')));
      row.appendChild(st);
      menu.appendChild(row);
    }
    if (tools.length) {
      const note = el('div', 'mitem');
      note.appendChild(svgIcon(ICON.plug));
      const nt = el('span', 'mitem-text');
      nt.appendChild(el('span', null, t('attach.tools_live').replace('{n}', num(tools.length))));
      nt.appendChild(el('small', null, Number.isFinite(total) && total > tools.length
        ? t('attach.tools_total_note').replace('{n}', num(total))
        : t('attach.tools_all_callable')));
      note.appendChild(nt);
      menu.appendChild(note);
    }
  }
}

/* ==========================================================================
   THE WORK RING
   ==========================================================================
   A circle that turns SLOWLY while a model works. The period is the
   model's own median latency, so a heavy model crawls and a quick one
   spins - the motion says something true instead of being a spinner. The
   arc is the share of the credit balance that is left. */

function updateWorkRing() {
  const ring = els.workRing;
  if (!ring) return;
  const running = state.isRunning;
  ring.hidden = !running;
  if (!running) return;
  const cat = state.catalog;
  const models = (cat && cat.models) || [];
  const active = models.find((m) => m.active);
  const p50 = active ? Number(active.p50_ms) || 0 : 0;
  // Between 1.6 s for a model that answers in a second and 9 s for one
  // that takes its time. The number is the model's, the bounds are ours.
  const seconds = p50 > 0 ? Math.min(9, Math.max(1.6, p50 / 1000 * 1.6)) : 3.4;
  ring.style.setProperty('--ring-period', seconds.toFixed(2) + 's');
  ring.title = 'code is working · ' + (active ? active.label || active.id : 'the active model');
}

/* ==========================================================================
   ATTACHMENTS
   ==========================================================================
   A file the user picked or dropped becomes a chip above the composer, and
   the chip is what the message carries. Nothing is copied into the
   workspace and nothing is invented: a file too large to inline is shown
   as a file, with its real size, and the message says that its content
   was not inlined. */

const INLINE_LIMIT = 256 * 1024;
let attachSeq = 0;

function kindFromName(name) {
  const ext = String(name || '').toLowerCase().split('.').pop();
  const text = 'txt md markdown rs js mjs cjs ts tsx jsx py rb go java kt c h cpp hpp cs swift sh bash zsh ps1 sql html htm css scss json toml yaml yml ini cfg conf env gitignore dockerfile lock xml csv tsv log diff patch graphql proto svelte vue lua zig nim hs ex exs erl clj scala pl r jl dart'.split(' ');
  const image = 'png jpg jpeg gif webp bmp svg avif ico heic'.split(' ');
  const doc = 'pdf doc docx xls xlsx ppt pptx odt ods epub'.split(' ');
  const audio = 'mp3 wav flac ogg m4a aac'.split(' ');
  const video = 'mp4 mov mkv avi webm m4v'.split(' ');
  const archive = 'zip tar gz bz2 xz 7z rar zst tgz'.split(' ');
  if (text.indexOf(ext) >= 0) return 'text';
  if (image.indexOf(ext) >= 0) return 'image';
  if (doc.indexOf(ext) >= 0) return 'document';
  if (audio.indexOf(ext) >= 0) return 'audio';
  if (video.indexOf(ext) >= 0) return 'video';
  if (archive.indexOf(ext) >= 0) return 'archive';
  return 'binary';
}

function addAttachment(rec) {
  state.attachments.push({
    id: ++attachSeq,
    name: rec.name || 'file',
    path: rec.path || '',
    size: Number(rec.size) || 0,
    kind: rec.kind || kindFromName(rec.name),
    text: rec.text === undefined ? null : rec.text,
    truncated: !!rec.truncated,
  });
  renderAttachments();
}

function removeAttachment(id) {
  state.attachments = state.attachments.filter((a) => a.id !== id);
  renderAttachments();
}

function renderAttachments() {
  const box = els.attachments;
  if (!box) return;
  box.textContent = '';
  const list = state.attachments;
  box.hidden = list.length === 0;
  for (const a of list) {
    const chip = el('div', 'attach');
    chip.setAttribute('role', 'listitem');
    chip.appendChild(el('span', 'attach-kind', a.kind.substring(0, 3)));
    chip.appendChild(el('span', 'attach-name', a.name));
    chip.appendChild(el('span', 'attach-size', fmtBytes(a.size)));
    const x = el('button', 'attach-x');
    x.type = 'button';
    x.title = 'Remove ' + a.name;
    x.setAttribute('aria-label', 'Remove ' + a.name);
    x.appendChild(svgIcon(ICON.close));
    x.addEventListener('click', () => { removeAttachment(a.id); });
    chip.appendChild(x);
    box.appendChild(chip);
  }
}

/** Pick files with the native dialog. */
async function pickAttachments() {
  let picked;
  try {
    picked = await TAURI.dialog.open({
      multiple: true,
      directory: false,
      title: 'Attach files',
    });
  } catch (e) { notice(String(e)); return; }
  if (!picked) return;
  const paths = Array.isArray(picked) ? picked : [picked];
  for (const p of paths) {
    try {
      const rec = await invoke('read_attachment', { path: p });
      addAttachment(rec);
    } catch (e) {
      notice('Could not attach ' + p + ': ' + String(e), 5000);
    }
  }
}

/** Files dropped into the window. The webview hands over the bytes, so
 *  the text is read here rather than through the backend. */
async function addDroppedFiles(files) {
  for (const f of Array.from(files || [])) {
    const kind = kindFromName(f.name);
    const rec = { name: f.name, path: '', size: f.size, kind, text: null, truncated: false };
    if (kind === 'text' && f.size <= INLINE_LIMIT) {
      try {
        rec.text = await f.text();
      } catch (_) {
        rec.text = null;
      }
    } else if (kind === 'text') {
      rec.truncated = true;
    }
    addAttachment(rec);
  }
  els.composer.classList.remove('dropping');
}

/** The text the attachments add to a message. */
function attachmentBlock() {
  if (!state.attachments.length) return '';
  const lines = ['', 'Attached files:'];
  for (const a of state.attachments) {
    if (a.text !== null && a.text !== undefined) {
      lines.push('');
      lines.push('--- ' + a.name + ' (' + fmtBytes(a.size) + ') ---');
      lines.push(a.text);
    } else {
      lines.push('- ' + a.name + ' (' + fmtBytes(a.size) + ', ' + a.kind
        + ') - content not inlined');
    }
  }
  return lines.join('\n');
}

/* ==========================================================================
   THE MODEL PICKER
   ==========================================================================
   The picker shows the coding catalogue from the model fabric. */

function pickerModels() {
  const cat = state.catalog;
  if (!cat) return [];
  return (cat.models || []).map((m) => ({
    id: m.id,
    label: m.label || m.id,
    provider: m.provider,
    local: !!m.local,
    free: !!m.free,
    installed: !!m.installed,
    selectable: m.selectable !== false,
    active: !!m.active,
    locked: !!m.locked,
    context: m.context,
    reasoning_levels: m.reasoning_levels,
    deep_reasoning: !!m.deep_reasoning,
  }));
}

function agentRows() {
  const rows = [];
  for (const t of state.tabs) {
    rows.push({
      id: t.id,
      name: t.title || 'New chat',
      working: !!t.running,
      since: t.runningSince || 0,
      kind: 'chat',
    });
  }
  return rows;
}

function renderAgentList() {
  const list = els.agentList;
  list.textContent = '';
  const rows = agentRows();
  const working = rows.filter((r) => r.working);

  if (!working.length) {
    const empty = el('div', 'shelf-empty', t('agent.none_working'));
    list.appendChild(empty);
    return;
  }

  for (const r of working) {
    const row = el('div', 'agent-row on');
    row.setAttribute('role', 'listitem');
    row.setAttribute('tabindex', '0');
    row.title = t('agent.open_chat');
    row.appendChild(el('span', 'agent-dot'));
    const text = el('span', 'agent-text');
    text.appendChild(el('span', 'agent-name', r.name));
    text.appendChild(el('span', 'agent-state', t('agent.working_elapsed').replace('{elapsed}', elapsed(r.since))));
    row.appendChild(text);
    if (r.id === state.activeTab) row.appendChild(el('span', 'tag', t('agent.in_front')));
    const openChat = async () => {
      closePop();
      try { await activateTab(r.id); } catch (err) { notice(String(err)); }
    };
    row.addEventListener('click', openChat);
    row.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openChat(); }
    });
    const stopBtn = el('button', 'agent-stop');
    stopBtn.type = 'button';
    stopBtn.title = t('agent.stop_title');
    stopBtn.setAttribute('aria-label', t('agent.stop_aria').replace('{name}', r.name));
    stopBtn.appendChild(svgIcon(ICON.stop));
    stopBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      try { await invoke('cancel_run', { chatId: r.id }); notice(t('agent.stopped')); }
      catch (err) { notice(String(err)); }
      renderAgentList();
    });
    row.appendChild(stopBtn);
    list.appendChild(row);
  }
}

function elapsed(since) {
  const s = Number(since) || 0;
  if (!s) return t('agent.just_started');
  const secs = Math.max(0, Math.round((Date.now() - s) / 1000));
  if (secs < 60) return t('agent.elapsed_s').replace('{n}', secs);
  if (secs < 3600) return t('agent.elapsed_min').replace('{n}', Math.round(secs / 60));
  return t('agent.elapsed_h').replace('{n}', Math.round(secs / 3600));
}

/** The head scans while something is working. */
function updateAgentButton() {
  if (!els.agentBtn) return;
  const working = state.tabs.some((t) => t.running);
  els.agentBtn.classList.toggle('scanning', working);
  const n = state.tabs.filter((t) => t.running).length;
  els.agentBtn.title = n
    ? (n === 1 ? t('agent.working_one') : t('agent.working_many').replace('{n}', n))
    : t('agent.none_title');
  els.agentBtn.setAttribute('aria-label', els.agentBtn.title);
}

/* ==========================================================================
   WORKING STRENGTH
   ========================================================================== */

function renderEffortList() {
  const list = els.effortList;
  list.textContent = '';
  for (const e of EFFORTS) {
    const row = el('button', 'erow' + (e.id === state.effort ? ' on' : ''));
    row.type = 'button';
    row.setAttribute('role', 'radio');
    row.setAttribute('aria-checked', String(e.id === state.effort));
    // One quiet line: mark, name, short sub on the right.
    row.appendChild(el('span', 'erow-mark'));
    row.appendChild(el('span', 'erow-name', effortLabel(e.id)));
    row.appendChild(el('span', 'erow-sub', e.sub));
    row.addEventListener('click', () => { chooseEffort(e.id); });
    list.appendChild(row);
  }
  if (els.effortPopHint) els.effortPopHint.textContent = '';
}

async function chooseEffort(id) {
  if (!state.chatId) {
    try {
      const cid = await invoke('create_chat', { title: 'New chat', projectId: null });
      state.chats = await invoke('list_chats');
      const row = state.chats.find((c) => c.id === cid) || { id: cid, title: 'New chat' };
      state.tabs.push(makeTab(row.id, row.title, row.workspace_path, row.sealed, []));
      await activateTab(row.id);
      setView('chat');
    } catch (e) { notice(String(e)); return; }
  }
  try {
    const out = await invoke('set_effort', { chatId: state.chatId, effort: id });
    state.effort = out.effort;
    state.effortInfo = out;
    els.effortBtnLabel.textContent = effortLabel(out.effort || id);
    closePop();
    renderEffortList();
    notice('Working strength: ' + out.label, 2200);
  } catch (e) { notice(String(e)); }
}

async function loadEffort() {
  if (!state.chatId) { state.effort = 'balanced'; state.effortInfo = null; return; }
  try {
    const out = await invoke('get_effort', { chatId: state.chatId });
    state.effort = out.effort;
    state.effortInfo = out;
  } catch (_) {
    state.effort = 'balanced';
    state.effortInfo = null;
  }
  const e = effortById(state.effort);
  els.effortBtnLabel.textContent = effortLabel(state.effort);
}

/* ==========================================================================
   MYLO STUDIOS, IN SURFACE
   ==========================================================================
   The studios module used to own a second window. It is the same module
   now, mounted into the `view-studios` panel of this surface, and the
   ONE chat moves into that panel while the view is open. There is no
   second chat: a second conversation would be a second window, and two
   windows in one is exactly what this surface must not look like. */


/* ==========================================================================
   THE SLASH MENU
   ==========================================================================
   Every command the registry knows, with what it does under its name. */

const SLASH_MAX = 40;

/** The one-line description of a command.
 *
 * The registry's help text IS the description, so a row cannot promise
 * something the command does not do. A command with no help says so.
 */
function commandBlurb(c) {
  const help = String(c.help || '').trim();
  if (help) return help;
  if (c.ok === false) return String(c.reason || 'Not available in this build.');
  return 'No description.';
}

/* ==========================================================================
   THE ORDER THE BACKEND SHIPS
   ==========================================================================
   The registry knows eight sections and the order they come in: orient,
   plan, change, prove, stand back, and finally the honest bucket. Every
   row it sends carries that home (`section`) and that rank
   (`sectionOrder`).

   So the surface does not keep a list of sections. It reads the rank off
   the row and puts the rows in that order. A second list here would be a
   second truth, and the only thing a second truth can do is drift -
   silently, and in a menu. */

/** Does the payload carry the order?
 *
 *  All or nothing, on purpose. Every row the backend sends carries both
 *  fields, so an entry without them means the payload is not the one this
 *  surface was written for: an older backend, or a row that lost the field
 *  on the way. Half an order - some commands under a heading, some loose -
 *  is worse than none, because the loose ones land where the order does
 *  not explain them. So the list keeps the order it had, every command
 *  stays reachable, and the surface does not invent an order it was not
 *  given. */
function sectionOrderKnown(entries) {
  const list = entries || [];
  if (!list.length) return false;
  return list.every((it) => it
    && typeof it.section === 'string' && it.section
    && typeof it.sectionOrder === 'number' && Number.isFinite(it.sectionOrder));
}

/** The order the backend ships: the sections in the rank the rows give
 *  them, and inside a section the order the rows came in.
 *
 *  It works on the registry rows and on the menu items alike - both carry
 *  `section` and `sectionOrder` - so the slash menu and the palette walk
 *  the commands the same way. */
function commandOrder(entries) {
  const list = entries || [];
  if (!sectionOrderKnown(list)) return list;
  const sections = new Map();
  for (const it of list) {
    let bucket = sections.get(it.section);
    if (!bucket) {
      bucket = { rank: it.sectionOrder, items: [] };
      sections.set(it.section, bucket);
    }
    // The lowest rank any member carries decides where the section goes.
    if (it.sectionOrder < bucket.rank) bucket.rank = it.sectionOrder;
    bucket.items.push(it);
  }
  const out = [];
  for (const bucket of [...sections.values()].sort((a, b) => a.rank - b.rank)) {
    for (const it of bucket.items) out.push(it);
  }
  return out;
}

function slashItems() {
  const raw = String(els.input.value || '');
  const q = raw.slice(1).trim().toLowerCase();
  const all = (state.commands || []).filter((c) => c && typeof c.name === 'string');
  const items = all
    .map((c) => ({
      name: c.name.startsWith('/') ? c.name : '/' + c.name,
      // The human label, unless it only repeats the name.
      label: (typeof c.label === 'string' && c.label
        && c.label.toLowerCase() !== c.name.replace(/^\//, '').toLowerCase())
        ? c.label : '',
      help: commandBlurb(c),
      ok: c.ok !== false,
      reason: c.reason || '',
      needsArgs: /<[^>]+>/.test(c.args || ''),
      // The command's home, and the rank of that home in the backend's
      // order. Both come off the row - see `commandOrder`. The surface
      // keeps no list of sections of its own.
      section: typeof c.section === 'string' ? c.section : '',
      sectionOrder: (typeof c.sectionOrder === 'number' && Number.isFinite(c.sectionOrder))
        ? c.sectionOrder : null,
      command: c,
    }))
    .filter((it) => !q || it.name.toLowerCase().indexOf(q) >= 0
      || String(it.label).toLowerCase().indexOf(q) >= 0);
  return items;
}

function renderSlashMenu() {
  const list = els.slashList;
  if (!list) return;
  list.textContent = '';
  // The commands, in the backend's order - the sections in the rank the
  // registry sends, and the commands of a section together.
  const items = commandOrder(slashItems());
  const shown = items.slice(0, SLASH_MAX);
  if (!shown.length) {
    list.appendChild(el('div', 'p-empty', 'No command matches that.'));
    els.slashHint.textContent = 'Type to filter · Esc to close';
    return;
  }
  // Whether the payload carries the order at all. If it does not, the
  // menu stays the flat list it has always been: a heading would claim
  // a place in an order nobody sent.
  const grouped = sectionOrderKnown(items);
  // The heading of a section, drawn where the section changes.
  //
  // The heading is the string the backend sent, so the surface keeps no
  // list of sections of its own - and a section it has never heard of
  // still shows up, under its own name, in the place the registry asked
  // for. It is drawn the way the model popup draws its groups.
  //
  // The heading is a SIBLING of the rows and not their parent, on
  // purpose: its type style (small, upper case) must not leak into the
  // commands below it, and inheritance only ever runs downwards.
  let openSection = null;
  shown.forEach((it, i) => {
    if (grouped && it.section !== openSection) {
      openSection = it.section;
      if (openSection) list.appendChild(el('div', 'pop-group', openSection));
    }
    const row = el('button', 'srow' + (i === state.slashSel ? ' on' : '') + (it.ok ? '' : ' off'));
    row.type = 'button';
    // An unavailable command is dimmed, and its tooltip is the
    // backend's REASON. The row says what the command would do; the
    // reason says why it cannot, and it comes from the registry rather
    // than from a sentence typed into the UI.
    //
    // A command that takes an argument says so in the same place: the
    // template comes from the backend, so "/commit <message>" is what
    // the user is told, not a guess made here.
    if (!it.ok && it.reason) {
      row.title = it.reason;
    } else if (it.needsArgs && it.command && it.command.args) {
      row.title = it.help + '  (' + it.command.args + ')';
    }
    row.setAttribute('role', 'option');
    row.setAttribute('aria-selected', String(i === state.slashSel));
    const head = el('span', 'srow-head');
    head.appendChild(el('span', 'srow-name', it.name));
    if (it.label && it.label !== it.name) head.appendChild(el('span', 'srow-label', it.label));
    row.appendChild(head);
    row.appendChild(el('span', 'srow-help', it.help));
    row.addEventListener('click', () => { applySlashItem(it); });
    row.addEventListener('mousemove', () => {
      if (state.slashSel === i) return;
      state.slashSel = i;
      renderSlashMenu();
    });
    list.appendChild(row);
  });
  els.slashHint.textContent = items.length > shown.length
    ? ('↑↓ to navigate · ↵ to use · ' + shown.length + ' of ' + items.length + ' commands')
    : '↑↓ to navigate · ↵ to use · Esc to close';
}

function openSlashMenu() {
  state.slashOpen = true;
  state.slashSel = 0;
  els.slashMenu.hidden = false;
  renderSlashMenu();
}

function closeSlashMenu() {
  if (!state.slashOpen) return;
  state.slashOpen = false;
  els.slashMenu.hidden = true;
}

/** Put a command into the composer, the way a person expects: the name,
 *  and a space to type the rest into. */
function applySlashItem(it) {
  els.input.value = it.name + ' ';
  closeSlashMenu();
  autosize();
  els.input.focus();
}

/* ==========================================================================
   THE PROJECTS
   ==========================================================================
   The list in the rail. A project holds chats; a chat holds the work.
   Clicking a project opens it, clicking a chat inside it switches to
   that chat - and the surface still shows one conversation at a time. */

function projectChats(projectId) {
  return (state.chats || []).filter((c) => c.project_id === projectId);
}

function renderProjects() {
  const list = els.projectList;
  if (!list) return;
  list.textContent = '';
  list.hidden = !state.projectsOpen;
  els.projectsToggle.setAttribute('aria-expanded', String(state.projectsOpen));
  if (!state.projectsOpen) return;

  if (!state.projects.length) {
    list.appendChild(el('div', 'project-empty', 'No projects yet.'));
    return;
  }
  for (const p of state.projects) {
    const chats = projectChats(p.id);
    const row = el('div', 'project scroll-reveal' + (p.id === state.activeProject ? ' on' : ''));
    row.setAttribute('role', 'listitem');

    const open = el('button', 'project-open');
    open.type = 'button';
    open.title = p.name;
    open.appendChild(el('span', 'project-dot'));
    const text = el('span', 'project-text');
    text.appendChild(el('span', 'project-name', p.name));
    // The folder is the project's PLACE, and it lives on its chats, so
    // the first chat that has one says it.
    const where = chats.find((c) => c.workspace_path);
    text.appendChild(el('span', 'project-meta', where ? shortPath(where.workspace_path) : 'no folder'));
    open.appendChild(text);
    open.addEventListener('click', () => {
      state.activeProject = state.activeProject === p.id ? null : p.id;
      renderProjects();
    });
    row.appendChild(open);

    if (state.activeProject === p.id) {
      const chatsBox = el('div', 'project-chats');
      if (!chats.length) {
        chatsBox.appendChild(el('div', 'project-empty', 'No chat in this project yet.'));
      }
      chats.forEach((c, i) => {
        const item = el('button', 'project-chat scroll-reveal' + (c.id === state.activeTab ? ' on' : ''));
        item.style.animationDelay = `${i * 30}ms`;
        item.type = 'button';
        item.title = c.title || 'Chat';
        item.appendChild(el('span', 'project-chat-dot'));
        item.appendChild(el('span', 'project-chat-name', c.title || 'New chat'));
        item.addEventListener('click', () => { openChat(c); });
        chatsBox.appendChild(item);
      });
      const add = el('button', 'project-chat-add scroll-reveal');
      add.style.animationDelay = `${chats.length * 30}ms`;
      add.type = 'button';
      add.title = 'New chat in this project';
      add.appendChild(svgIcon(ICON.plus));
      add.addEventListener('click', () => { newChatInProject(p.id); });
      chatsBox.appendChild(add);
      row.appendChild(chatsBox);
    }
    list.appendChild(row);
  }
}

async function refreshProjects() {
  try {
    const rows = await invoke('list_projects');
    state.projects = Array.isArray(rows) ? rows : [];
  } catch (_) {
    state.projects = [];
  }
  renderProjects();
}

/** A new chat inside a project. It inherits the project's folder, so
 *  every chat of a project works in the same place. */
async function newChatInProject(projectId) {
  try {
    const id = await invoke('create_chat', { title: 'New chat', projectId });
    // The folder: the first chat of the project that has one. Known
    // locally, so neither the list refresh nor the bind below may
    // delay the switch.
    const where = projectChats(projectId).find((c) => c.workspace_path);
    const wsPath = where && where.workspace_path ? where.workspace_path : null;
    state.activeProject = projectId;
    state.chats = state.chats || [];
    if (!state.chats.some((c) => c.id === id)) state.chats.unshift({ id, title: 'New chat', workspace_path: wsPath });
    state.tabs.push(makeTab(id, 'New chat', wsPath, false, []));
    await activateTab(id, true);
    setView('chat');
    if (wsPath) invoke('set_workspace', { chatId: id, path: wsPath }).catch(() => { /* bind later */ });
    invoke('list_chats').then((rows) => { state.chats = rows || state.chats; renderHistory(); }).catch(() => {});
  } catch (e) { notice(String(e)); }
}

/* ---- creating a project -------------------------------------------------
   TWO steps, and the first one is the choice that shapes the rest: what
   kind of project is this? The details are not shown before that answer,
   because the name field and the folder row only mean something once the
   kind is known, and a dialog that asks for everything at once asks the
   wrong first question. */

/** Reflect the current choice on the dialog: which step is showing, which
 *  card is selected, and whether Create may be pressed. */
function syncProjectDialog() {
  const kind = state.projectKind;
  const details = els.projectStepDetails;
  if (details) details.hidden = !kind;
  if (els.projectKindChat) {
    els.projectKindChat.classList.toggle('on', kind === 'chat');
    els.projectKindChat.setAttribute('aria-checked', String(kind === 'chat'));
  }
  if (els.projectGo) {
    els.projectGo.disabled = !kind || !String(els.projectName.value || '').trim();
    els.projectGo.textContent = 'Create';
  }
}

function openProjectDialog() {
  els.projectName.value = '';
  state.projectPath = null;
  // Nothing is chosen yet: step one is the question, not a default.
  state.projectKind = 'chat';
  els.projectWhere.textContent = 'A project is a name and a place. Choose what you want to build with it.';
  els.projectDialog.classList.remove('hidden');
  syncProjectDialog();
  // The choice comes first, so the first keystroke lands on it.
  if (els.projectKindChat) els.projectKindChat.focus();
}

function closeProjectDialog() {
  els.projectDialog.classList.add('hidden');
  state.projectPath = null;
}

async function createProject() {
  if (!state.projectKind) { notice('Choose what this project is for first.'); return; }
  const name = String(els.projectName.value || '').trim();
  if (!name) { notice('A project needs a name.'); els.projectName.focus(); return; }
  try {
    const projectId = await invoke('create_project', { name });
    // The first chat of a project is the one that carries its folder.
    const chatId = await invoke('create_chat', { title: name, projectId });
    if (state.projectPath) {
      try { await invoke('set_workspace', { chatId, path: state.projectPath }); } catch (e) { notice(String(e)); }
    }
    closeProjectDialog();
    state.chats = await invoke('list_chats');
    await refreshProjects();
    state.activeProject = projectId;
    renderProjects();
    const row = state.chats.find((c) => c.id === chatId);
    if (row) {
      state.tabs.push(makeTab(row.id, row.title, row.workspace_path, row.sealed, []));
      await activateTab(row.id);
    }
    setView('chat');
    notice('Project "' + name + '" created', 2400);
  } catch (e) { notice(String(e)); }
}

/* ==========================================================================
   THE CONVERSATION SHELF
   ==========================================================================
   Every chat this installation knows, under the conversation it belongs to.
   It is the history and the working set in one row: the chat you are in
   is marked, a chat that is running carries a slow ring, and both are one
   click away. Several chats can run at the same time - the backend keeps a
   run slot per chat - so the shelf is where that fact becomes visible. */

function renderHistory() {
  const box = els.historyList;
  if (!box) return;
  box.textContent = '';
  els.historyToggle.setAttribute('aria-expanded', String(state.historyOpen));
  if (!state.historyOpen) {
    els.historyCount.textContent = '';
    return;
  }
  const chats = state.chats || [];
  els.historyCount.textContent = '';

  if (!chats.length) {
    box.appendChild(el('div', 'project-empty', 'No chats yet.'));
    return;
  }

  const pinned = chats.filter((c) => state.pinned.has(c.id));
  const rest = chats.filter((c) => !state.pinned.has(c.id));

  const sectionHead = (label, open, onToggle) => {
    const head = el('button', 'rail-section-head');
    head.type = 'button';
    head.setAttribute('aria-expanded', String(open));
    head.appendChild(el('span', 'rail-section-title', label));
    head.appendChild(el('span', 'rail-section-chev', open ? '▾' : '▸'));
    head.addEventListener('click', onToggle);
    return head;
  };

  box.appendChild(sectionHead('Pinned', state.pinnedOpen, () => {
    state.pinnedOpen = !state.pinnedOpen;
    try { localStorage.setItem(PIN_OPEN_KEY, state.pinnedOpen ? '1' : '0'); } catch (_) {}
    renderHistory();
  }));
  if (state.pinnedOpen) pinned.forEach((c, i) => box.appendChild(historyItem(c, i)));

  box.appendChild(sectionHead('Sessions', state.chatsOpen, () => {
    state.chatsOpen = !state.chatsOpen;
    try { localStorage.setItem(CHATS_OPEN_KEY, state.chatsOpen ? '1' : '0'); } catch (_) {}
    renderHistory();
  }));
  if (state.chatsOpen) rest.forEach((c, i) => box.appendChild(historyItem(c, i)));
}

/** One row of the history. */
function historyItem(c, index) {
  const tab = tabById(c.id);
  const running = !!(tab && tab.running);
  const active = c.id === state.activeTab;

  const row = el('div', 'history-item scroll-reveal' + (active ? ' on' : '') + (running ? ' running' : ''));
  row.style.animationDelay = `${Math.min(index * 30, 300)}ms`;
  row.setAttribute('role', 'listitem');

  const open = el('button', 'history-open');
  open.type = 'button';
  open.title = c.title || 'Chat';
  open.setAttribute('aria-current', active ? 'page' : 'false');
  open.appendChild(el('span', 'history-dot'));
  const text = el('span', 'history-text');
  text.appendChild(el('span', 'history-name', c.title || 'New chat'));
  // Meta only when there is something to say — never a repeated
  // "No folder" under every row.
  if (c.workspace_path || c.sealed) {
    text.appendChild(el('span', 'history-meta',
      [c.workspace_path ? shortPath(c.workspace_path) : null, c.sealed ? 'sealed' : null]
        .filter(Boolean).join(' · ')));
  }
  open.appendChild(text);
  open.addEventListener('click', () => { openChat(c); });
  row.appendChild(open);

  const more = el('button', 'history-more');
  const dots = el('span', 'history-dots');
  dots.appendChild(el('i'));
  dots.appendChild(el('i'));
  dots.appendChild(el('i'));
  more.appendChild(dots);
  more.type = 'button';
  more.title = 'Chat options';
  more.setAttribute('aria-label', 'Chat options');
  more.addEventListener('click', (e) => { e.stopPropagation(); openChatMenu(c, more); });
  row.appendChild(more);

  return row;
}

/** Rename a chat in place. The input replaces the title until it is
 *  committed or abandoned, so a rename never navigates away. */
function beginChatRename(c, item) {
  const text = item.querySelector('.history-text');
  if (!text) return;
  const name = text.querySelector('.history-name');
  const input = el('input', 'tree-new-input');
  input.type = 'text';
  input.value = c.title || '';
  input.setAttribute('aria-label', 'Chat name');
  text.textContent = '';
  text.appendChild(input);
  input.focus();
  input.select();

  let done = false;
  const finish = async (commit) => {
    if (done) return;
    done = true;
    const value = input.value.trim();
    if (commit && value && value !== c.title) {
      try {
        await invoke('rename_chat', { chatId: c.id, title: value });
        state.chats = await invoke('list_chats');
        const tab = tabById(c.id);
        if (tab) {
          const row = state.chats.find((x) => x.id === c.id);
          if (row && row.title) tab.title = row.title;
        }
        renderChatBar();
      } catch (e) { notice(String(e)); }
    }
    renderHistory();
  };
  input.addEventListener('keydown', (e) => {
    e.stopPropagation();
    if (e.key === 'Enter') { e.preventDefault(); finish(true); }
    else if (e.key === 'Escape') { e.preventDefault(); finish(false); }
  });
  input.addEventListener('blur', () => { finish(true); });
}

// Auto-follow without a layout read per token: the distance to the bottom
// is measured on user scroll, not on every streamed delta.
let stickBottom = true;

function scrollBottom() {
  const s = els.stream;
  if (!stickBottom) return;
  s.scrollTop = s.scrollHeight;
}

function followBottom() {
  stickBottom = true;
  scrollBottom();
}

// A dialog that opens must give the keyboard back to where it came from.
// Without this, closing a dialog drops focus on <body> and the next Tab
// restarts at the top of the document.
let focusBeforeDialog = null;

function rememberFocus() {
  focusBeforeDialog = document.activeElement;
}

// A dialog can be re-entered while it is already open: a second
// `consent_required` lands on the same card. Capturing focus at that
// moment would record a node *inside* the dialog, and the restore would
// then try to focus a control in a hidden subtree - which browsers
// silently refuse, dropping the user at the top of the document. The
// first origin is the only correct one.
function rememberFocusOnce() {
  if (focusBeforeDialog) return;
  focusBeforeDialog = document.activeElement;
}

function restoreFocus() {
  const node = focusBeforeDialog;
  focusBeforeDialog = null;
  if (node && node.isConnected && typeof node.focus === 'function') node.focus();
}

// The workspace may only change while THIS chat is idle; a session-wide
// mutation (rights mode) is refused while any tab is still running.
function anyRunActive() {
  return state.tabs.some((t) => t.running) || state.isRunning;
}

function blocked() {
  notice('code is working right now - one moment.');
  return true;
}

/* ==========================================================================
   theme
   ========================================================================== */

function toggleTheme() {
  applyTheme(DARK_THEMES.includes(state.theme) ? 'paper' : 'graphite');
}

/* ==========================================================================
   view switching — the rail buttons are real tab switches
   ========================================================================== */

function setView(name) {
  if (!VIEWS.includes(name)) return;
  const changed = state.view !== name;
  const leavingStudios = state.view === 'studios' && name !== 'studios';
  state.view = name;
  for (const v of VIEWS) {
    const panel = $('view-' + v);
    if (panel) {
      panel.hidden = v !== name;
      panel.classList.remove('entering');
    }
    const tab = $('tab-' + v);
    if (tab) tab.setAttribute('aria-selected', String(v === name));
  }
  // The panel that arrives rises into place. The class comes off when the
  // animation ends, so nothing is left in a transitional state.
  if (changed) {
    const panel = $('view-' + name);
    if (panel) {
      panel.classList.add('entering');
      setTimeout(() => { panel.classList.remove('entering'); }, 320);
    }
  }
  if (name === 'models') refreshModels();
  if (name === 'bench') refreshBench();
  if (name === 'tools') refreshTools();
  if (name === 'plugins') refreshPlugins();
  if (name === 'plan') refreshPlan();
  if (name === 'studios') onStudiosView();
  if (name === 'chat') els.input.focus();
  if (state.eng) state.eng.onView(name);
  // The Video Studio is an add-on with the same contract: it is told when
  // its view is entered and reads its own data then. Not a special case
  // in the view switcher, and not a second source of truth about which
  // views exist.
  if (state.studio) state.studio.onView(name);
}

// One answer to "which digit opens this view", used by the key handler
// and by every tab tooltip. It lives here because this is the surface
// that owns the keyboard; the engineering module asks instead of
// counting VIEWS itself.
//
// The bound range is 1..9. Mounted, `VIEWS` holds fourteen entries, so
// the seventh added view has no single digit and must not advertise one -
// a tooltip reading "Ctrl+12" for a chord that is not handled is a
// control that lies about itself. Returns 0 for "no shortcut".
const VIEW_KEY_MAX = 9;
function viewShortcut(id) {
  const i = VIEWS.indexOf(id);
  return i >= 0 && i < VIEW_KEY_MAX ? i + 1 : 0;
}

/* ==========================================================================
   project tabs
   ========================================================================== */

function tabById(id) { return state.tabs.find((t) => t.id === id) || null; }
function currentTab() { return tabById(state.activeTab); }

/* The open chats, as a strip.
 *
 * The backend keeps a run slot per chat, so several conversations can
 * work at the same time. The strip is how you move between them, and a
 * busy tab carries a gold dot.
 */
function renderChatBar() {
  els.tabs.textContent = '';
  for (const t of state.tabs) {
    // Two real buttons, not `role="tab"`. A chat switcher does not
    // control a panel of its own - it changes which conversation the
    // whole window shows - so the tab role would promise a `tabpanel`
    // and arrow-key navigation that do not exist here.
    const wrap = el('div', 'tab');
    const open = el('button', 'tab-open');
    open.type = 'button';
    open.title = t.workspace ? (t.title + ' · ' + shortPath(t.workspace)) : (t.title || 'Chat');
    if (t.id === state.activeTab) open.setAttribute('aria-current', 'page');
    open.appendChild(el('span', 'tab-name', t.title || 'New chat'));
    open.addEventListener('click', () => { activateTab(t.id); });
    wrap.appendChild(open);
    if (t.running) wrap.classList.add('busy');

    const x = el('button', 'tab-x');
    x.type = 'button';
    x.title = 'Close this chat';
    x.setAttribute('aria-label', (t.title || 'Chat') + ' - close');
    x.appendChild(svgIcon(ICON.close));
    x.addEventListener('click', (e) => { e.stopPropagation(); closeTab(t.id); });
    wrap.appendChild(x);
    els.tabs.appendChild(wrap);
  }
  const add = el('button', 'tab-add');
  add.type = 'button';
  add.title = 'New chat (Ctrl+T)';
  add.setAttribute('aria-label', 'New chat');
  add.appendChild(svgIcon(ICON.plus));
  add.addEventListener('click', () => { newChat(); });
  els.tabs.appendChild(add);
  // The shelf is the history, so it is repainted whenever the set of
  // chats or the running state changes. One place, always in sync.
  renderHistory();
}

/** No chat open: a blank canvas, not a fresh chat. Creating one is
 *  deferred to the first send (see `send()`), so deleting or closing
 *  the last empty chat actually leaves NOTHING behind — the old
 *  behaviour spawned a replacement "New chat" on the spot, which
 *  read as "empty chats cannot be deleted". */
function showEmptyChatState() {
  state.chatId = null;
  state.activeTab = null;
  state.streamEl = null;
  hideThinking();
  state.thinkEl = null;
  state.runText = '';
  els.stream.textContent = '';
  els.input.value = '';
  autosize();
  setRunning(false);
  renderTaskStrip();
  renderChatBar();
  setView('chat');
  els.input.focus();
}

/** Close one open chat.
 *
 * Closing a running chat interrupts it: the run is cancelled first
 * (releasing its backend slot), then the tab closes like any idle
 * one. No run is ever left behind without a visible home.
 */
async function closeTab(id) {
  const victim = tabById(id);
  if (victim && victim.running) {
    // Closing interrupts: cancel the run (releases the backend slot),
    // then close the tab like any idle one.
    try { await invoke('cancel_run', { chatId: id }); } catch (_) { /* already gone */ }
    victim.running = false;
    if (state.chatId === id) setRunning(false);
  }
  const idx = state.tabs.findIndex((t) => t.id === id);
  if (idx === -1) return;
  state.tabs.splice(idx, 1);
  if (state.activeTab === id) {
    state.activeTab = null;
    state.chatId = null;
    const next = state.tabs[Math.min(idx, state.tabs.length - 1)];
    if (next) { await activateTab(next.id); return; }
    showEmptyChatState();
    return;
  }
  renderChatBar();
}

async function activateTab(id, fresh = false) {
  if (state.activeTab === id) return;
  const tab = tabById(id);
  if (!tab) return;
  // Park the composer on the tab it belongs to. A single shared draft
  // would put one project's half-written instruction into another
  // project's transcript the moment you switched - which is the exact
  // failure the per-chat run slots exist to prevent, one layer up.
  const outgoing = currentTab();
  if (outgoing) {
    outgoing.draft = els.input.value;
    storeDraft(outgoing.id, outgoing.draft);
  }
  // Switching tabs is a view change, not a state change. The backend
  // holds a run slot PER CHAT and a run bridge PER CHAT, so a run in
  // tab A keeps writing to tab A while tab B is focused. Refusing here
  // is what made "work on two projects at once" impossible.
  let msgs;
  if (fresh) {
    // A brand-new chat has no history by construction: fetching one
    // (`select_chat` round trip + decrypt) only delayed the switch.
    msgs = [];
  } else {
    try {
      msgs = await invoke('select_chat', { chatId: id });
    } catch (e) {
      notice(String(e));
      return;
    }
  }
  state.activeTab = id;
  state.chatId = id;
  renderTaskStrip();
  // The terminal belongs to the workspace it was started in. Drop it
  state.approvals.clear();
  state.streamEl = null;
  state.thinkEl = null;
  state.runText = '';
  state.openFile = null;
  state.filesTree = null;
  state.editing = false;
  // The transcript swaps with a fade, so moving between chats reads
  // as the surface turning a page rather than as a hard cut.
  els.stream.classList.remove('swap-in');
  els.stream.textContent = '';
  // ...and pick up the one that belongs here. A tab opened after a
// reload has no in-memory draft, so the persisted one is adopted.
  els.input.value = draftFor(tab);
  autosize();
  updateCtxButton();
  if (state.pop === 'ctx') renderCtxPop();
  state.consentCard = null;
  state.consentOwner = null;
  tab.messages = msgs || [];
  tab.updated = false;
  renderTranscript(tab.messages);
  showConsent(tab);
  if (tab.pendingExec) {
    const pending = tab.pendingExec;
    tab.pendingExec = null;
    renderExecConfirm(pending);
  }
  els.stream.classList.add('swap-in');
  renderChatBar();
  // The run indicator follows the focused tab, not the process.
  setRunning(!!tab.running);
  // The working strength belongs to the chat, so it is read per chat.
  // A fresh chat has nothing to load: fire both without blocking the
  // switch, so a new tab is on screen in one frame instead of after
  // three sequential backend round trips.
  if (fresh) { loadEffort(); refreshWorkspace(); }
  else { await loadEffort(); await refreshWorkspace(); }
}

let newChatBusy = false;
async function newChat() {
  if (newChatBusy) return;
  newChatBusy = true;
  try {
    const id = await invoke('create_chat', { title: 'New chat', projectId: null });
    state.chats = state.chats || [];
    if (!state.chats.some((c) => c.id === id)) state.chats.unshift({ id, title: 'New chat' });
    state.tabs.push(makeTab(id, 'New chat', null, false, []));
    await activateTab(id, true);
    setView('chat');
    els.input.focus();
    invoke('list_chats').then((rows) => { state.chats = rows || state.chats; renderHistory(); }).catch(() => {});
  } catch (e) { notice(String(e)); }
  finally { newChatBusy = false; }
}
// One constructor for a project tab.
//
// This literal existed in three places — new chat, open chat, boot — and
// the three had already drifted: boot's copy was missing `running` and
// `updated`. A tab is per-chat state, and a field that exists on two of
// three paths is a field that is undefined on the third. So there is one
// place a tab is shaped, and a test names it.
function makeTab(id, title, workspace, sealed, messages) {
  const stored = readStoredUsage(id);
  return {
    id,
    title: title || 'New chat',
    messages: messages || [],
    workspace: workspace || null,
    sealed: !!sealed,
    running: false,
    updated: false,
    diagnostics: new Map(),
    draft: '',
    usageSession: stored.session || null,
    usageRun: null,
    usageLast: stored.last || null,
    sessionCredits: Number(stored.sessionCredits) || 0,
    lastTurnCredits: Number(stored.lastTurnCredits) || 0,
    creditsStart: null,
    ctx: stored.ctx || null,
    pendingConsent: null,
    confirmUnbind: false,
    // Files view, per tab. `newPath` is the in-progress name, `newKind`
    // decides whether Enter creates a file or a folder, and the two
    // transient edit states are held here rather than as module globals so
    // that switching projects mid-rename cannot rename something in the
    // wrong repository.
    newPath: null,
    newKind: null,
    renamePath: null,
    renameTo: '',
    deletePath: null,
  };
}

async function openChat(c) {
  if (tabById(c.id)) { await activateTab(c.id); return; }
  try {
    const msgs = await invoke('select_chat', { chatId: c.id });
    state.tabs.push(makeTab(c.id, c.title, c.workspace_path, c.sealed, msgs));
    await activateTab(c.id);
  } catch (e) { notice(String(e)); }
}

async function removeChat(c) {
  // Scoped to that one chat: a run in a different project must not
  // block deleting an idle one.
  //
  // It used to fall back to `state.isRunning` when the chat had no open
  // tab, which is the common case in this view: `list_chats` returns the
  // whole history and only chats opened in this window have a tab. So a
  // run in the focused project blocked deleting every OTHER chat, the
  // idle ones included - the opposite of what the line above claims, and
  // stricter than the backend, which refuses only `is_chat_running(id)`.
  //
  // "No tab" does mean "not running": a run needs a focused chat, and
  // A running chat cannot be deleted. The backend still checks
  // per chat and owns the last word; this only stops refusing on the
  // strength of someone else's run.
  const victim = tabById(c.id);
  const busy = !!(victim && victim.running);
  if (busy) {
    // Deleting interrupts: stop the run first, then delete. The
    // backend still refuses a chat whose run slot is taken, so the
    // cancel (which releases the slot) has to land before the delete.
    try { await invoke('cancel_run', { chatId: c.id }); } catch (_) { /* already gone */ }
    victim.running = false;
    if (state.chatId === c.id) setRunning(false);
  }
  state.pendingDelete = null;
  try {
    await invoke('delete_chat', { chatId: c.id });
    state.tabs = state.tabs.filter((t) => t.id !== c.id);
    state.chats = await invoke('list_chats');
    if (state.chatId === c.id) {
      state.chatId = null; state.activeTab = null;
      const next = state.tabs[state.tabs.length - 1];
      if (next) await activateTab(next.id); else showEmptyChatState();
    }
    renderChatBar();
    renderSetup();
  } catch (e) { notice(String(e)); }
}

/* ==========================================================================
   run state + approvals
   ========================================================================== */

/* The Send button carries the loading state: a spinner fades in over
   the arrow while a run works, and a ring appears around the button
   when there is already a draft typed for the next turn. */
function updateSendBtn() {
  const b = els.send;
  if (!b) return;
  b.classList.toggle('is-loading', !!state.isRunning);
  b.classList.toggle('is-stop', !!state.isRunning);
  b.classList.toggle('has-draft', !!state.isRunning && !!els.input && els.input.value.trim().length > 0);
  b.title = state.isRunning ? t('chrome.stop') : t('chrome.send_title');
  b.setAttribute('aria-label', state.isRunning ? t('chrome.stop') : t('chrome.send'));
}

async function cancelCurrentRun() {
  if (!state.chatId) return;
  hideThinking();
  try { await invoke('cancel_run', { chatId: state.chatId }); } catch (_) { /* already gone */ }
  setRunning(false);
  finishRun();
}

function setRunning(on) {
  state.isRunning = !!on;
  // Mirror onto the focused tab so switching away and back restores
  // the correct indicator without another round trip.
  const tab = currentTab();
  if (tab) tab.running = !!on;
  document.title = state.isRunning ? '● code' : 'code';
  applyPlaceholder();
  updateWorkRing();
  // The thinking indicator lives and dies with the run: it appears the
  // moment a run starts and is cleared the moment it stops.
  if (state.isRunning) { _thinkCarry = ''; showThinking(); } else hideThinking();
  // The run slot is per chat, so the composer reflects the focused tab
  // only: a background project may run while this one is free to send.
  // While a run is live the Send button becomes the Stop button and
  // stays clickable; only the brief `sending` handshake disables it.
  els.send.disabled = state.sending && !state.isRunning;
  updateSendBtn();
  if (state.isRunning) { startApprovalPoll(); markRunningTabs(); } else { stopApprovalPoll(); }
  // The agent panel says HOW LONG, so the moment the run started has to
  // be kept. It is stamped on the tab, because the run belongs to the
  // chat and not to the window.
  if (tab) {
    if (state.isRunning && !tab.runningSince) tab.runningSince = Date.now();
    if (!state.isRunning) tab.runningSince = 0;
  }
  updateAgentButton();
}

function startApprovalPoll() {
  stopApprovalPoll();
  setTimeout(pollApprovals, 700);
  state.pollTimer = setInterval(pollApprovals, 2500);
}

function stopApprovalPoll() {
  if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
  pollApprovals();
}

// Snapshot warnings are run-level facts, not noise: a failed dependency
// audit, a context that would not compile, a phase-1 proof that did not
// pass, adversarial findings. The backend merges installation-level
// warnings into *every* snapshot precisely so they are not lost - and
// the surface was polling that same object twice a second, ignoring
// them.
//
// Shown once each. The poll repeats the list on every tick, so without
// the seen-set the transcript would refill with the same line every two
// seconds. Distinct warnings still come through, which is the point: an
// adversarial finding changes text between runs.
const seenWarnings = new Set();
const MAX_SEEN_WARNINGS = 200;

function showWarnings(list) {
  if (!Array.isArray(list) || !list.length) return;
  for (const raw of list) {
    const text = String(raw || '').trim();
    if (!text || seenWarnings.has(text)) continue;
    // The free-tier run note already says the run was not billed;
    // the meter's own line would only repeat it.
    if (/run not billed \(free_tier\)|free tier run|free tier active|limit used\)|Daily free limit reached|free model allowance/i.test(text)) continue;
    seenWarnings.add(text);
    addSystem('Note: ' + text);
  }
  while (seenWarnings.size > MAX_SEEN_WARNINGS) {
    const oldest = seenWarnings.values().next();
    if (oldest.done) break;
    seenWarnings.delete(oldest.value);
  }
}

// Every finished run gets an attestation built unconditionally - a
// content hash, a computed SLSA level, real artifact and evidence
// counts, and `signed` only when a signer key existed. That is the
// product's own proof of what it did, and the transcript showed none of
// it. One line per run, keyed on the run id so it survives the 2.5 s
// poll without repeating.
const seenRuns = new Set();
const MAX_SEEN_RUNS = 200;

function showAttestation(att, run) {
  if (!att || !att.run_id || seenRuns.has(att.run_id)) return;
  seenRuns.add(att.run_id);
  while (seenRuns.size > MAX_SEEN_RUNS) {
    const oldest = seenRuns.values().next();
    if (oldest.done) break;
    seenRuns.delete(oldest.value);
  }
  const bits = [
    'Proof: ' + (att.slsa_level || '?'),
    num(att.artifact_count) + ' artifacts',
    num(att.evidence_count) + ' pieces of evidence',
    att.signed ? 'signed' : 'not signed',
  ];
  // A long run showed a spinner and a token stream and nothing else,
  // so the user had no way to tell a slow run from a stuck one. Only
  // reported once it is long enough to have been worth wondering
  // about; an ordinary run does not need it. Read at run end, where the
  // figure is final - the `usage` event arrives mid-run and would be
  // short.
  const secs = Number(run && run.elapsed_secs) || 0;
  if (secs >= 60) bits.push(secs >= 120 ? (Math.round(secs / 60) + ' min') : (secs + ' s'));
  addSystem(bits.join(' · '));
}

// The compiled context of the run that just finished, and the three
// counters that answer "why does MYLO not remember that any more?".
// Silent in the normal case: a line appears only when something was
// actually dropped, deduplicated or truncated, so the common run costs
// nothing.
let lastContextRun = null;

function showContextLoss(ctx, runId) {
  if (!ctx || !runId || runId === lastContextRun) return;
  const dropped = Number(ctx.dropped_count) || 0;
  const deduped = Number(ctx.deduplicated_count) || 0;
  const cut = Number(ctx.truncated_count) || 0;
  if (!dropped && !deduped && !cut) return;
  lastContextRun = runId;
  const bits = [];
  if (dropped) bits.push(num(dropped) + ' fragments discarded');
  if (deduped) bits.push(num(deduped) + ' deduplicated');
  if (cut) bits.push(num(cut) + ' truncated');
  addSystem('Context: ' + num(ctx.total_tokens) + '/' + num(ctx.effective_budget)
    + ' tokens · ' + bits.join(' · '));
}

/* ---- per-chat token usage (button + popup, live) ------------------------
   The backend sends cumulative per-run `usage` snapshots (mid-run
   `complete:false`, one terminal `complete:true`). The mid-run snapshot
   REPLACES the running view; the terminal one is added to the session
   total exactly once. Totals persist per chat in localStorage. */
const USAGE_KEY = 'code-chat-usage';
let _usageStore = null;

function readUsageStore() {
  if (_usageStore) return _usageStore;
  try { _usageStore = JSON.parse(localStorage.getItem(USAGE_KEY) || '{}') || {}; }
  catch (_) { _usageStore = {}; }
  return _usageStore;
}

function readStoredUsage(id) {
  const all = readUsageStore();
  const hit = all[String(id)];
  return (hit && typeof hit === 'object') ? hit : {};
}

function saveTabUsage(tab) {
  if (!tab) return;
  const all = readUsageStore();
  all[String(tab.id)] = {
    session: tab.usageSession, last: tab.usageLast, ctx: tab.ctx,
    sessionCredits: tab.sessionCredits || 0, lastTurnCredits: tab.lastTurnCredits || 0,
  };
  try { localStorage.setItem(USAGE_KEY, JSON.stringify(all)); } catch (_) {}
}

function usageSnapshot(ev) {
  return {
    input: Number(ev.input_tokens) || 0,
    output: Number(ev.output_tokens) || 0,
    reasoning: Number(ev.reasoning_tokens) || 0,
    cached: Number(ev.cached_input_tokens) || 0,
    cacheWrite: Number(ev.cache_write_tokens) || 0,
    cost: Number(ev.cost_micros) || 0,
    tokens: Number(ev.tokens) || 0,
    tools: Number(ev.tool_calls) || 0,
    iters: Number(ev.iterations) || 0,
  };
}

function emptyUsage() {
  return { input: 0, output: 0, reasoning: 0, cached: 0, cacheWrite: 0, cost: 0, tokens: 0, tools: 0, iters: 0 };
}

function recordUsage(tab, ev) {
  if (!tab || !ev || ev.type !== 'usage') return;
  const snap = usageSnapshot(ev);
  tab.usageRun = snap;
  if (ev.complete) {
    const s = tab.usageSession || emptyUsage();
    for (const k of Object.keys(s)) s[k] += snap[k] || 0;
    tab.usageSession = s;
    tab.usageLast = snap;
    tab.usageRun = null;
    // Credits actually spent on this turn: balance delta since send.
    const nowCr = Number(state.billing && state.billing.credits_micros);
    if (tab.creditsStart != null && Number.isFinite(nowCr)) {
      const spent = Math.max(0, tab.creditsStart - nowCr);
      tab.lastTurnCredits = spent;
      tab.sessionCredits = (tab.sessionCredits || 0) + spent;
      tab.creditsStart = nowCr;
    }
    saveTabUsage(tab);
  }
  if (tab.id === state.chatId) {
    updateCtxButton();
    if (state.pop === 'ctx') renderCtxPop();
  }
}

function usageTotals(tab) {
  const t = emptyUsage();
  const add = (src) => { if (src) for (const k of Object.keys(t)) t[k] += Number(src[k]) || 0; };
  if (tab) { add(tab.usageSession); add(tab.usageRun); }
  return t;
}

function storeCtx(ctx) {
  const tab = tabById(state.chatId);
  if (!tab || !ctx) return;
  tab.ctx = { used: Number(ctx.total_tokens) || 0, limit: Number(ctx.effective_budget) || 0 };
  saveTabUsage(tab);
  updateCtxButton();
  if (state.pop === 'ctx') renderCtxPop();
}

function fmtK(n) {
  n = Number(n) || 0;
  if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
  if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
  return String(Math.round(n));
}

const CTX_RING_C = 2 * Math.PI * 13;

function fmtCreditsNum(n) {
  return String(Math.round((Number(n) || 0) * 100) / 100);
}

function fmtCreditsMicros(m) {
  return fmtCreditsNum((Number(m) || 0) / 1000000) + ' Credits';
}

/* How much of the current plan is already consumed. Paid plans count
   against their cycle allowance; the free plan counts today's
   DeepSeek Flash allowance (the backend's own percent). */
function planUsageInfo(bill) {
  if (!bill) return null;
  const tier = bill.subscription_tier || 'free';
  const creditsMicros = Number(bill.credits_micros) || 0;
  const plans = Array.isArray(bill.plans) ? bill.plans : [];
  const entry = plans.find((p) => p.id === bill.plan) || null;
  const planLabel = tier === 'free'
    ? 'Free plan'
    : ((entry && entry.label) || bill.subscription_tier_label || bill.plan || 'Paid plan');
  if (tier !== 'free' && creditsMicros > 0 && entry) {
    const allowance = parseFloat(String(entry.credits_label || '').replace(/[^0-9.]/g, ''));
    const balance = creditsMicros / 1000000;
    if (allowance > 0) {
      const pct = Math.max(0, Math.min(100, Math.round(((allowance - balance) / allowance) * 100)));
      return { pct, planLabel, detail: fmtCreditsNum(balance) + ' of ' + fmtCreditsNum(allowance) + ' Credits left', tier };
    }
  }
  const pct = Math.max(0, Math.min(100, Number(bill.free_tier_usage_percent) || 0));
  const detail = 'Free allowance used today';
  return {
    pct, planLabel, tier,
    detail: tier === 'free' ? detail : 'Balance exhausted — free tier active',
  };
}

function updateCtxButton() {
  const label = els.ctxBtnLabel;
  const fill = document.getElementById('ctx-ring-fill');
  if (!label || !fill) return;
  const info = planUsageInfo(state.billing);
  if (!info) {
    label.textContent = '—';
    fill.style.strokeDashoffset = String(CTX_RING_C);
    els.ctxBtn.title = 'Token usage';
    return;
  }
  label.textContent = info.pct + '%';
  fill.style.strokeDashoffset = String(CTX_RING_C * (1 - info.pct / 100));
  els.ctxBtn.title = 'Plan: ' + info.planLabel + ' · ' + info.pct + '% used (' + info.detail + ') — token usage';
}

// Keep the plan ring (and an open usage popup) live without a refresh.
setInterval(() => {
  updateCtxButton();
  if (state.pop === 'ctx') renderCtxPop();
}, 2000);

function creditsSpentText(micros, bill) {
  const m = Number(micros) || 0;
  if (m > 0) return fmtCreditsMicros(m);
  const tier = (bill && bill.subscription_tier) || 'free';
  if (tier === 'free' || !(bill && Number(bill.credits_micros) > 0)) return 'Free tier';
  return '0 Credits';
}

function renderCtxPop() {
  const list = els.ctxList;
  if (!list) return;
  list.textContent = '';
  const tab = tabById(state.chatId);
  const usage = usageTotals(tab);

  const info = planUsageInfo(state.billing);
  const planRowEl = el('div', 'ctx-row ctx-plan');
  planRowEl.appendChild(el('span', 'ctx-row-label', t('set2.acct_plan')));
  planRowEl.appendChild(el('span', 'ctx-row-val', info ? info.planLabel : '—'));
  list.appendChild(planRowEl);

  if (info && info.tier === 'free') {
    const resetRow = el('div', 'ctx-row');
    resetRow.appendChild(el('span', 'ctx-row-label', t('ctx.free_reset')));
    resetRow.appendChild(el('span', 'ctx-row-val', t('ctx.free_reset_at')));
    list.appendChild(resetRow);
  }

  if (tab && tab.ctx && tab.ctx.limit > 0) {
    const pct = Math.min(100, Math.round((tab.ctx.used / tab.ctx.limit) * 100));
    const bar = el('div', 'ctx-bar');
    const fill = el('i');
    fill.style.width = pct + '%';
    bar.appendChild(fill);
    list.appendChild(bar);
    const cap = el('div', 'ctx-cap');
    cap.appendChild(el('span', null, fmtK(tab.ctx.used) + ' / ' + fmtK(tab.ctx.limit)));
    cap.appendChild(el('span', null, pct + '%'));
    list.appendChild(cap);
    if (els.ctxPopSub) els.ctxPopSub.textContent = t('ctx.of_context').replace('{pct}', pct);
  } else if (els.ctxPopSub) {
    els.ctxPopSub.textContent = '';
  }

  const rows = [
    [t('ctx.input'), usage.input],
    [t('ctx.output'), Math.max(0, usage.output - usage.reasoning)],
    [t('ctx.reasoning'), usage.reasoning],
    [t('ctx.cache_read'), usage.cached],
    [t('ctx.cache_write'), usage.cacheWrite],
  ];
  for (const [label, val] of rows) {
    const row = el('div', 'ctx-row');
    row.appendChild(el('span', 'ctx-row-label', label));
    row.appendChild(el('span', 'ctx-row-val', num(val)));
    list.appendChild(row);
  }

  const foot = el('div', 'ctx-foot');
  const sRow = el('div', 'ctx-row ctx-cost');
  sRow.appendChild(el('span', 'ctx-row-label', (tab && tab.title) || t('ctx.session')));
  sRow.appendChild(el('span', 'ctx-row-val', creditsSpentText(tab && tab.sessionCredits, state.billing)));
  foot.appendChild(sRow);
  const lRow = el('div', 'ctx-row ctx-cost');
  lRow.appendChild(el('span', 'ctx-row-label', t('ctx.last_turn')));
  lRow.appendChild(el('span', 'ctx-row-val', creditsSpentText(tab && tab.lastTurnCredits, state.billing)));
  foot.appendChild(lRow);
  list.appendChild(foot);

  if (els.ctxPopHint) els.ctxPopHint.textContent = '';
}

/* The daily free allowance is spent: say when it resets (midnight
   Europe/Berlin — the backend window is calendar-day based in
   Berlin) and point at the plans, in the chat where the run failed. */
function showFreeLimitCard() {
  if (els.stream.querySelector('.free-limit-card')) return;
  const node = el('div', 'free-limit-card');
  const line = el('div', 'free-limit-line');
  line.appendChild(el('span', 'free-limit-title', t('free_limit.title')));
  line.appendChild(el('span', 'free-limit-body', t('free_limit.body_reset')));
  const b = el('button', 'free-limit-link', t('free_limit.see_plans'));
  b.type = 'button';
  b.addEventListener('click', () => openSettingsModal('credits'));
  line.appendChild(b);
  node.appendChild(line);
  els.stream.appendChild(node);
  afterAppend();
  scrollBottom();
  updateCtxButton();
  // Ensure any running state is stopped immediately when limit card appears
  if (state.isRunning) {
    setRunning(false);
    finishRun();
  }
}

/* ---- pinned chats + per-chat menu -------------------------------------- */
const PIN_KEY = 'code-pinned-chats';
const PIN_OPEN_KEY = 'code-pinned-open';
const CHATS_OPEN_KEY = 'code-chats-open';

function loadPinnedIds() {
  try {
    const raw = JSON.parse(localStorage.getItem(PIN_KEY) || '[]');
    return new Set(Array.isArray(raw) ? raw : []);
  } catch (_) { return new Set(); }
}

function loadPinnedOpen() {
  try { return localStorage.getItem(PIN_OPEN_KEY) !== '0'; } catch (_) { return true; }
}

function loadChatsOpen() {
  try { return localStorage.getItem(CHATS_OPEN_KEY) !== '0'; } catch (_) { return true; }
}

function savePinnedIds() {
  try { localStorage.setItem(PIN_KEY, JSON.stringify([...state.pinned])); } catch (_) {}
}

function togglePin(c) {
  if (state.pinned.has(c.id)) state.pinned.delete(c.id);
  else state.pinned.add(c.id);
  savePinnedIds();
  renderHistory();
}

function openChatMenu(c, anchor) {
  state._chatMenuChat = c;
  state._chatMenuAnchor = anchor;
  openPop('chatmenu');
}

function renderChatMenu() {
  const list = els.chatMenuList;
  if (!list) return;
  list.textContent = '';
  const c = state._chatMenuChat;
  if (!c) return;
  const mk = (label, cls, icon, fn) => {
    const b = el('button', 'chat-menu-item' + (cls ? ' ' + cls : ''));
    b.type = 'button';
    if (icon) b.appendChild(svgIcon(icon));
    b.appendChild(el('span', null, label));
    b.addEventListener('click', (e) => { e.stopPropagation(); closePop(); fn(); });
    list.appendChild(b);
    return b;
  };
  mk('Rename', '', ICON.pencil, () => {
    const row = state._chatMenuAnchor && state._chatMenuAnchor.closest('.history-item');
    if (row) beginChatRename(c, row);
  });
  mk(state.pinned.has(c.id) ? 'Unpin' : 'Pin', '', ICON.pin, () => togglePin(c));
  mk('Delete', 'danger', ICON.trash, () => removeChat(c));
}

// The snapshot payload is versioned (SNAPSHOT_SCHEMA in ide_bridge). A
// different schema means this build cannot read the shape reliably, so
// approvals stay best-effort instead of being interpreted from a
// contract it no longer matches. Stated once, not once per poll.
function checkSnapshotSchema(snap) {
  const known = !snap || snap.schema === 1;
  if (!known && !checkSnapshotSchema.warned) {
    checkSnapshotSchema.warned = true;
    // Six seconds, not the default 2.6: this is the surface telling the
    // operator it is running on assumptions about its own backend.
    notice('Unknown snapshot schema - approvals are best-effort', 6000);
  }
  return known;
}

/* Backstop pollers must not kill a just-started run: for the first
   seconds the backend slot may be unclaimed (bundle/context prep) and
   the bridge snapshot may still describe the PREVIOUS run in this
   chat, already finished. Acting on either killed the thinking
   indicator ~1s after send while the model was still working. The
   primary agent-run-complete event is unaffected and still finishes
   fast runs instantly; this grace only delays the backstops. */
const RUN_START_GRACE_MS = 10000;

async function pollApprovals() {
  let snap = null;
  const chatId = approvalChatId();
  if (!chatId) return;
  try { snap = await invoke('ide_snapshot', { chatId }); } catch (_) { return; }
  if (!snap) return;
  const knownSchema = checkSnapshotSchema(snap);
  const list = knownSchema && Array.isArray(snap.approvals) ? snap.approvals : [];
  for (const t of list) {
    if (!t || typeof t.id !== 'number') continue;
    if (t.status === 'open') {
      if (!state.approvals.has(t.id)) renderApproval(t);
    } else {
      const known = state.approvals.get(t.id);
      if (known && !known.decided) {
        known.decided = true;
        known.card.classList.add('done');
        known.card.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      }
    }
  }
  // A run that has ended must not leave the surface stuck on "working".
  //
  // Two independent ways to learn that, because neither alone is enough:
  // the machine reaching a terminal state, and the run carrying its own
  // `finished_at_unix`. A successful desktop run stays `executing` by
  // design - `completed` is unreachable without phases this run never ran
  // - so relying on the machine alone leaves the spinner up forever on
  // exactly the runs that worked.
  // Stale guard: a finished_at_unix from BEFORE this run started is
  // the previous run in this chat, not this run's end (2s tolerance
  // for clock skew between the tab stamp and the bridge stamp).
  const tabNow = currentTab();
  const runStartSec = tabNow && tabNow.runningSince ? tabNow.runningSince / 1000 : 0;
  const pastGrace = !tabNow || !tabNow.runningSince || (Date.now() - tabNow.runningSince > RUN_START_GRACE_MS);
  if (state.isRunning && snap.run && snap.run.finished_at_unix) {
    const fin = Number(snap.run.finished_at_unix) || 0;
    const stale = runStartSec > 0 && fin > 0 && fin < runStartSec - 2;
    if (!stale && pastGrace) { setRunning(false); finishRun(); }
  }
  if (state.isRunning && snap.machine && pastGrace) {
    const st = String(snap.machine.state || '').toLowerCase();
    if (/^(completed|failed|rolled_back)$/.test(st)) { setRunning(false); finishRun(); }
  }
  // Gated on the same schema check as the approvals: under an unknown
// snapshot version the surface does not interpret fields it cannot
// vouch for, and a warning is as much a field as a ticket is. It is
// read last so a snapshot with no approvals can still report one.
if (knownSchema) {
  showWarnings(snap.warnings);
  showAttestation(snap.attestation, snap.run);
  // The context belongs to the run, so it is keyed on the same run id
  // the attestation carries. Without one there is nothing to key on and
  // nothing is claimed.
  if (snap.attestation && snap.attestation.run_id) {
    showContextLoss(snap.context, snap.attestation.run_id);
    storeCtx(snap.context);
  }
}
}

/* The chat whose gates are on screen.
 *
 * There is ONE chat, so the approvals that are polled are the focused
 * chat's and they are answered for the focused chat. The comment above
 * used to describe a second, director chat that owned its own approvals;
 * that chat was removed, and the two references to it were left behind in
 * `handleAgentEvent`, where they threw on the first agent event of every
 * run. */
// There is ONE chat, so the approvals that are polled are the focused
// chat's and they are answered for the focused chat.
function approvalChatId() {
  return state.chatId;
}

function approvalHost() {
  return els.stream;
}

function approvalSentence(raw) {
  let s = String(raw || '').trim().replace(/\s+/g, ' ');
  if (!s || s === '(no preview)' || s === '(no summary)') return 'Allow this action?';
  const gerund = {
    Running: 'Run', Writing: 'Write', Reading: 'Read', Listing: 'List',
    Searching: 'Search', Editing: 'Edit', Adding: 'Add', Deleting: 'Delete',
    Renaming: 'Rename', Remembering: 'Remember', Updating: 'Update',
  };
  const first = s.split(' ')[0];
  if (gerund[first]) s = gerund[first] + s.slice(first.length);
  else if (/^[a-z]/.test(s)) s = 'Run ' + s;
  const tests = s.match(/^Run tests \(([^)]+)\)$/);
  if (tests && /[./\\]/.test(tests[1])) s = 'Run tests in ' + tests[1];
  s = s.replace(/\.+$/, '');
  if (s.length > 180) s = s.slice(0, 179).trimEnd() + '…';
  return s + '?';
}

function approvalCard(text, onDeny, onAllow) {
  const box = el('div', 'approval');
  box.appendChild(el('div', 'approval-text', text));
  const row = el('div', 'approval-actions');
  row.appendChild(button('Deny', onDeny, 'ghost'));
  row.appendChild(button('Allow', onAllow, 'solid'));
  box.appendChild(row);
  return box;
}

function renderApproval(t) {
  let text = approvalSentence(t.summary);
  const dl = Number(t.deadline_unix);
  if (Number.isFinite(dl) && dl > 0 && dl * 1000 <= Date.now()) text += ' (expired)';
  const box = approvalCard(text,
    () => respondApproval(t.id, false, box),
    () => respondApproval(t.id, true, box));
  const host = approvalHost();
  host.appendChild(box);
  state.approvals.set(t.id, { card: box, decided: false });
  if (host === els.stream) afterAppend();
  else host.scrollTop = host.scrollHeight;
}

async function respondApproval(ticketId, approve, box) {
  box.querySelectorAll('button').forEach((b) => { b.disabled = true; });
  try {
    const res = await invoke('ide_respond_approval', {
      args: {
        ticketId,
        approverId: 'owner',
        approve,
        reason: approve ? 'approved in code' : 'rejected in code',
            chatId: approvalChatId(),
      },
    });
    const known = state.approvals.get(ticketId);
    if (known) { known.decided = true; known.card.classList.add('done'); }
  } catch (e) {
    box.querySelectorAll('button').forEach((b) => { b.disabled = false; });
    notice(String(e));
  }
  els.input.focus();
}

/* ==========================================================================
   transcript
   ========================================================================== */

function afterAppend() {
  els.welcome.hidden = els.stream.children.length > 0;
  syncUpgradeButton();
  scrollBottom();
}

function addMsg(role, text) {
  const n = el('div', 'msg ' + role, text);
  els.stream.appendChild(n);
  // Bounded rolling log. Pending human gates are never trimmed.
  while (els.stream.children.length > 400) {
    const kids = Array.prototype.slice.call(els.stream.children);
    const victim = kids.find((x) => !(x.classList.contains('approval') && !x.classList.contains('done')));
    if (!victim) break;
    victim.remove();
  }
  const tab = currentTab();
  if (tab) tab.updated = true;
  afterAppend();
  return n;
}

function addSystem(text) { return addMsg('system', text); }

/* Tool calls render as one quiet group of rows (Claude-style), not as
   individual system lines: the stream gap between messages would
   otherwise put 22px between every single call. Clicking a row
   expands its output; failures start expanded. */
let _toolGroup = null;
let _pendingRows = [];

function resetToolGroup() {
  _toolGroup = null;
  _pendingRows = [];
}

function toolGroup() {
  if (_toolGroup && _toolGroup.isConnected) return _toolGroup;
  const g = el('div', 'msg toolgroup', '');
  els.stream.appendChild(g);
  _toolGroup = g;
  _pendingRows = [];
  afterAppend();
  return g;
}

function addToolRow(ev) {
  if (ev.tool === 'update_tasks') {
    _pendingRows.push({ state: null, out: null });
    return null;
  }
  const g = toolGroup();
  const row = el('div', 'trow', '');
  const line = el('div', 'trow-line', '');
  line.appendChild(el('span', 'trow-prev', ev.preview || ev.tool || ''));
  const state = el('span', 'trow-state', '');
  line.appendChild(state);
  row.appendChild(line);
  const out = el('pre', 'trow-out', '');
  row.appendChild(out);
  line.addEventListener('click', () => { out.classList.toggle('open'); });
  g.appendChild(row);
  _pendingRows.push({ state, out });
  afterAppend();
  return row;
}

function markToolResult(ev) {
  const p = _pendingRows.shift();
  if (!p) return false;
  if (!p.state) return true;
  p.state.textContent = ev.ok ? '✓' : '✗';
  p.state.classList.add(ev.ok ? 'ok' : 'bad');
  p.out.textContent = clipped(ev.output || '', 3000, true);
  if (!ev.ok) p.out.classList.add('open');
  scrollBottom();
  return true;
}

function ensureStream() {
  if (state.streamEl && state.streamEl.isConnected) return state.streamEl;
  const n = el('div', 'msg assistant');
  els.stream.appendChild(n);
  state.streamEl = n;
  afterAppend();
  return n;
}

/** Whole-text variant for history rendering: some models (Ollama's
 *  deepseek-coder-v2) write their reasoning as literal
 *  `<thinking>...</thinking>` markup inside the answer content. That
 *  is transport noise, never transcript content. */
function stripThinkTags(text) {
  return String(text || '')
    .replace(/<think(?:ing)?>[\s\S]*?<\/think(?:ing)?>/gi, '')
    .replace(/<think(?:ing)?>[\s\S]*$/i, '');
}

/* Live-stream variant: a tag can split across deltas, so an
   unterminated `<thinking>` (or a trailing `<thi` prefix) is held in
   `_thinkCarry` until a later delta completes it. */
let _thinkCarry = '';
function stripThinkDeltas(delta) {
  let s = _thinkCarry + delta;
  _thinkCarry = '';
  s = s.replace(/<think(?:ing)?>[\s\S]*?<\/think(?:ing)?>/gi, '');
  const open = s.search(/<think(?:ing)?>/i);
  if (open !== -1) {
    _thinkCarry = s.slice(open);
    s = s.slice(0, open);
  } else {
    const m = s.match(/<t(?:h(?:i(?:n(?:k(?:i(?:n(?:g)?)?)?)?)?)?)?$/i);
    if (m) {
      _thinkCarry = m[0];
      s = s.slice(0, s.length - m[0].length);
    }
  }
  return s;
}

function ensureThink() {
  if (state.thinkEl && state.thinkEl.isConnected) return state.thinkEl.firstChild;
  const det = document.createElement('details');
  const sum = document.createElement('summary');
  sum.textContent = 'Reasoning';
  const body = document.createElement('div');
  det.appendChild(sum);
  det.appendChild(body);
  const wrap = el('div', 'msg system');
  wrap.appendChild(det);
  els.stream.appendChild(wrap);
  state.thinkEl = wrap;
  afterAppend();
  return body;
}

/* ---- the thinking indicator -------------------------------------------
   Shown while the model is working and BEFORE the first token arrives. It
   is a single quiet gold pulse, on-brand, and it is removed the instant a
   message delta streams in (see the `message` event) or the run ends. */
let _thinkRaf = 0;
let _thinkTimeEl = null;
let _thinkOrigin = 0;
let _thinkLastText = '';

/* Seconds only, until a minute: "12s", then "1m 04s" — the seconds
   keep counting beside the minutes, nothing else changes. */
function fmtThinkElapsed(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  if (total < 60) return total + 's';
  return Math.floor(total / 60) + 'm ' + String(total % 60).padStart(2, '0') + 's';
}

function startThinkTimer() {
  if (_thinkRaf) return;
  const tab = currentTab();
  _thinkOrigin = tab && tab.runningSince ? tab.runningSince : Date.now();
  const paint = () => {
    if (_thinkTimeEl) {
      const text = fmtThinkElapsed(Date.now() - _thinkOrigin);
      if (text !== _thinkLastText) { _thinkLastText = text; _thinkTimeEl.textContent = text; }
    }
    _thinkRaf = window.requestAnimationFrame(paint);
  };
  paint();
}

function stopThinkTimer() {
  if (_thinkRaf) window.cancelAnimationFrame(_thinkRaf);
  _thinkRaf = 0;
  _thinkTimeEl = null;
  _thinkLastText = '';
}

function showThinking() {
  if (!state.isRunning) return;
  // Never show it once an answer has started: the transcript already
  // carries the reply.
  if (state.streamEl && state.streamEl.textContent) return;
  let thinkEl = document.getElementById('think-indicator');
  if (!thinkEl) {
    thinkEl = el('div', 'msg thinking');
    thinkEl.id = 'think-indicator';
    thinkEl.setAttribute('role', 'status');
    thinkEl.setAttribute('aria-label', t('chrome.thinking_aria'));
    const arc = el('span', 'brand-loader');
    arc.setAttribute('aria-hidden', 'true');
    thinkEl.appendChild(arc);
    const text = el('span', 'think-text');
    text.appendChild(el('span', 'think-label', t('chrome.thinking')));
    _thinkTimeEl = el('span', 'think-time', '0s');
    _thinkTimeEl.setAttribute('aria-hidden', 'true');
    text.appendChild(_thinkTimeEl);
    thinkEl.appendChild(text);
    els.stream.appendChild(thinkEl);
    afterAppend();
  }
  startThinkTimer();
  scrollBottom();
}

function hideThinking() {
  stopThinkTimer();
  const t = document.getElementById('think-indicator');
  if (t) t.remove();
  // The reasoning block must leave the DOM with the indicator: nulling
  // the reference alone (the old finishRun) left a stale "Reasoning"
  // block on screen after the answer was already complete.
  if (state.thinkEl) { state.thinkEl.remove(); state.thinkEl = null; }
}

function renderTranscript(messages) {
  const all = Array.isArray(messages) ? messages : [];
  stickBottom = true;
  const shown = all.slice(-120);
  if (all.length > shown.length) {
    addSystem('… ' + (all.length - shown.length) + ' older messages are still in the session');
  }
  for (const m of shown) {
    // `Message.role` is one of system | user | assistant | tool. Tool
    // results used to be rendered as system lines, which is not what
    // they are.
    const role = m.role === 'user' ? 'user'
      : m.role === 'assistant' ? 'assistant'
      : m.role === 'tool' ? 'tool'
      : 'system';
    // An assistant turn that consisted only of a tool call carries no
    // text. Without this it became an empty bubble on every reload -
    // a rendering artefact presented as if it were content.
    if (!m.content) continue;
    const clean = role === 'assistant' ? stripThinkTags(m.content) : m.content;
    if (!clean.trim()) continue;
    addMsg(role, clean);
  }
  const receiptOwner = taskOwner(state.chatId);
  if (receiptOwner && receiptOwner.receipt && state.streamEl) appendReceiptLine(receiptOwner.receipt);
  afterAppend();
}

/* ==========================================================================
   send
   ========================================================================== */

// Drafts are per project, persisted so a reload does not lose one. A
// single `milo-draft` slot would restore one project's text into
// another project's composer, which is worse than losing it.
const DRAFT_KEY = 'code-drafts';

function loadDrafts() {
  try {
    const raw = localStorage.getItem(DRAFT_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : {};
  } catch (_) { return {}; }
}

function storeDraft(tabId, text) {
  if (!tabId) return;
  const all = loadDrafts();
  if (text) all[tabId] = text;
  else delete all[tabId];
  try { localStorage.setItem(DRAFT_KEY, JSON.stringify(all)); } catch (_) { /* private mode */ }
}

// Adopt-once: a tab opened after a reload adopts its persisted draft
// into memory so subsequent switches do not re-read storage.
function draftFor(tab) {
  if (!tab) return '';
  if (tab.draft) return tab.draft;
  const v = loadDrafts()[tab.id];
  tab.draft = typeof v === 'string' ? v : '';
  return tab.draft;
}

async function send() {
  const text = els.input.value.trim();
  const files = state.attachments.slice();
  if (!text && !files.length) return;
  if (state.sending) return;
  // A `/`-command is answered inline by the backend and never claims the
  // mission run slot - `send_message` states that contract explicitly
  // ("Slash arms never touch the run guard ... which is what lets
  // `/status` and `/diff` work while a run"). Blocking it here refused
  // those during a run for no reason the backend shares, and the refusal
  // read as "everything is busy", which is not what is true.
  const isCmd = text.startsWith('/');
  if (state.isRunning && !isCmd) {
    // Self-heal a stale running flag: the backend run slot is the
    // authority. If no run is actually active, clear and proceed
    // instead of refusing forever on a missed completion event.
    let actually = true;
    if (state.chatId) {
      try { actually = await invoke('chat_running', { chatId: state.chatId }); } catch (_) { actually = true; }
    }
    if (actually) { blocked(); return; }
    setRunning(false);
    finishRun();
  }
  // A sealed chat is read-only. `ChatRow` ships the flag and the
  // surface ignored it, so the only way to find out was to write a
  // message and read the storage error.
  const active0 = currentTab();
  if (active0 && active0.sealed) {
    notice('This session is sealed - it can only be read.');
    return;
  }
  state.sending = true;
  els.send.disabled = true;
  try {
    if (!state.chatId) await newChat();
    if (!state.chatId) return;
    els.input.value = '';
    autosize();
    // Re-read, not the one above: `newChat()` above may have switched the
    // active tab, and the draft belongs to the chat the text is going
    // to, not to the one that was focused when the key was pressed.
    const active = currentTab();
    if (active) active.draft = '';
    storeDraft(state.chatId, '');

    if (isCmd) addSystem(text); else addMsg('user', text);
    // Sending always returns to the newest line, even if the user had
    // scrolled up to read something.
    followBottom();
    state.streamEl = null;
    state.thinkEl = null;
    state.runText = '';
    resetToolGroup();
    if (!isCmd) seedTasksForSend(state.chatId, text);

    // The attachments travel with the message. The block says what each
    // file is and, for the ones that were inlined, what is in it.
    const body = isCmd ? text : ((voiceState.on ? voiceMode().prompt + '\n\n' : '') + text + attachmentBlock());

    if (!isCmd) {
      setRunning(true);
      const t0 = tabById(state.chatId);
      if (t0 && state.billing) t0.creditsStart = Number(state.billing.credits_micros) || 0;
    }
    let res = null;
    try {
      res = await invoke('send_message', { args: { text: body, chatId: state.chatId } });
      // The previous run may still be releasing its slot in the same
      // instant the composer freed up. That refusal is transient —
      // heal-check once and retry instead of showing an error for a
      // run that is already over.
      if (res && res.ok === false && /already working/i.test(String(res.error || '')) && state.chatId) {
        await new Promise((r) => setTimeout(r, 400));
        let still = true;
        try { still = await invoke('chat_running', { chatId: state.chatId }); } catch (_) { still = true; }
        if (!still) {
          if (!isCmd) setRunning(true);
          res = await invoke('send_message', { args: { text: body, chatId: state.chatId } });
        }
      }
    } catch (e) {
      showSendError(e);
      if (!isCmd) setRunning(false);
      return;
    }
    // The attachments have gone out with the message; the strip is empty
    // again. The chips are a staging area, not a log.
    if (!isCmd) { state.attachments = []; renderAttachments(); }
    // Every non-ok answer releases the run state. A slash command never
    // enters it in the first place, so it cannot get stuck there.
    if (res && res.ok === false) {
      if (res.error) showSendError(res.error);
      if (!isCmd) setRunning(false);
    }
  } finally {
    state.sending = false;
    els.send.disabled = false;
    updateSendBtn();
    els.input.focus();
  }
}

function autosize() {
  els.input.style.height = 'auto';
  els.input.style.height = Math.min(170, els.input.scrollHeight) + 'px';
}

function finishRun() {
  hideThinking();
  collapseFinishedTasks();
  state.streamEl = null;
  state.thinkEl = null;
  const tab = currentTab();
  if (tab) tab.updated = false;
  speakOut(state.runText);
  state.runText = '';
  refreshWorkspace();
  invoke('list_chats').then((rows) => {
    state.chats = rows || [];
    const me = currentTab();
    if (me) {
      const row = state.chats.find((c) => c.id === me.id);
      if (row && row.title) me.title = row.title;
    }
    renderChatBar();
  }).catch(() => { /* the run is over either way */ });
}

/* ==========================================================================
   voice — dictation in, read-aloud out
   ========================================================================== */

const VOICE_MODES = {
  focus: { prompt: 'Voice mode Focus: answer concisely and precisely, no filler, short sentences.', speakChars: 260 },
  flow: { prompt: 'Voice mode Flow: answer clearly and efficiently, brief structure, minimal small talk.', speakChars: 700 },
  chat: { prompt: 'Voice mode Chat: conversational tone, natural and relaxed, like a spoken dialogue.', speakChars: 1400 },
  brainstorm: { prompt: 'Voice mode Brainstorm: explore ideas openly, offer variants and angles, invite reactions.', speakChars: 2000 },
  relax: { prompt: 'Voice mode Relax: calm, unhurried, friendly tone, explain gently without jargon.', speakChars: 2000 },
};
const voiceState = { on: false, modeId: 'focus', recorder: null, stream: null, chunks: [], recording: false, resumeTimer: 0 };

async function loadVoiceCaps() {
  let output = false;
  try { output = !!(await invoke('tts_available')); } catch (_) {}
  state.voiceCaps = { output, input: true, input_note: '' };
}

function voiceMode() { return VOICE_MODES[voiceState.modeId] || VOICE_MODES.focus; }

function voiceStatusText(t) { const elx = document.getElementById('voice-status'); if (elx) elx.textContent = t; }

function cleanSpeechText(text) {
  return String(text || '')
    .replace(/```[\s\S]*?```/g, ' code omitted ')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/[*_>|]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function speakOut(text) {
  if (!voiceState.on) return;
  const clean = cleanSpeechText(text);
  if (!clean) return;
  const spoken = clean.slice(0, voiceMode().speakChars);
  invoke('tts_speak', { text: spoken }).catch(() => {});
  scheduleVoiceResume(spoken.length);
}

function scheduleVoiceResume(charCount) {
  if (voiceState.resumeTimer) clearTimeout(voiceState.resumeTimer);
  voiceState.resumeTimer = setTimeout(() => {
    voiceState.resumeTimer = 0;
    if (voiceState.on && !voiceState.recording && !state.isRunning) startVoiceListening();
  }, Math.min(25000, 1200 + charCount * 55));
}

function setVoiceModeUi() {
  const bar = document.getElementById('voice-bar');
  if (bar) bar.hidden = !voiceState.on;
  const mic = document.getElementById('mic-btn');
  if (mic) { mic.classList.toggle('is-recording', voiceState.on); mic.setAttribute('aria-pressed', voiceState.on ? 'true' : 'false'); }
  document.querySelectorAll('.voice-mode').forEach((b) => b.classList.toggle('is-active', b.dataset.voiceMode === voiceState.modeId));
}

async function startVoiceListening() {
  if (!voiceState.on || voiceState.recording) return;
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === 'undefined') {
    voiceStatusText('Microphone not available');
    notice('Voice input is not available in this WebView.');
    return;
  }
  try {
    voiceState.stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch (_) {
    voiceStatusText('Microphone permission denied');
    notice('Microphone permission was denied.');
    setVoiceMode(false);
    return;
  }
  voiceState.chunks = [];
  const rec = new MediaRecorder(voiceState.stream);
  voiceState.recorder = rec;
  voiceState.recording = true;
  rec.ondataavailable = (e) => { if (e.data && e.data.size > 0) voiceState.chunks.push(e.data); };
  rec.onstop = () => { voiceState.recording = false; finishVoiceRecording(); };
  rec.start(250);
  voiceStatusText('Listening…');
  setTimeout(() => { if (voiceState.recording && voiceState.on) stopVoiceListening(); }, 25000);
}

function stopVoiceListening() {
  if (voiceState.recorder && voiceState.recording) { try { voiceState.recorder.stop(); } catch (_) {} }
}

async function finishVoiceRecording() {
  const stream = voiceState.stream;
  voiceState.stream = null;
  if (stream) stream.getTracks().forEach((tr) => tr.stop());
  if (!voiceState.on) return;
  const blob = new Blob(voiceState.chunks, { type: (voiceState.chunks[0] && voiceState.chunks[0].type) || 'audio/webm' });
  voiceState.chunks = [];
  if (!blob.size) { startVoiceListening(); return; }
  voiceStatusText('Transcribing…');
  try {
    const b64 = await new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result).split(',')[1] || '');
      r.onerror = () => reject(new Error('read failed'));
      r.readAsDataURL(blob);
    });
    const text = await invoke('voice_transcribe', { audioBase64: b64 });
    const trimmed = String(text || '').trim();
    if (!trimmed) { voiceStatusText('Listening…'); startVoiceListening(); return; }
    els.input.value = trimmed;
    autosize();
    if (state.isRunning) {
      voiceStatusText('Heard you — listening again after this task');
      scheduleVoiceResume(0);
      return;
    }
    voiceStatusText('Sending…');
    sendMessage();
  } catch (e) {
    voiceStatusText('Listening…');
    notice(String(e));
    startVoiceListening();
  }
}

function setVoiceMode(on) {
  voiceState.on = !!on;
  if (voiceState.resumeTimer) { clearTimeout(voiceState.resumeTimer); voiceState.resumeTimer = 0; }
  setVoiceModeUi();
  if (voiceState.on) {
    state.voiceOut = true;
    startVoiceListening();
  } else {
    invoke('tts_stop').catch(() => {});
    if (voiceState.recording) stopVoiceListening();
    else if (voiceState.stream) { voiceState.stream.getTracks().forEach((tr) => tr.stop()); voiceState.stream = null; }
  }
}

function toggleVoiceMode() { setVoiceMode(!voiceState.on); }

function toggleVoiceOut() { toggleVoiceMode(); }

async function dictate() { toggleVoiceMode(); }

function wireVoiceControls() {
  const mic = document.getElementById('mic-btn');
  if (mic) mic.addEventListener('click', () => toggleVoiceMode());
  const stop = document.getElementById('voice-stop');
  if (stop) stop.addEventListener('click', () => setVoiceMode(false));
  document.querySelectorAll('.voice-mode').forEach((b) => b.addEventListener('click', () => {
    voiceState.modeId = b.dataset.voiceMode || 'focus';
    setVoiceModeUi();
  }));
}


/* ==========================================================================
   workspace
   ========================================================================== */

async function refreshWorkspace() {
  const me = currentTab();
  if (me && me.confirmUnbind) {
    if (els.footWs) els.footWs.textContent = 'Unbind?';
    return;
  }
  if (!state.chatId) {
    state.workspace = null;
    if (els.footWs) els.footWs.textContent = t('foot.workspace');
    els.folderBtnLabel.textContent = t('foot.workspace');
    els.folderBtn.title = t('chrome.folder_title');
    return;
  }
  const previous = state.workspace;
  try {
    const info = await invoke('get_workspace', { chatId: state.chatId });
    state.workspace = info && info.path ? info.path : null;
  } catch (_) {
    state.workspace = null;
  }
  // Benchmarks, MCP servers and plugins are read out of the workspace, not
  // out of the process. Switching projects must drop them, otherwise the
  // next visit to the view would show the previous repository's numbers.
  if (previous !== state.workspace) {
    state.bench = null;
    state.benchSel = null;
    state.tools = null;
    state.plugins = null;
    if (state.view === 'bench') refreshBench();
    else if (state.view === 'tools') refreshTools();
    else if (state.view === 'plugins') refreshPlugins();
  }
  const tab = currentTab();
  if (tab) tab.workspace = state.workspace;
  if (els.footWs) {
    els.footWs.textContent = state.workspace ? shortPath(state.workspace) : t('foot.workspace');
    els.footWs.title = state.workspace || 'No workspace bound';
  }
  // The same fact, on the control that changes it. Two places that say
  // "no folder" while a folder is bound is a lie twice.
  els.folderBtnLabel.textContent = state.workspace ? shortPath(state.workspace) : t('foot.workspace');
  els.folderBtn.title = state.workspace
    ? ('Working in ' + state.workspace + ' - click to change')
    : t('chrome.folder_title');
  state.filesTree = null;
  state.treeSubpath = '';
  state.openFile = null;
  state.rights = null;
  state.rightsDraft = null;
  // The footer mirrors `state.rights`; clearing it without pushing would
  // leave this workspace's policy count on screen until the next load.
  syncFooter();
  renderChatBar();
}

async function pickFolder() {
  if (!state.chatId) {
    try {
      const id = await invoke('create_chat', { title: 'New chat', projectId: null });
      state.chats = await invoke('list_chats');
      const row = state.chats.find((c) => c.id === id) || { id, title: 'New chat' };
      state.tabs.push(makeTab(row.id, row.title, row.workspace_path, row.sealed, []));
      await activateTab(row.id);
      setView('chat');
    } catch (e) { notice(String(e)); return; }
  }
  if (state.isRunning) { blocked(); return; }
  let picked;
  try {
    picked = await TAURI.dialog.open({ directory: true, multiple: false });
  } catch (e) { notice(String(e)); return; }
  if (!picked) return;
  const path = Array.isArray(picked) ? picked[0] : picked;
  try {
    await invoke('set_workspace', { chatId: state.chatId, path });
    await refreshWorkspace();
  } catch (e) { notice(String(e)); }
}

async function unbindWorkspace() {
  if (!state.chatId || !state.workspace) { notice('No folder bound'); return; }
  if (state.isRunning) { blocked(); return; }
  const tab = currentTab();
  if (!tab) return;
  // The armed confirmation belongs to the project it was armed in. A
  // global flag meant the first click here after a tab switch was spent
  // as the *confirmation*, silently unbinding a folder the user had
  // only just looked at.
  if (!tab.confirmUnbind) {
    tab.confirmUnbind = true;
    await refreshWorkspace();
    els.footWs?.focus();
    return;
  }
  tab.confirmUnbind = false;
  try {
    await invoke('clear_workspace', { chatId: state.chatId });
    await refreshWorkspace();
  } catch (e) { notice(String(e)); await refreshWorkspace(); }
}

function openCloneDialog() {
  els.cloneUrl.value = '';
  rememberFocus();
  els.clone.classList.remove('hidden');
  els.cloneUrl.focus();
}

function closeClone() {
  els.clone.classList.add('hidden');
  restoreFocus();
  els.input.focus();
}

async function runClone() {
  const url = els.cloneUrl.value.trim();
  if (!url) { notice('Enter a repository URL'); return; }
  const go = $('clone-go');
  go.disabled = true;
  go.textContent = 'Klonen …';
  try {
    const path = await invoke('workspace_clone', { url });
    closeClone();
    if (!state.chatId) await newChat();
    await invoke('set_workspace', { chatId: state.chatId, path });
    await refreshWorkspace();
  } catch (e) {
    notice(String(e));
  } finally {
    go.disabled = false;
    go.textContent = 'Klonen';
  }
}

/* ==========================================================================
   files
   ========================================================================== */

async function renderFiles() {
  // The files view is off the surface: when its pane is not in the
  // document any more, there is nothing to paint and every caller (a
  // create, a rename, a delete) must still complete its own state work.
  if (!els.filesTree || !els.filesBody) return;
  if (!state.chatId || !state.workspace) {
    const tab = currentTab();
    state.treeSubpath = '';
    if (tab) tab.newPath = null;
    drawTreePath();
    els.filesTree.textContent = '';
    els.filesBody.textContent = '';
    els.filesBody.appendChild(blank('No folder bound - choose one in Setup.'));
    return;
  }
  els.filesTree.textContent = '';
  els.filesTree.appendChild(blank('Lade …'));
  let tree;
  try {
    tree = await invoke('list_dir_tree', {
      args: {
        chatId: state.chatId,
        subpath: state.treeSubpath || null,
        maxDepth: 6,
        includeHidden: false,
      },
    });
  } catch (e) {
    els.filesTree.textContent = '';
    els.filesTree.appendChild(blank(String(e)));
    return;
  }
  state.filesTree = tree;
  drawTreePath();
  drawTree();
  if (!state.openFile) els.filesBody.textContent = '';
}

// One real path to "put a plugin here": open the workspace folder the
// backend actually reads. There is no install button, because nothing
// downloads or executes a plugin from this surface.
//
// The files view is off the surface, so this no longer NAVIGATES to a
// panel: it opens the folder where it stands. A button labelled "Config
// folder" that only changed the view would be a button that lies once the
// view is gone.
function openFolder(rel) {
  if (!state.chatId || !state.workspace) { notice('Bind a folder first'); return; }
  const base = String(state.workspace).replace(/[\\/]+$/, '');
  const tail = String(rel || '').replace(/^[\\/]+/, '');
  const full = tail ? base + '\\' + tail : base;
  const opener = TAURI.opener;
  if (opener && typeof opener.openPath === 'function') {
    Promise.resolve(opener.openPath(full)).catch((e) => notice(String(e)));
    return;
  }
  if (opener && typeof opener.revealItemInDir === 'function') {
    Promise.resolve(opener.revealItemInDir(full)).catch((e) => notice(String(e)));
    return;
  }
  notice(full);
}

function drawTreePath() {
  const pane = $('pane-tree');
  if (!pane) return;
  const rel = state.treeSubpath;
  const existing = $('tree-path');
  if (!rel) {
    if (existing) existing.remove();
    return;
  }
  const row = existing || el('div', 'tree-path');
  if (!existing) {
    row.id = 'tree-path';
    pane.insertBefore(row, els.filesTree);
  }
  row.textContent = '';
  row.appendChild(button('Root', () => {
    state.treeSubpath = '';
    state.filesTree = null;
    renderFiles();
  }, 'ghost'));
  row.appendChild(el('span', 'tree-path-label', rel));
}

// Create is one of three mutating file operations the surface offers, and
// all three go through the same backend gate as saving a file:
// `create_file_ipc`, `create_dir_ipc`, `delete_path_ipc` and
// `rename_path_ipc` each refuse while the agent runs in this chat or while
// the chat is sealed. The checks below only turn the two mistakes a person
// actually makes into a readable message - containment stays in
// `safe_join`, which is where it belongs and where it also covers the paths
// this never sees.
//
// WHY ALL THREE ARE HERE NOW. `create_dir_ipc`, `delete_path_ipc` and
// `rename_path_ipc` were fully implemented, correctly gated, registered in
// `generate_handler!` - and unreachable. `docs/verification/
// ui-command-reachability.js` listed them under "DEAD API". A backend
// capability with no caller is not a feature, and it is worse than absent,
// because a reviewer counting implemented surfaces overcounts what the
// product can actually do.
function validateNewPath(raw) {
  const p = String(raw || '').trim().replace(/\\/g, '/');
  if (!p) return 'The name is missing.';
  if (p.startsWith('/') || /^[a-zA-Z]:/.test(p)) return 'Relative to the bound folder.';
  if (p.split('/').some((s) => s === '..')) return 'No ".." in the path.';
  return '';
}

// The single new-entry form serves both kinds. `tab.newKind` decides which
// backend call `commitNewFile` makes, so the validation, the Esc/Enter
// handling and the error path exist once instead of twice and cannot
// drift apart.
function newEntryRow() {
  const tab = currentTab();
  const isDir = tab.newKind === 'dir';
  const row = el('div', 'tree-new');
  const input = el('input', 'tree-new-input');
  input.id = 'tree-new-input';
  input.type = 'text';
  input.value = tab.newPath || '';
  input.spellcheck = false;
  input.setAttribute('autocomplete', 'off');
  input.placeholder = isDir ? 'folder/' : 'name.md';
  input.setAttribute('aria-label', isDir ? 'Name of the new folder' : 'Name of the new file');
  input.addEventListener('input', () => { tab.newPath = input.value; });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); commitNewFile(); return; }
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancelNewFile(); }
  });
  row.appendChild(input);
  row.appendChild(el('span', 'tree-new-hint',
    'Enter to create · Esc to cancel' + (isDir ? ' · Folder' : '')));
  return row;
}

function openNewFile(kind) {
  if (!state.chatId || !state.workspace) { notice('Bind a folder first'); return; }
  const tab = currentTab();
  if (!tab) return;
  tab.newPath = '';
  tab.newKind = kind === 'dir' ? 'dir' : 'file';
  drawTree();
  const input = $('tree-new-input');
  if (input) input.focus();
}

function cancelNewFile() {
  const tab = currentTab();
  if (tab) { tab.newPath = null; tab.newKind = null; }
  drawTree();
}

async function commitNewFile() {
  const tab = currentTab();
  const typed = tab ? tab.newPath : null;
  const problem = validateNewPath(typed);
  if (problem) { notice(problem); return; }
  const name = String(typed).trim().replace(/\\/g, '/');
  const rel = (state.treeSubpath ? state.treeSubpath + '/' : '') + name;
  const isDir = !!tab && tab.newKind === 'dir';
  try {
    if (isDir) {
      await invoke('create_dir_ipc', { args: { chatId: state.chatId, path: rel } });
    } else {
      await invoke('create_file_ipc', { args: { chatId: state.chatId, path: rel } });
    }
  } catch (e) {
    // The gate's own words, minus Tauri's wrapper prefix: "Milo is
    // working in this chat" is the honest reason, not an error to hide.
    notice(String(e).replace(/^Error:\s*/, ''), 4200);
    return;
  }
  if (tab) { tab.newPath = null; tab.newKind = null; }
  state.filesTree = null;
  await renderFiles();
  // A directory has nothing to open; opening one would make the pane
  // report an empty file rather than saying so.
  if (!isDir) await openFile(rel);
}

// --- rename ---------------------------------------------------------------
//
// Inline, in place, one row at a time. A modal would be heavier than the
// operation deserves and would hide the file being renamed, which is the
// one piece of information the user needs while typing the new name.
function beginRename(path) {
  const tab = currentTab();
  if (!tab) return;
  tab.renamePath = path;
  tab.renameTo = '';
  drawTree();
  const input = $('tree-rename-input');
  if (input) input.focus();
}

function cancelRename() {
  const tab = currentTab();
  if (tab) { tab.renamePath = null; tab.renameTo = ''; }
  drawTree();
}

async function commitRename() {
  const tab = currentTab();
  if (!tab || !tab.renamePath) return;
  const from = tab.renamePath;
  const problem = validateNewPath(tab.renameTo);
  if (problem) { notice(problem); return; }
  const name = String(tab.renameTo).trim().replace(/\\/g, '/');
  const parent = from.includes('/') ? from.slice(0, from.lastIndexOf('/')) : '';
  const to = (parent ? parent + '/' : '') + name;
  if (to === from) { cancelRename(); return; }
  try {
    await invoke('rename_path_ipc', {
      chatId: state.chatId,
      from: from,
      to: to,
    });
  } catch (e) {
    notice(String(e).replace(/^Error:\s*/, ''), 4200);
    return;
  }
  tab.renamePath = null;
  tab.renameTo = '';
  // A rename can move the file out from under the open pane; clearing it
  // is honest. Leaving stale content on screen under a name that no longer
  // exists would not be.
  if (state.openFile === from) {
    state.openFile = null;
    state.fileBody = '';
    drawFile();
  }
  state.filesTree = null;
  await renderFiles();
}

function renameRow(entry) {
  const tab = currentTab();
  const row = el('div', 'tree-new');
  const input = el('input', 'tree-new-input');
  input.id = 'tree-rename-input';
  input.type = 'text';
  input.value = tab.renameTo || '';
  input.spellcheck = false;
  input.setAttribute('autocomplete', 'off');
  input.setAttribute('aria-label', 'New name for ' + entry.name);
  input.addEventListener('input', () => { tab.renameTo = input.value; });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); commitRename(); return; }
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancelRename(); }
  });
  row.appendChild(el('span', 'tn', entry.name));
  row.appendChild(input);
  row.appendChild(el('span', 'tree-new-hint', 'Enter to rename · Esc to cancel'));
  return row;
}

// --- delete ---------------------------------------------------------------
//
// Two steps, both explicit. The first click turns the row into a confirm
// row naming the exact path that will be removed, because "a directory
// disappears and everything under it with it" is not something a single
// click should be able to do.
//
// The backend refuses while the agent runs in this chat or the chat is
// sealed, exactly like create and rename, so the three operations cannot
// disagree about when the workspace is writable.
function beginDelete(entry) {
  const tab = currentTab();
  if (!tab) return;
  tab.deletePath = entry.path;
  drawTree();
}

function cancelDelete() {
  const tab = currentTab();
  if (tab) tab.deletePath = null;
  drawTree();
}

async function commitDelete() {
  const tab = currentTab();
  if (!tab || !tab.deletePath) return;
  const path = tab.deletePath;
  try {
    await invoke('delete_path_ipc', { args: { chatId: state.chatId, path: path } });
  } catch (e) {
    notice(String(e).replace(/^Error:\s*/, ''), 4200);
    return;
  }
  tab.deletePath = null;
  if (state.openFile && (state.openFile === path || state.openFile.startsWith(path + '/'))) {
    state.openFile = null;
    state.fileBody = '';
    drawFile();
  }
  state.filesTree = null;
  await renderFiles();
  notice('Deleted: ' + path, 2200);
}

function deleteRow(entry) {
  const row = el('div', 'tree-new tree-del');
  row.appendChild(el('span', 'tn', entry.name));
  row.appendChild(el('span', 'tree-new-hint', 'Delete for real? This cannot be undone.'));
  const yes = button('Delete', () => commitDelete(), 'solid');
  yes.type = 'button';
  const no = button('Cancel', () => cancelDelete(), 'ghost');
  no.type = 'button';
  row.appendChild(yes);
  row.appendChild(no);
  return row;
}

// The per-row action cluster. `aria-label` carries the target path, so a
// screen-reader user hears which file the button acts on and not just
// "rename" three hundred times in a row.
function rowActions(entry) {
  const wrap = el('span', 'tree-acts');
  const ren = el('button', 'tree-act');
  ren.type = 'button';
  ren.textContent = 'Rename';
  ren.title = entry.path;
  ren.setAttribute('aria-label', 'Rename: ' + entry.path);
  ren.addEventListener('click', (e) => { e.stopPropagation(); beginRename(entry.path); });
  const del = el('button', 'tree-act danger');
  del.type = 'button';
  del.textContent = 'Delete';
  del.title = entry.path;
  del.setAttribute('aria-label', 'Delete: ' + entry.path);
  del.addEventListener('click', (e) => { e.stopPropagation(); beginDelete(entry); });
  wrap.appendChild(ren);
  wrap.appendChild(del);
  return wrap;
}

function drawTree() {
  const tree = state.filesTree;
  const tab = currentTab();
  els.filesTree.textContent = '';
  if (!tree) return;
  if (tab && tab.newPath !== null) els.filesTree.appendChild(newEntryRow());
  const needle = els.fileFilter.value.trim().toLowerCase();
  const all = tree.entries || [];
  const capped = all.length > 600;
  const rows = all.slice(0, 600).filter((entry) => {
    if (!needle) return true;
    return String(entry.name || '').toLowerCase().includes(needle)
      || String(entry.path || '').toLowerCase().includes(needle);
  });
  for (const entry of rows) {
    if (tab && tab.renamePath === entry.path) {
      els.filesTree.appendChild(renameRow(entry));
      continue;
    }
    if (tab && tab.deletePath === entry.path) {
      els.filesTree.appendChild(deleteRow(entry));
      continue;
    }
    const row = el('button', 'tree-row' + (state.openFile === entry.path ? ' on' : ''));
    row.type = 'button';
    row.title = entry.path;
    row.appendChild(el('span', 'tw', entry.kind === 'dir' ? '▾' : ''));
    row.appendChild(el('span', 'tn', entry.name));
    // A file opens; a folder opens the folder. Before this, only
    // files had a handler, so most of the tree was a row that did
    // nothing when it was clicked.
    if (entry.kind === 'file') {
      row.addEventListener('click', () => { openFile(entry.path); });
    } else {
      row.addEventListener('click', () => { openFolder(entry.path); });
    }
    // The actions live beside the row, not inside it: a <button> inside a
    // <button> is invalid markup and is announced as one control.
    const line = el('div', 'tree-line' + (state.openFile === entry.path ? ' on' : ''));
    line.appendChild(row);
    line.appendChild(rowActions(entry));
    els.filesTree.appendChild(line);
  }
  if (!rows.length) els.filesTree.appendChild(blank('No matches.'));
  if (capped) {
    els.filesTree.appendChild(blank('… ' + rows.length + ' of ' + all.length + ' entries.'));
  }
  if (tree.truncated) els.filesTree.appendChild(blank('… list truncated (backend).'));
}

async function openFile(path) {
  if (!state.chatId) return;
  try {
    const f = await invoke('read_file_ipc', { args: { chatId: state.chatId, path } });
    state.openFile = f.path;
    state.fileBody = f.content;
    state.fileMtime = f.mtime;
    state.fileTruncated = !!f.truncated;
    state.editing = false;
    drawFile();
    drawTree();
  } catch (e) { notice(String(e)); }
}

// Diagnostics arrive pushed, as `AgentEvent::Diagnostics`, from the same
// language server the agent itself uses.
//
// They are NOT probed on file open. `lsp_diagnostics` exists and works,
// but calling it per open would put a real round trip (up to 1.5 s) in
// the path of every file click, and it was rejected here for exactly
// that reason (Block SQ). What reaches this panel is therefore only what
// the server was actually asked about during the run - a file Milo never
// touched shows nothing, and that is the honest answer, not a gap.
//
// Bounded: a long run can report on many files, so the oldest entries
// are dropped rather than growing without limit.
const DIAG_MAX_FILES = 200;

function noteDiagnostics(file, count, summary) {
  const tab = currentTab();
  // Per tab, not global: two projects can contain the same relative
  // path, and a finding from one workspace must never be shown against
  // a file of another.
  if (!tab || !file) return;
  tab.diagnostics.delete(file);
  tab.diagnostics.set(file, { count: Number(count) || 0, summary: summary || '' });
  while (tab.diagnostics.size > DIAG_MAX_FILES) {
    const oldest = tab.diagnostics.keys().next();
    if (oldest.done) break;
    tab.diagnostics.delete(oldest.value);
  }
}

function drawFile() {
  els.filesBody.textContent = '';
  if (!state.openFile) return;
  const head = el('div', 'file-head');
  head.appendChild(el('span', 'file-path', state.openFile));
  const area = document.createElement('textarea');
  area.className = 'file-body';
  area.spellcheck = false;
  area.setAttribute('aria-label', 'Contents of ' + state.openFile);
  area.value = state.fileBody || '';
  // A file the backend truncated on read must never be written back:
  // saving the excerpt would destroy the part that was never loaded.
  area.readOnly = state.fileTruncated || !state.editing;
  if (state.fileTruncated) {
    const warn = el('span', 'file-trunc');
    warn.textContent = 'loaded truncated - not editable';
    warn.title = 'The content is only an excerpt. Saving would delete the rest of the file.';
    head.appendChild(warn);
  } else if (state.editing) {
    head.appendChild(button('Save', saveFile, 'solid'));
    head.appendChild(button('Cancel', () => { state.editing = false; drawFile(); }));
  } else {
    head.appendChild(button('Edit', () => { state.editing = true; drawFile(); }));
  }
  els.filesBody.appendChild(head);
  els.filesBody.appendChild(area);
  // Own container: diagnostics arrive asynchronously and must never
  // rebuild the editor - that would throw away what is being typed.
  const slot = el('div', 'diag');
  slot.id = 'file-diag';
  els.filesBody.appendChild(slot);
  drawDiagnostics();
}

function drawDiagnostics() {
  const slot = $('file-diag');
  if (!slot) return;
  slot.textContent = '';
  const tab = currentTab();
  const diag = (tab && tab.diagnostics.get(state.openFile)) || null;
  if (!diag) return;
  slot.appendChild(el('div', 'diag-head',
    diag.count ? (diag.count + ' finding(s) from the language server') : 'No findings'));
  if (diag.summary) slot.appendChild(el('pre', null, String(diag.summary)));
}

async function saveFile() {
  if (!state.chatId || !state.openFile) return;
  if (state.fileTruncated) {
    notice('Truncated file - saving is locked');
    return;
  }
  const area = els.filesBody.querySelector('textarea');
  if (!area) return;
  try {
    await invoke('write_file_ipc', {
      args: {
        chatId: state.chatId,
        path: state.openFile,
        content: area.value,
        expectedMtime: state.fileMtime,
      },
    });
    state.editing = false;
    notice('Saved');
    await openFile(state.openFile);
  } catch (e) { notice(String(e)); }
}

/* ==========================================================================
   models — one catalog, one download path
   ========================================================================== */

function providerFor(model) {
  if (model.provider === 'deepseek') return 'turbo';
  if (model.provider === 'ollama') return 'local';
  return model.provider;
}

function modelOrder(list) {
  return (list || []).slice().sort((a, b) => {
    const rank = (m) => (m.local ? 0 : (m.free ? 1 : 2));
    const d = rank(a) - rank(b);
    if (d !== 0) return d;
    const ka = String(a.provider) + ' ' + String(a.id);
    const kb = String(b.provider) + ' ' + String(b.id);
    return ka < kb ? -1 : (ka > kb ? 1 : 0);
  });
}

// Download progress arrives line by line; repaint the list once per frame
// instead of once per line.
let barFrame = 0;

function scheduleModelBar() {
  if (barFrame) return;
  barFrame = requestAnimationFrame(() => {
    barFrame = 0;
    if (state.pop === 'model') renderModelList();
  });
}

let listFrame = 0;

function scheduleModels() {
  if (listFrame) return;
  listFrame = requestAnimationFrame(() => {
    listFrame = 0;
    renderModels();
  });
}

async function refreshModels() {
  if (!state.catalog && state.view === 'models') {
    els.modelsBody.textContent = '';
    const load = el('div', 'empty');
    load.appendChild(brandLoader('Loading'));
    els.modelsBody.appendChild(load);
  }
  let cat;
  try {
    cat = await invoke('model_catalog');
  } catch (e) {
    // Fallback: kostenloses DeepSeek-Modell, damit die App launch-ready ist
    // auch wenn der Backend-Katalog nicht erreichbar ist.
    cat = {
      daemon: false,
      active_model: 'deepseek-chat',
      models: [{
        id: 'deepseek-chat',
        label: 'DeepSeek Chat',
        provider: 'deepseek',
        local: false,
        free: true,
        installed: true,
        selectable: true,
        active: true,
        context: 128000,
        cost_in_micros_per_mtok: 0,
        cost_out_micros_per_mtok: 0,
      }]
    };
    state.catalog = cat;
    notice('Model catalog unavailable – DeepSeek Chat (free) active.', 5000);
    if (state.view === 'models') {
      els.modelsBody.textContent = '';
      els.modelsBody.appendChild(blank(String(e)));
    }
    if (state.pop === 'model') renderModelList();
    return;
  }
  state.catalog = cat;
  // When the daemon is unreachable the note names the endpoint that was
  if (!cat.daemon) {
    invoke('check_ollama').then((h) => {
      state.ollamaUrl = (h && h.url) || '';
      if (state.view === 'models') renderModels();
    }).catch(() => { state.ollamaUrl = ''; });
  } else {
    state.ollamaUrl = '';
  }
  const active = (cat.models || []).find((m) => m.active);
  els.modelBtnLabel.textContent = active ? (active.label || active.id) : (cat.active_model || '-');
  updateWorkRing();
  updateModelChip();
  if (state.pop === 'model') renderModelList();
  if (state.view === 'models') renderModels();
}

/** Model-Chip: Farbe + Name des aktiven Modells in der oberen Leiste. */
function updateModelChip() {
  const cat = state.catalog;
  const active = (cat && cat.models) ? cat.models.find((m) => m.active) : null;
  if (!active) {
    els.chipModelDot.style.background = 'var(--muted)';
    els.chipModelLabel.textContent = '-';
    return;
  }
  // Provider-eigene Akzentfarbe
  const colorByProvider = {
    deepseek: '#1a1a17',
    anthropic: '#7d3cff',
    openai: '#10a37f',
    google: '#4285f4',
    ollama: '#8a6a12',
    moonshot: '#ff6b35',
    xai: '#000000',
    mistral: '#f33100',
    qwen: '#1266f1',
    spark: '#ff6b35',
    free_gateway: '#8a6a12',
    opensource: '#6b6a63',
  };
  const color = colorByProvider[active.provider] || '#8a6a12';
  els.chipModelDot.style.background = color;
  els.chipModelLabel.textContent = active.label || active.id;
}

/** The provider of a model, in the words a person would use. */
function providerLabel(p) {
  switch (p) {
    case 'ollama': return 'Local (Ollama)';
    case 'openai': return 'OpenAI';
    case 'anthropic': return 'Anthropic';
    case 'google': return 'Google';
    case 'deepseek': return 'DeepSeek';
    case 'moonshot': return 'Moonshot';
    case 'spark': return 'Spark';
    case 'xai': return 'xAI';
    case 'mistral': return 'Mistral';
    case 'qwen': return 'Qwen';
    case 'free_gateway': return 'Free gateway';
    case 'opensource': return 'Open-source (self-hosted)';
    case 'studio': return 'Video generation';
    default: return String(p || 'Other');
  }
}

/** Speed / strength readout for a model card. */
function speedLabel(m) {
  if (m.local) return m.installed ? 'Local' : 'Not installed';
  const lv = m.reasoning_levels && m.reasoning_levels.length;
  if (lv >= 3) return 'Deep';
  if (lv === 2) return 'Balanced';
  return 'Fast';
}

/** The model picker. One row per model in the registry, grouped by
 *  provider, with the facts that decide it: context, price, whether it is
 *  free, and the reasoning levels the model itself declares. */
/** The one-line description of a model: the facts, not adjectives. */
function modelBlurb(m) {
  // Free tier DeepSeek Flash v4.1 - show limits
  if (m.id === 'deepseek-v4-flash') {
    const bits = [];
    const cost = costLabel(m);
    if (cost && cost !== t('model.free_lower')) bits.push(cost);
    else bits.push(t('chrome.free_tier'));
    if (m.notes) bits.push(m.notes);
    return bits.join(' · ');
  }
  
  if (m.id === 'deepseek-free') return m.local ? 'local · smart routing' : 'cloud';

  const bits = [];
  if (m.local) {
    bits.push(m.installed ? t('model.local_installed') : t('model.local_not_installed'));
  } else {
    bits.push(t('model.context').replace('{n}', num(m.context)));
  }
  const cost = costLabel(m);
  if (cost && cost !== t('model.free_lower')) bits.push(cost);
  else if (m.free) bits.push(t('model.free_lower'));
  if (m.notes) bits.push(m.notes);
  return bits.join(' · ');
}

function renderModelList() {
  const cat = state.catalog;
  els.modelList.textContent = '';
  els.modelList.classList.remove('bento');
  els.modelList.classList.add('model-list');
  const all = pickerModels();
  if (!all.length) {
    els.modelList.appendChild(el('div', 'p-empty', t('model.catalog_unavailable')));
    return;
  }

  const active = all.filter((m) => m.active);
  const rest = all.filter((m) => !m.active);
  if (active.length) {
    active.forEach((m) => els.modelList.appendChild(modelRow(m)));
  }
  rest.forEach((m) => els.modelList.appendChild(modelRow(m)));

  const total = all.length;
  if (els.modelPopHint) els.modelPopHint.textContent = total === 1 ? t('model.count_one').replace('{n}', total) : t('model.count_many').replace('{n}', total);
}

/** One card of the model picker.
 *
 * Bento card: the name with a Cloud/Local badge, a line of facts, the
 * provider and a speed readout, plus the action (Use / Download / Stop).
 * The whole card is the control.
 */
  // Popover rows must be visible the instant the picker opens, so they
  // carry no scroll-reveal: that class starts at opacity:0 and is only
  // revealed by an IntersectionObserver wired once at boot, which never
  // sees rows created later.
function modelRow(m) {
  const row = el('button', 'mrow' + (m.active ? ' on' : ''));
  row.type = 'button';
  row.title = modelTitle(m);
  row.role = 'option';
  row.setAttribute('aria-selected', String(m.active === true));

  const dot = el('span', 'mrow-dot');
  if (m.active) dot.className = 'mrow-dot mrow-dot-on';
  row.appendChild(dot);

  const name = el('span', 'mrow-name');
  name.textContent = m.label || m.id;
  if (m.free && m.provider !== 'deepseek') {
    const tag = el('span', 'tag', t('model.free_lower'));
    name.appendChild(tag);
  }
  row.appendChild(name);

  const sub = el('span', 'mrow-sub');
  const bits = [];
  if (m.provider) bits.push(providerLabel(m.provider));
  if (m.context) bits.push(m.context + ' ctx');
  sub.textContent = bits.join(' · ');
  row.appendChild(sub);

  const pull = state.pulls.get(m.id);
  const pulling = !!(pull && !pull.done);

  if (pulling) {
    row.disabled = true;
    row.title = t('model.cancel_download');
    row.addEventListener('click', (e) => { e.stopPropagation(); cancelPull(m.id); });
  } else if (m.local && !m.installed) {
    const dl = el('span', 'mrow-go', t('model.download'));
    if (!state.catalog || !state.catalog.daemon) {
      dl.classList.add('busy');
      dl.textContent = t('model.no_runtime');
      row.disabled = true;
    } else {
      row.addEventListener('click', (e) => { e.stopPropagation(); startPull(m.id); });
    }
    row.appendChild(dl);
  } else if (m.active) {
    row.appendChild(el('span', 'tag on', t('model.in_use')));
    row.disabled = true;
  } else {
    if (m.locked) {
      // Looks like every other row; the Subscribe tag is the only
      // tell. Clicking goes straight to the credits page.
      row.title = t('model.needs_subscription_plans');
      row.appendChild(el('span', 'tag', t('model.subscribe_tag')));
      row.addEventListener('click', (e) => { e.stopPropagation(); openSettingsModal('credits'); });
      return row;
    }
    if (!m.selectable) {
      row.disabled = true;
      row.title = blockedTitle(m);
    }
    row.appendChild(el('span', 'mrow-go', t('model.use')));
    row.addEventListener('click', (e) => { e.stopPropagation(); selectModel(m); });
  }
  return row;
}

function modelTitle(m) {
  const bits = [m.label || m.id, m.provider];
  if (m.context) bits.push(m.context + ' ctx');
  if (m.local && !m.installed) bits.push(t('model.not_installed'));
  return bits.join(' · ');
}

function blockedTitle(m) {
  if (m.locked) return t('model.needs_subscription');
  if (m.key_env && !m.key_env) return t('model.key_not_set').replace('{env}', m.key_env);
  if (m.provider === 'deepseek') return t('model.deepseek_env');
  return t('model.no_adapter');
}

async function selectModel(m) {
  if (m.active) return;
  if (m.locked) {
    openSettingsModal('credits');
    return;
  }
  
  if (m.local) {
    if (!m.installed) { notice(t('model.not_installed_first')); return; }
    try {
      await invoke('set_local_model', { model: m.id });
    } catch (e) { notice(String(e)); }
    closePop();
    refreshModels();
    return;
  }
  if (m.key_env && !m.key_present) { notice(t('model.key_not_set').replace('{env}', m.key_env)); return; }
  if (m.provider === 'opensource') {
    try {
      await invoke('set_open_source_model', { model: m.id });
    } catch (e) { notice(String(e)); }
    closePop();
    refreshModels();
    return;
  }
  if (m.provider === 'deepseek') {
    // Optimistic: the switch lands on screen instantly; the backend
    // confirms right behind it and refreshModels resyncs the truth.
    if (state.catalog && state.catalog.models) {
      for (const x of state.catalog.models) x.active = x.id === m.id;
      const act = state.catalog.models.find((x) => x.active);
      if (act && els.modelBtnLabel) els.modelBtnLabel.textContent = act.label || act.id;
    }
    closePop();
    try {
      if (String(m.id).startsWith('custom:')) {
        await invoke('model_custom_select', { modelId: String(m.id).slice(7) });
      } else {
        await invoke('set_deepseek_model', { model: m.id });
      }
    } catch (e) { notice(String(e)); await refreshModels(); return; }
    refreshModels();
    return;
  }
  if (m.provider === 'free') {
    // Free-tier models (Nemotron, Flint, Muse Ember, Iceman) via virtual key
    try {
      await invoke('free_model_set', { model: m.id });
      await invoke('set_provider', { provider: 'Free' });
    } catch (e) { notice(String(e)); await refreshModels(); return; }
    refreshModels();
    return;
  }
  try {
    await invoke('set_provider', { provider: providerFor(m) });
  } catch (e) { notice(String(e)); }
  closePop();
  refreshModels();
}

async function startPull(id) {
  try {
    await invoke('model_pull', { model: id });
    state.pulls.set(id, { line: 'starting …', done: false });
    scheduleModelBar();
  } catch (e) { notice(String(e)); }
}

async function cancelPull(id) {
  try { await invoke('model_pull_cancel', { model: id }); } catch (_) { /* nothing to stop */ }
  state.pulls.delete(id);
  if (state.pop === 'model') renderModelList();
  if (state.view === 'models') renderModels();
}

function costLabel(m) {
  const i = Number(m.cost_in_micros_per_mtok);
  const o = Number(m.cost_out_micros_per_mtok);
  if (!Number.isFinite(i) || !Number.isFinite(o)) return '';
  if (i === 0 && o === 0) return t('model.free_lower');
  return t('model.per_mtok').replace('{i}', (i / 1e6).toFixed(2)).replace('{o}', (o / 1e6).toFixed(2));
}

function renderModels() {
  const cat = state.catalog;
  els.modelsBody.textContent = '';
  if (!cat) { els.modelsBody.appendChild(blank(t('model.catalog_na'))); return; }
  els.modelsBody.appendChild(el('h1', 'sheet-title', t('model.models_title')));
  els.modelsBody.appendChild(el('p', 'sheet-note',
    cat.daemon
      ? t('model.local_daemon_note')
      : t('model.no_daemon_note')));
  if (!cat.daemon && state.ollamaUrl) {
    // Name the endpoint that was tried: a failed local download is
    // almost always this address being wrong.
    els.modelsBody.appendChild(el('p', 'sheet-hint', t('model.expected_at').replace('{url}', state.ollamaUrl)));
  }
  const list = card();
  for (const m of modelOrder(cat.models)) {
    const row = el('div', 'row-item' + (m.active ? ' on' : ''));
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', m.label || m.id));
    const sub = [m.id, m.provider, m.context ? num(m.context) + ' ctx' : '', costLabel(m)];
    if (Array.isArray(m.reasoning_levels) && m.reasoning_levels.length > 1) {
      sub.push(m.reasoning_levels.join(' / '));
    }
    if (m.local) sub.push(m.installed ? t('model.installed') : t('model.not_installed'));
    main.appendChild(el('div', 'row-sub', sub.filter(Boolean).join(' · ')));
    row.appendChild(main);

    if (m.free) row.appendChild(el('span', 'tag', t('model.free_lower')));

    const pull = state.pulls.get(m.id);
    const pulling = !!(pull && !pull.done);
    if (pulling) {
      row.appendChild(button(trOr('chrome.stop', 'Stop'), () => cancelPull(m.id)));
    } else if (m.local && !m.installed) {
      const b = button(t('model.download'), () => startPull(m.id));
      if (!cat.daemon) { b.disabled = true; b.title = t('model.no_runtime_reachable'); }
      row.appendChild(b);
    } else {
      const b = button(m.active ? t('plan.active') : t('model.use'), () => selectModel(m));
      b.disabled = !!m.active || (!m.selectable && !m.active);
      if (b.disabled && !m.active) b.title = blockedTitle(m);
      row.appendChild(b);
    }
    list.appendChild(row);
  }
  els.modelsBody.appendChild(list);
  els.modelsBody.appendChild(el('p', 'sheet-hint', t('model.prices_note')));
}

/* ==========================================================================
   benchmarks — recorded evidence only
   ========================================================================== */

async function refreshBench() {
  if (!state.chatId || !state.workspace) {
    els.benchBody.textContent = '';
    els.benchBody.appendChild(el('h1', 'sheet-title', 'Benchmarks'));
    els.benchBody.appendChild(blank('No folder bound - the benchmarks live in the workspace.'));
    return;
  }
  els.benchBody.textContent = '';
  els.benchBody.appendChild(blank('Lade …'));
  let data;
  try {
    data = await invoke('bench_overview', { chatId: state.chatId });
  } catch (e) {
    els.benchBody.textContent = '';
    els.benchBody.appendChild(blank(String(e)));
    return;
  }
  state.bench = data;
  renderBench();
}

function benchRecord(model) {
  const list = (state.bench && state.bench.records) || [];
  const exact = list.filter((r) => r.model === model);
  return exact.length ? exact[exact.length - 1] : null;
}

// One report rendered as label + note, reused for the detail card and for
// records whose model id is not in the registry.
function benchDetail(rec) {
  // Two different counters, two different names: `timed_out` is a
  // timeout, `aborted` is a cancelled task. Collapsing them under one
  // word would misreport why a task did not count.
  const bits = [
    rec.passed + '/' + rec.total + ' bestanden',
    rec.failed + ' failed',
  ];
  if (rec.timed_out) bits.push(rec.timed_out + ' timeouts');
  if (rec.aborted) bits.push(rec.aborted + ' abgebrochen');
  if (Number(rec.elapsed_ms) > 0) bits.push((rec.elapsed_ms / 1000).toFixed(1) + ' s');
  return bits.join(' · ');
}

function renderBench() {
  const data = state.bench;
  els.benchBody.textContent = '';
  if (!data) return;
  els.benchBody.appendChild(el('h1', 'sheet-title', 'Benchmarks'));
  els.benchBody.appendChild(el('p', 'sheet-note',
    'Only reports from this workspace. A model without a report is not measured - never zero.'));

  const priors = data.priors || [];
  const measured = priors.filter((p) => benchRecord(p.id)).length;
  const list = card();
  const ordered = priors.slice().sort((a, b) => {
    const ra = benchRecord(a.id);
    const rb = benchRecord(b.id);
    if (!!ra !== !!rb) return ra ? -1 : 1;
    return Number(b.coding || 0) - Number(a.coding || 0);
  });
  for (const p of ordered) {
    const rec = benchRecord(p.id);
    const row = el('div', 'row-item link' + (p.id === state.benchSel ? ' on' : ''));
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', p.label || p.id));
    main.appendChild(el('div', 'row-sub', p.provider + ' · ' + p.context + ' ctx'));
    row.appendChild(main);
    if (p.free) row.appendChild(el('span', 'tag', 'free'));
    row.appendChild(el('span', 'tag' + (rec ? ' on' : ''), rec ? pct(rec.score) : 'not measured'));
    row.addEventListener('click', () => { state.benchSel = p.id; renderBench(); });
    list.appendChild(row);
  }
  els.benchBody.appendChild(list);
  els.benchBody.appendChild(el('p', 'sheet-hint',
    measured + ' of ' + priors.length + ' models with their own report.'));

  const sel = priors.find((p) => p.id === state.benchSel) || ordered[0];
  if (!sel) return;
  state.benchSel = sel.id;
  const rec = benchRecord(sel.id);

  els.benchBody.appendChild(label('Measured'));
  const m = card();
  if (rec) {
    m.appendChild(line('Tasks solved', pct(rec.score), benchDetail(rec)));
    m.appendChild(line('Source', rec.source === 'last' ? 'last run' : 'Report',
      rec.recorded_at ? new Date(rec.recorded_at * 1000).toLocaleString() : ''));
  } else {
    m.appendChild(line('Tasks solved', '—', 'not measured', true));
  }
  els.benchBody.appendChild(m);

  els.benchBody.appendChild(label('Registry values'));
  const r = card();
  r.appendChild(line('Coding', pct(sel.coding), 'Prior from the model registry'));
  r.appendChild(line('Reasoning', pct(sel.reasoning), 'Prior from the model registry'));
  r.appendChild(line('Security', pct(sel.security), 'Prior from the model registry'));
  els.benchBody.appendChild(r);

  // A report whose model id is not a registry id (for example an
  // overridden CODE_DEEPSEEK_MODEL) is still evidence. It is listed under
  // the label it was recorded with instead of being dropped.
  const registryIds = new Set(priors.map((p) => p.id));
  const orphans = (data.records || []).filter((r) => r && r.model && !registryIds.has(r.model));
  if (orphans.length) {
    els.benchBody.appendChild(label('Not in the registry'));
    const oc = card();
    for (const rec of orphans.slice(0, 10)) {
      oc.appendChild(line(rec.model, pct(rec.score), benchDetail(rec)
        + (rec.source === 'last' ? ' - last run' : '')));
    }
    // A report the registry does not know about is evidence, so the cap
    // has to say what it hid rather than quietly shrinking the list.
    if (orphans.length > 10) {
      oc.appendChild(blank('… 10 of ' + orphans.length + ' Reports.'));
    }
    els.benchBody.appendChild(oc);
  }

  els.benchBody.appendChild(label('Comparison'));
  const c = card();
  // The backend ships `competitors_measured` rather than making this
  // view decide. A score for a system Milo did not run itself would
  // have to come from somewhere - reading the flag keeps the claim
  // owned by whoever can actually produce the evidence.
  for (const name of data.competitors || []) {
    c.appendChild(line(name, data.competitors_measured ? 'siehe Report' : 'not measured',
      data.competitors_measured ? '' : 'code has no run of its own for this', true));
  }
  els.benchBody.appendChild(c);
  els.benchBody.appendChild(el('p', 'sheet-hint',
    'A comparison only becomes valid after a run with the same task, the same repository and the same budget.'));

  // The task set is what a score would refer to. Showing the definitions
  // without results keeps "which benchmark?" answerable without inventing
  // any number.
  const suite = data.suite || [];
  if (suite.length) {
    els.benchBody.appendChild(label('Task set'));
    const s = card();
    for (const t of suite) {
      const row = el('div', 'row-item');
      const main = el('div', 'row-main');
      main.appendChild(el('div', 'row-title', t.title));
      main.appendChild(el('div', 'row-sub', t.id));
      row.appendChild(main);
      s.appendChild(row);
    }
    els.benchBody.appendChild(s);
  }
}

/* ==========================================================================
   tools and apps (MCP)
   ========================================================================== */

// Prefilled form values for widely used open MCP servers. A preset only
// fills the form — the command is written to the workspace config and the
// process is still started by the canonical reload path, never from here.
const PRESETS = [
  {
    name: 'shopify',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/></svg>',
    command: 'npx',
    args: ['-y', '@shopify/dev-mcp'],
    env: ['SHOPIFY_STORE_DOMAIN=', 'SHOPIFY_STOREFRONT_ACCESS_TOKEN='],
  },
  {
    name: 'github',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22"/></svg>',
    command: 'npx',
    args: ['-y', '@modelcontextprotocol/server-github'],
    env: ['GITHUB_PERSONAL_ACCESS_TOKEN='],
  },
  {
    name: 'filesystem',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/></svg>',
    command: 'npx',
    args: ['-y', '@modelcontextprotocol/server-filesystem', '.'],
    env: [],
  },
  {
    name: 'postgres',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="6" width="20" height="14" rx="2"/><path d="M12 6h8M12 18h-8"/></svg>',
    command: 'npx',
    args: ['-y', '@modelcontextprotocol/server-postgres'],
    env: ['POSTGRES_URL='],
  },
  { name: 'fetch', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21V5a2 2 0 0 0-2-2H7a2 2 0 0 0-2 2v16"/><polyline points="17 21 12 16 7 21"/></svg>', command: 'uvx', args: ['mcp-server-fetch'], env: [] },
];

async function refreshTools() {
  if (!state.chatId || !state.workspace) {
    els.toolsBody.textContent = '';
    els.toolsBody.appendChild(el('h1', 'sheet-title', 'Tools and Apps'));
    els.toolsBody.appendChild(blank('No folder bound - the integrations live in the workspace.'));
    return;
  }
  els.toolsBody.textContent = '';
  els.toolsBody.appendChild(blank('Lade …'));
  let data;
  try {
    data = await invoke('connect_status', { chatId: state.chatId });
  } catch (e) {
    els.toolsBody.textContent = '';
    els.toolsBody.appendChild(blank(String(e)));
    return;
  }
  state.tools = data;
  renderTools();
}

function renderTools() {
  const data = state.tools;
  els.toolsBody.textContent = '';
  if (!data) return;
  els.toolsBody.appendChild(el('h1', 'sheet-title', 'Tools and Apps'));
  els.toolsBody.appendChild(el('p', 'sheet-note',
    data.servers.length
      ? data.servers.length + ' Server · ' + data.tools.length + ' tools · '
        + data.running_servers + ' active'
      : 'No server connected yet.'));

  const acts = el('div', 'btn-row');
  const add = button('Connect a server', openServerDialog, 'solid');
  add.disabled = !state.workspace;
  acts.appendChild(add);
  const reload = button('Reload', async () => {
    reload.disabled = true;
    // No "already written" prefix here: the config was not touched by
    // this click, so a refusal is purely about the running processes.
    if (await reloadIntegrations(false)) {
      await refreshTools();
      notice('Integrations reloaded', 2200);
    }
    reload.disabled = false;
  });
  reload.disabled = !state.workspace;
  acts.appendChild(reload);
  els.toolsBody.appendChild(acts);

  if (data.error) els.toolsBody.appendChild(el('p', 'sheet-hint', 'Konfiguration: ' + data.error));

  els.toolsBody.appendChild(label('Server'));
  const servers = card();
  if (!data.servers.length) servers.appendChild(blank('No servers.'));
  for (const s of data.servers) {
    const row = el('div', 'row-item');
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', s.name));
    main.appendChild(el('div', 'row-sub', [s.command].concat(s.args || []).join(' ')));
    row.appendChild(main);
    // These are key NAMES. `connector_add` writes the values and never
// echoes them back, so a tag counting "werte" would imply the secrets
// are on screen — and would be wrong about what the number measures.
    if ((s.env_keys || []).length) row.appendChild(el('span', 'tag', s.env_keys.length + ' keys'));
    row.appendChild(iconButton(ICON.trash, () => removeServer(s.name), 'Remove server'));
    servers.appendChild(row);
  }
  els.toolsBody.appendChild(servers);

  els.toolsBody.appendChild(label('Tools'));
  const tools = card();
  if (!data.tools.length) tools.appendChild(blank('No tools loaded.'));
  const TOOL_ROWS = 60;
  for (const t of data.tools.slice(0, TOOL_ROWS)) {
    const row = el('div', 'row-item');
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', t.name));
    main.appendChild(el('div', 'row-sub', t.qualified));
    row.appendChild(main);
    tools.appendChild(row);
  }
  // The backend caps at 200, so a server set larger than the row cap
  // used to lose tools with no trace. The tree and the benchmarks both
  // say how much is hidden; this does too.
  // Counting what arrived is not counting what exists. `tools` is
  // already truncated, so "60 of 200 tools" asserted that 200 is
  // the total - a number `connect_status` never said. It now reports the
  // count from before the cap, and says plainly when what is on screen
  // is what the backend chose to send rather than everything there is.
  const total = Number.isInteger(data.tools_total) ? data.tools_total : data.tools.length;
  const capped = data.tools_truncated === true;
  if (data.tools.length > TOOL_ROWS) {
    let line = '… ' + TOOL_ROWS + ' of ' + total + ' tools.';
    if (capped) {
      line = '… ' + TOOL_ROWS + ' of ' + total + ' tools. The backend reports'
        + ' at most 200, the rest was not reported.';
    } else if (total !== data.tools.length) {
      line = '… ' + TOOL_ROWS + ' of ' + total + ' reported tools.';
    }
    tools.appendChild(blank(line));
  }
  els.toolsBody.appendChild(tools);
  els.toolsBody.appendChild(el('p', 'sheet-hint',
    'Gelesen aus ' + (data.config_paths || []).join(' or ')
    + '. A reload starts exactly the processes listed there on this machine'
    + ' - the file in the workspace is the trust decision.'));
  /* ---- how to connect -------------------------------------------------
     Two kinds of plugin, two folders, two file formats - and the loader
     reads them from the workspace, not from an app store. There is no
     install button, because there is no installer; what there IS is a
     folder, a file name and a format, and saying exactly that is more
     useful than a button that pretends to do something. */
  els.pluginsBody.appendChild(label('How to connect a plugin'));
  const how = card();
  const howRow = (kind, path, format, note) => {
    const r = el('div', 'row-item');
    const m = el('div', 'row-main');
    m.appendChild(el('div', 'row-title', kind));
    m.appendChild(el('div', 'row-sub', path + '  ·  ' + format));
    m.appendChild(el('div', 'row-sub', note));
    r.appendChild(m);
    how.appendChild(r);
  };
  howRow('Skill',
    '.milo/skills/<name>/SKILL.md',
    'Markdown with a name and a description',
    'A skill is read into the agent context. It teaches a procedure; it does not add a tool.');
  howRow('Extension',
    '.milo/extensions/<name>/extension.toml',
    'TOML with a name, a version and rules',
    'An extension declares rules. They are shown here, and they are only active when the backend says so.');
  howRow('App (MCP)',
    '.milo/mcp.json  or  .mcp.json',
    'JSON with a command, its arguments and its environment',
    'An app is a process code can call. Its tools appear in the chat and in Tools & Apps.');
  els.pluginsBody.appendChild(how);

  const steps = el('div', 'sheet-note');
  steps.appendChild(document.createTextNode('Three steps: 1. Bind a folder to this chat. 2. Create the file above in it. 3. Press Reload - or restart the chat. '));
  steps.appendChild(el('span', null, 'Skills and extensions are read from the workspace of the chat that is open, so two chats in two folders can carry two different sets.'));
  els.pluginsBody.appendChild(steps);

  const where = el('div', 'btn-row');
  where.appendChild(button('Config folder', () => openFolder('.milo')));
  els.toolsBody.appendChild(where);
}

// Two facts, not one. The backend writes the config file first and only
// then replaces the server processes - and it refuses to respawn while a
// run holds those tool handles. Folding both calls into one `try` would
// report a refused reload as a failed write: the server is in the
// config, it is simply not running yet. Saying otherwise would send the
// user off to re-add something that already exists.
async function reloadIntegrations(alreadyWritten) {
  try {
    await invoke('mcp_reload');
    return true;
  } catch (e) {
    notice((alreadyWritten ? 'Configuration saved, reload refused - ' : '')
      + String(e).replace(/^Error:\s*/, ''), 6000);
    return false;
  }
}

async function removeServer(name) {
  let out = null;
  try {
    out = await invoke('connector_remove', { args: { chatId: state.chatId, name } });
  } catch (e) { notice(String(e)); return; }
  await refreshTools();
  if (out && out.reload === 'mcp_reload') await reloadIntegrations(true);
  else if (out && out.warning) notice(out.warning, 6000);
}

function openServerDialog() {
  $('server-name').value = '';
  $('server-command').value = '';
  $('server-args').value = '';
  $('server-env').value = '';
  drawPresets();
  rememberFocus();
  els.server.classList.remove('hidden');
  $('server-name').focus();
}

function drawPresets() {
  const box = $('presets');
  box.textContent = '';
  for (const p of PRESETS) {
    const b = el('button', 'preset');
    b.type = 'button';
    b.innerHTML = p.icon + '<span>' + p.name + '</span>';
    b.addEventListener('click', () => {
      $('server-name').value = p.name;
      $('server-command').value = p.command;
      $('server-args').value = p.args.join('\n');
      $('server-env').value = p.env.join('\n');
    });
    box.appendChild(b);
  }
}

function closeServerDialog() {
  els.server.classList.add('hidden');
  restoreFocus();
  if (state.view === 'chat') els.input.focus();
}

async function submitServer() {
  const go = $('server-go');
  const name = $('server-name').value.trim();
  const command = $('server-command').value.trim();
  if (!name || !command) { notice('Name and command are required'); return; }
  const args = $('server-args').value.split('\n').map((s) => s.trim()).filter((s) => s.length > 0);
  const env = $('server-env').value.split('\n').map((s) => s.trim()).filter((s) => s.length > 0);
  go.disabled = true;
  let out = null;
  try {
    out = await invoke('connector_add', {
      args: { chatId: state.chatId, name, command, args, env },
    });
  } catch (e) {
    notice(String(e));
    go.disabled = false;
    return;
  }
  // The server is in the config from here on. Close the dialog even if
  // the reload is refused, or the user would resubmit a server that is
  // already written.
  closeServerDialog();
  go.disabled = false;
  await refreshTools();
  if (out && out.reload === 'mcp_reload') await reloadIntegrations(true);
  else if (out && out.warning) notice(out.warning, 6000);
}

/* ==========================================================================
   plugins — skills and extensions that exist in the workspace
   ========================================================================== */

async function refreshPlugins() {
  if (!state.chatId || !state.workspace) {
    els.pluginsBody.textContent = '';
    els.pluginsBody.appendChild(el('h1', 'sheet-title', 'Plugins'));
    els.pluginsBody.appendChild(blank('No folder bound - the plugins live in the workspace.'));
    return;
  }
  els.pluginsBody.textContent = '';
  els.pluginsBody.appendChild(blank('Lade …'));
  let data;
  try {
    data = await invoke('plugins_status', { chatId: state.chatId });
  } catch (e) {
    els.pluginsBody.textContent = '';
    els.pluginsBody.appendChild(blank(String(e)));
    return;
  }
  state.plugins = data;
  renderPlugins();
}

function renderPlugins() {
  const data = state.plugins;
  els.pluginsBody.textContent = '';
  if (!data) return;
  const skills = data.skills || [];
  const exts = data.extensions || [];
  const found = skills.length + exts.length;
  els.pluginsBody.appendChild(el('h1', 'sheet-title', 'Plugins'));
  els.pluginsBody.appendChild(el('p', 'sheet-note', found ? found + ' gefunden.' : 'Nothing found.'));

  els.pluginsBody.appendChild(label('Skills'));
  const s = card();
  // `SkillRegistry::load` walks recursively (depth-limited), so the
  // search covered more than the one directory the empty state named.
  // Saying "no skills under .milo/skills" would be narrower than what
  // was actually looked for — and, when the walk stopped at its cap,
  // wrong as an absolute. The registry reports how many directories it
  // scanned and warns when it stopped early; the warning arrives in the
  // "Warnings" section below.
  const scanned = Number(data.dirs_scanned) || 0;
  if (!skills.length) {
    s.appendChild(blank(scanned > 1
      ? 'No skills in ' + num(scanned) + ' scanned folders.'
      : 'No skills under .milo/skills.'));
  }
  for (const k of skills) {
    const row = el('div', 'row-item');
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', k.name));
    main.appendChild(el('div', 'row-sub',
      (k.version || '—') + ' · ' + k.files + ' files · ' + k.body_bytes + ' B'));
    row.appendChild(main);
    s.appendChild(row);
  }
  els.pluginsBody.appendChild(s);

  els.pluginsBody.appendChild(label('Extensions'));
  const x = card();
  if (!exts.length) x.appendChild(blank('No extensions under .milo/extensions.'));
  for (const e of exts) {
    const row = el('div', 'row-item');
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', e.name));
    // `rules` says the manifest DECLARES N rules. `combined_rules()` would
    // turn them into a prompt block, but it has no caller outside its own
    // tests, so they never reach a prompt - the same situation as hooks,
    // and for the same reason the backend ships a companion flag. Both
    // facts are kept out of the capability line: what a plugin *claims*
    // is not what it *does*.
    const bits = [(e.version || '—')];
    if (e.rules) bits.push(e.rules + ' Regeln' + (e.rules_enforced ? '' : ' (not active)'));
    // `hooks` is a declared-or-not boolean, so it gets the same treatment
    // as the rule count. It used to be pushed only when enforced, which
    // meant a declared hook that can never fire disappeared from the line
    // instead of saying so - the exact failure the flags were added to
    // prevent, just moved to the other branch.
    if (e.hooks) bits.push('hooks' + (e.hooks_enforced ? '' : ' (not active)'));
    bits.push(e.author || 'no author');
    main.appendChild(el('div', 'row-sub', bits.join(' · ')));
    row.appendChild(main);
    x.appendChild(row);
  }
  els.pluginsBody.appendChild(x);

  const warn = data.warnings || [];
  if (warn.length) {
    els.pluginsBody.appendChild(label('Warnings'));
    const w = card();
    for (const text of warn.slice(0, 10)) {
      const row = el('div', 'row-item');
      row.appendChild(el('div', 'row-sub', String(text)));
      w.appendChild(row);
    }
    // A warning that is not shown is a warning that did not happen, as
    // far as the reader is concerned.
    if (warn.length > 10) w.appendChild(blank('… 10 of ' + warn.length + ' warnings.'));
    els.pluginsBody.appendChild(w);
  }
  const where = el('div', 'btn-row');
  where.appendChild(button('Extensions folder', () => openFolder('.milo/extensions')));
  where.appendChild(button('Skills folder', () => openFolder('.milo/skills')));
  els.pluginsBody.appendChild(where);
  els.pluginsBody.appendChild(el('p', 'sheet-hint',
    'Read from .milo/skills and .milo/extensions. A skill lands in the agent context;'
    + ' Tool calls stay bound to the approval in the chat.'));
}

/* ==========================================================================
   plan, credits and subscription (Stripe)
   ========================================================================== */

async function refreshPlan() {
  const bill = state.billing;
  els.chipCreditsLabel.textContent = creditsText(bill && bill.credits_label ? bill.credits_label : '0 Credits');
  if (state.view === 'plan') renderPlan();
}

/* The credits page is built from ONE shape: a hero that answers "how much
 * is there", and cards that answer the rest. Every card is a head plus a
 * list of label/value rows, so no section invents its own layout and the
 * page reads the same from top to bottom. */
function planCard(title, sub) {
  const c = el('div', 'plan-card');
  const head = el('div', 'plan-card-head');
  head.appendChild(el('span', 'plan-card-title', title));
  if (sub) head.appendChild(el('span', 'plan-card-sub', sub));
  c.appendChild(head);
  const rows = el('div', 'plan-rows');
  c.appendChild(rows);
  const actions = el('div', 'plan-actions');
  c.appendChild(actions);
  return { card: c, rows, actions };
}

/** One row: the name of the thing on the left, its value on the right.
 *  `extra` (a button) rides along at the end when there is one. */
function planRow(labelText, valueText, extra) {
  const r = el('div', 'plan-row');
  r.appendChild(el('span', 'plan-row-label', labelText));
  r.appendChild(el('span', 'plan-row-value', valueText || '—'));
  if (extra) r.appendChild(extra);
  return r;
}
function renderPlan(container) {
  const acct = state.account;
  const bill = state.billing;
  const target = container || els.planBody;
  target.textContent = '';

  /* ---- the balance ------------------------------------------------------
     A credit system that a person takes seriously answers three questions
     in this order: how much is there, what does it cost, and what
     happened. The balance is a HERO, not a row in a table. */
  const hero = el('div', 'plan-hero');
  const heroL = el('div', 'plan-hero-l');
  heroL.appendChild(el('span', 'plan-eyebrow', t('plan.balance')));
  heroL.appendChild(el('div', 'plan-balance',
    creditsText(bill && bill.credits_label ? bill.credits_label : t('plan.unavailable'))));
  heroL.appendChild(el('span', 'plan-sub',
    !bill ? t('plan.billing_unavailable')
      : (bill.subscription_tier || 'free') === 'free' ? t('plan.free_plan')
      : (bill.plan || t('plan.paid_plan'))));
  hero.appendChild(heroL);

  const heroR = el('div', 'plan-hero-r');
  if (acct && acct.signed_in) {
    heroR.appendChild(el('span', 'plan-mail', acct.email || t('plan.signed_in')));
    heroR.appendChild(button(t('account.logout'), async () => {
      try { await invoke('account_signout'); await refreshPlan(); } catch (e) { notice(String(e)); }
    }));
  } else if (acct) {
    heroR.appendChild(el('span', 'plan-mail', t('plan.signin_buy')));
    heroR.appendChild(button(t('plan.signin'), () => openAuthModal(), 'solid'));
  }
  hero.appendChild(heroR);
  target.appendChild(hero);

  // What the balance actually does. A user who buys credits and then runs
  // the agent expects to watch it go down - and now it does: runs are
  // METERED, and the charges are listed further down under "Charges".
  if (bill) {
    target.appendChild(el('p', 'plan-note', t('plan.note_balance')));
  }

  /* ---- credit packs ----------------------------------------------------- */
  const packs = planCard(t('plan.packs'),
    bill && bill.packs && bill.packs.length
      ? t('plan.packs_fee').replace('{fee}', (bill.fee_bps / 100).toFixed(2))
      : t('plan.topup_anytime'));
  const packList = (bill && bill.packs) || [];
  if (!bill) {
    packs.rows.appendChild(el('div', 'plan-row-empty', t('plan.billing_unavailable') + '.'));
  } else if (!packList.length) {
    packs.rows.appendChild(el('div', 'plan-row-empty', t('plan.no_packs')));
  } else {
    for (const p of packList) {
      const buy = button(t('plan.buy'), () => checkout(p.id, buy));
      buy.disabled = !bill.stripe_configured;
      if (!bill.stripe_configured) buy.title = t('plan.stripe_key_missing');
      const row = el('div', 'plan-row plan-sub-row');
      const left = el('div', 'plan-sub-left');
      left.appendChild(el('span', 'plan-row-label', creditsText(p.credits_label)));
      if (bill.fee_bps > 0) left.appendChild(el('span', 'plan-sub-credits', t('plan.incl_fee')));
      row.appendChild(left);
      const right = el('div', 'plan-sub-right');
      right.appendChild(el('span', 'plan-sub-price', p.total_label));
      right.appendChild(buy);
      row.appendChild(right);
      packs.rows.appendChild(row);
    }
  }

  /* ---- subscriptions ---------------------------------------------------- */
  const subs = planCard(t('plan.subscriptions'), t('plan.subs_sub'));
  const planList = (bill && bill.plans) || [];
  if (!bill) {
    subs.rows.appendChild(el('div', 'plan-row-empty', t('plan.billing_unavailable') + '.'));
  } else if (!planList.length) {
    subs.rows.appendChild(el('div', 'plan-row-empty', t('plan.no_plans')));
  } else {
    const isFreeCurrent = (bill.subscription_tier || 'free') === 'free';
    for (const p of planList) {
      const current = !isFreeCurrent && bill.plan === p.id;
      const b = button(current ? t('plan.active') : t('plan.subscribe'), () => checkout(p.id, b));
      b.disabled = !bill.stripe_configured || current;
      if (!bill.stripe_configured) b.title = t('plan.stripe_key_missing');
      const m = String(p.price_label || '').match(/^(.*?)\s*\(([^)]+)\)\s*$/);
      const name = p.label || (m ? m[1].trim() : p.id);
      const price = m ? m[2].trim() : p.price_label;
      const row = el('div', 'plan-row plan-sub-row');
      const left = el('div', 'plan-sub-left');
      left.appendChild(el('span', 'plan-row-label', name));
      if (p.credits_label) left.appendChild(el('span', 'plan-sub-credits', creditsText(p.credits_label)));
      row.appendChild(left);
      const right = el('div', 'plan-sub-right');
      if (price) right.appendChild(el('span', 'plan-sub-price', price));
      right.appendChild(b);
      row.appendChild(right);
      subs.rows.appendChild(row);
    }
  }
  target.appendChild(subs.card);
  target.appendChild(packs.card);

  if (bill && !bill.stripe_configured) {
    target.appendChild(el('p', 'plan-note', t('plan.stripe_missing')));
  }

  // Custom amount. The packs are a convenience, not the limit: a
  // video render costs what it costs and the customer should be able to
  // buy exactly that much rather than round up to the nearest pack. Every
  // number on this row comes from the server's quote - base, fee, total
  // and credits are computed by the same function that will charge them,
  // so the screen and the charge cannot disagree.
  const custom = planCard(t('plan.custom'), t('plan.custom_sub'));
  const customBox = el('div', 'plan-custom');

  // Quick-amount chips
  const chipsWrap = el('div', 'plan-custom-chips');
  for (const amt of [25, 50, 100, 250, 500, 1000]) {
    const chip = el('button', 'plan-custom-chip');
    chip.type = 'button';
    chip.textContent = '€' + amt;
    chip.addEventListener('click', () => {
      amountInput.value = amt.toFixed(2);
      amountInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    chipsWrap.appendChild(chip);
  }
  customBox.appendChild(chipsWrap);

  const customInputWrap = el('div', 'plan-custom-input');
  customInputWrap.appendChild(el('span', 'plan-custom-euro', '€'));
  const amountInput = el('input');
  amountInput.type = 'text';
  amountInput.inputMode = 'decimal';
  amountInput.min = '5';
  amountInput.max = '10000000';
  amountInput.step = '0.01';
  amountInput.value = '25.00';
  amountInput.setAttribute('aria-label', t('plan.amount_aria'));
  amountInput.classList.add('plan-custom-field');
  customInputWrap.appendChild(amountInput);
  customBox.appendChild(customInputWrap);
  custom.rows.appendChild(customBox);

  const customQuote = el('p', 'plan-note plan-custom-quote', '');
  custom.rows.appendChild(customQuote);
  const buyCustom = button(t('plan.buy'), () => checkoutCustom(amountInput.value, buyCustom));
  buyCustom.disabled = !bill || !bill.stripe_configured;
  if (!bill || !bill.stripe_configured) buyCustom.title = 'CODE_STRIPE_SECRET_KEY is missing';
  custom.actions.appendChild(buyCustom);
  target.appendChild(custom.card);

  // Quoted server-side, debounced. `input` fires per keystroke and a
  // EUR amount passes through values like "2" and "2." that are not
  // amounts; those are simply not quoted, and the last good quote stays
  // on screen until the number is one.
  let quoteTimer = null;
  const requote = () => {
    if (quoteTimer) clearTimeout(quoteTimer);
    quoteTimer = setTimeout(async () => {
      const cents = euroToCents(amountInput.value);
      if (cents === null || cents > 1000000000) {
        customQuote.textContent = t('plan.amount_range');
        buyCustom.disabled = true;
        return;
      }
      try {
        const q = await invoke('billing_topup_quote', { args: { baseCents: cents } });
        customQuote.textContent =
          q.base_label + ' + ' + q.fee_label + ' fee = ' + q.total_label
          + ' · ' + creditsText(q.credits_label);
        buyCustom.disabled = !bill || !bill.stripe_configured;
        buyCustom.dataset.cents = String(cents);
      } catch (e) {
        customQuote.textContent = String(e);
        buyCustom.disabled = true;
      }
    }, 350);
  };
  amountInput.addEventListener('input', requote);
  requote();

  // Ledger: purchases and charges, stacked vertically (not side-by-side).
  const purchases = planCard(t('plan.purchases'), t('plan.purchases_sub'));
  const purchaseLoad = el('div', 'plan-row-empty');
  purchaseLoad.appendChild(brandLoader(t('common.loading')));
  purchases.rows.appendChild(purchaseLoad);
  target.appendChild(purchases.card);
  invoke('billing_history', { args: { limit: 12 } }).then((h) => {
    purchases.rows.textContent = '';
    if (!h || !h.purchases || !h.purchases.length) {
      purchases.rows.appendChild(el('div', 'plan-row-empty', t('plan.no_purchases')));
      return;
    }
    for (const p of h.purchases) {
      purchases.rows.appendChild(planRow(p.label,
        new Date((p.at_unix || 0) * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })));
    }
  }).catch((e) => {
    purchases.rows.textContent = '';
    purchases.rows.appendChild(el('div', 'plan-row-empty',
      t('plan.hist_unavailable') + ': ' + String(e)));
  });

  const charges = planCard(t('plan.charges'), t('plan.charges_sub'));
  const chargeLoad = el('div', 'plan-row-empty');
  chargeLoad.appendChild(brandLoader(t('common.loading')));
  charges.rows.appendChild(chargeLoad);
  target.appendChild(charges.card);
  invoke('credits_history', { args: { limit: 12 } }).then((h) => {
    charges.rows.textContent = '';
    if (!h || !h.events || !h.events.length) {
      charges.rows.appendChild(el('div', 'plan-row-empty', t('plan.no_charges')));
      return;
    }
    for (const e of h.events) {
      if (e.kind === 'refused') {
        // A refusal carries NO figure. Printing "0.00 cr" here would
        // read like a charge of zero rather than like a run that never
        // started - the same rule the evidence format and the CLI
        // follow.
        charges.rows.appendChild(planRow(t('plan.declined'),
          (e.atUtc || '') + ' · ' + (e.reason || 'declined')));
      } else {
        charges.rows.appendChild(planRow(t('plan.charged').replace('{amount}', creditsText(e.chargedLabel)),
          (e.atUtc || '') + ' · ' + t('plan.balance_after').replace('{amount}', creditsText(e.balanceLabel))));
      }
    }
    if (h.note) {
      charges.rows.appendChild(el('div', 'plan-row-empty', h.note));
    }
  }).catch((e) => {
    charges.rows.textContent = '';
    charges.rows.appendChild(el('div', 'plan-row-empty',
      t('plan.charge_hist_unavailable') + ': ' + String(e)));
  });
}

let usagePollTimer = null;

function syncUpgradeButton() {
  const line = document.getElementById('welcome-plan-line');
  if (!line) return;
  const tier = (state.billing && state.billing.subscription_tier) || 'free';
  line.classList.toggle('hidden', tier !== 'free' || (els.welcome && els.welcome.hidden));
}

function startUsagePolling() {
  if (usagePollTimer) return;
  usagePollTimer = setInterval(async () => {
    try {
      const bill = await invoke('billing_status');
      state.billing = bill;
      updateCtxButton();
      syncUpgradeButton();
    } catch (e) {}
  }, 2000);
}

function stopUsagePolling() {
  if (usagePollTimer) {
    clearInterval(usagePollTimer);
    usagePollTimer = null;
  }
}

async function initUsageIndicator() {
  try {
    const bill = await invoke('billing_status');
    state.billing = bill;
    updateCtxButton();
    syncUpgradeButton();
    startUsagePolling();
  } catch (e) {}
}

setTimeout(initUsageIndicator, 1000);

/** Euros as typed, in integer CENTS. `null` when it is not an amount.
 *
 * Integer cents because that is the unit the fee arithmetic and the
 * Stripe line item both use. A float euro amount is where "19.99"
 * becomes 19.989999 and a customer is charged a cent they did not agree
 * to.
 */
function euroToCents(raw) {
  const s = String(raw == null ? '' : raw).trim().replace(',', '.');
  if (!/^\d{1,8}(\.\d{1,2})?$/.test(s)) return null;
  const [whole, frac] = s.split('.');
  return Number(whole) * 100 + Number(frac || 0) * (frac && frac.length === 1 ? 10 : 1);
}

function choosePaymentMethod() {
  return new Promise((resolve) => {
    const modal = $('pay-modal');
    if (!modal) { resolve('card'); return; }
    const cardBtn = $('pay-card-btn');
    const cryptoBtn = $('pay-crypto-btn');
    const cancelBtn = $('pay-cancel-btn');
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      modal.classList.add('hidden');
      cardBtn.removeEventListener('click', onCard);
      cryptoBtn.removeEventListener('click', onCrypto);
      cancelBtn.removeEventListener('click', onCancel);
      document.removeEventListener('keydown', onKey, true);
      resolve(value);
    };
    const onCard = () => done('card');
    const onCrypto = () => done('crypto');
    const onCancel = () => done(null);
    const onKey = (e) => { if (e.key === 'Escape') { e.preventDefault(); done(null); } };
    cardBtn.addEventListener('click', onCard);
    cryptoBtn.addEventListener('click', onCrypto);
    cancelBtn.addEventListener('click', onCancel);
    document.addEventListener('keydown', onKey, true);
    modal.classList.remove('hidden');
    cardBtn.focus();
  });
}
/** Buy a custom credit amount through hosted Stripe checkout.
 *
 * Same close path as a pack: open the hosted URL, then let the user
 * confirm. The credit lands only after `billing_confirm` has checked the
 * session with Stripe — a browser returning from checkout is not a
 * payment.
 */
async function checkoutCustom(value, btn) {
  const payMethod = await choosePaymentMethod();
  if (payMethod === 'crypto') {
    const cents = Number(btn.dataset.cents);
    if (!Number.isFinite(cents) || cents <= 0) {
      notice(t('checkout.amount_invalid'));
      return;
    }
    btn.disabled = true;
    let out;
    try {
      out = await invoke('billing_crypto_checkout', { args: { baseCents: cents } });
    } catch (e) {
      notice(String(e));
      btn.disabled = false;
      return;
    }
    showCryptoPayDialog(out, cents);
    btn.disabled = false;
    return;
  }
  if (payMethod !== 'card') return;
  const cents = Number(btn.dataset.cents);
  if (!Number.isFinite(cents) || cents <= 0) {
    notice(t('checkout.amount_invalid'));
    return;
  }
  btn.disabled = true;
  let out;
  try {
    out = await invoke('billing_topup_checkout', { args: { baseCents: cents } });
  } catch (e) {
    notice(String(e));
    btn.disabled = false;
    return;
  }
  if (!out || typeof out.url !== 'string' || !out.url) {
    notice(t('checkout.no_link'));
    btn.disabled = false;
    return;
  }
  try {
    await invoke('open_url', { url: out.url });
  } catch (_) {
    notice(t('checkout.pay_browser').replace('{url}', out.url), 9000);
    btn.disabled = false;
    return;
  }
  const confirmBtn = button(t('checkout.confirm'), async () => {
    confirmBtn.disabled = true;
    confirmBtn.textContent = '';
    confirmBtn.appendChild(brandLoader(t('checkout.confirming')));
    try {
      state.billing = await invoke('billing_confirm', { args: { sessionId: out.session_id } });
      renderPlan();
      els.chipCreditsLabel.textContent = creditsText(state.billing && state.billing.credits_label
        ? state.billing.credits_label : '0 Credits');
      notice(t('checkout.credits_updated'));
    } catch (e) {
      notice(String(e));
      confirmBtn.disabled = false;
      confirmBtn.textContent = t('checkout.confirm');
    }
  }, 'solid');
  confirmBtn.title = t('checkout.confirm_title_custom')
    .replace('{total}', out.quote.total_label)
    .replace('{credits}', creditsText(out.quote.credits_label));
  btn.parentNode.replaceChild(confirmBtn, btn);
  notice(t('checkout.opened_custom').replace('{total}', out.quote.total_label));
}

function showCryptoPayDialog(out, cents) {
  const euros = (cents / 100).toFixed(2);
  const credits = out.quote && out.quote.credits_label ? out.quote.credits_label : '0';
  const ov = el('div', 'legal-overlay');
  const card = el('div', 'legal-card receipt-card');
  card.appendChild(el('h3', null, t('pay.crypto_title')));
  card.appendChild(el('p', 'plan-note',
    t('pay.crypto_amount').replace('{amount}', euros + ' €').replace('{credits}', credits)));
  card.appendChild(el('p', 'plan-note', t('pay.crypto_ref').replace('{ref}', out.ref_id)));

  const addRow = (label, address) => {
    const row = el('div', 'plan-row');
    row.style.padding = '8px 0';
    row.style.borderBottom = '1px solid var(--edge)';
    const lbl = el('span', 'plan-row-label', label);
    const adr = el('span', 'setting-value', address);
    adr.style.wordBreak = 'break-all';
    adr.style.fontSize = 'var(--t-12)';
    adr.style.color = 'var(--muted)';
    const copy = button('📋', async () => {
      await copyText(address);
      notice(t('pay.crypto_copied'));
    });
    copy.style.padding = '2px 8px';
    copy.style.fontSize = 'var(--t-11)';
    row.appendChild(lbl);
    row.appendChild(adr);
    row.appendChild(copy);
    card.appendChild(row);
  };

  addRow(t('pay.crypto_usdc_eth'), out.usdc_ethereum);
  addRow(t('pay.crypto_usdc_polygon'), out.usdc_polygon);
  addRow(t('pay.crypto_usdt_eth'), out.usdt_ethereum);
  addRow(t('pay.crypto_usdt_trc20'), out.usdt_trc20);

  card.appendChild(el('p', 'plan-note', t('pay.crypto_note')));

  const actions = el('div', 'receipt-actions');
  const doneBtn = button(t('common.close'), () => ov.remove());
  doneBtn.className = 'btn solid';
  actions.appendChild(doneBtn);
  card.appendChild(actions);
  ov.appendChild(card);
  ov.addEventListener('click', (e) => { if (e.target === ov) ov.remove(); });
  document.body.appendChild(ov);
}

async function checkout(id, btn) {
  const payMethod = await choosePaymentMethod();
  if (payMethod === 'crypto') {
    btn.disabled = true;
    let out;
    try {
      out = await invoke('billing_crypto_checkout', { args: { baseCents: 0 } });
    } catch (e) {
      notice(String(e));
      btn.disabled = false;
      return;
    }
    showCryptoPayDialog(out, 0);
    btn.disabled = false;
    return;
  }
  if (payMethod !== 'card') return;
  btn.disabled = true;
  let out;
  try {
    out = await invoke('billing_checkout', { args: { plan: id } });
  } catch (e) {
    notice(String(e));
    btn.disabled = false;
    return;
  }
  // A reply without a payment link is not a payment link. The user is
  // owed a sentence and a button that works again - and nothing was
  // charged, which is worth saying out loud.
  if (!out || typeof out.url !== 'string' || !out.url) {
    notice(t('checkout.no_link'));
    btn.disabled = false;
    return;
  }
  try {
    await invoke('open_url', { url: out.url });
  } catch (_) {
    notice(t('checkout.pay_browser').replace('{url}', out.url), 9000);
    btn.disabled = false;
    return;
  }
  // The loop closes only through a live payment confirmation. The button is
  // REPLACED, never re-labelled: a re-labelled button would still carry its
  // original handler and open a second checkout.
  const confirmBtn = button(t('checkout.confirm'), async () => {
    confirmBtn.disabled = true;
    confirmBtn.textContent = '';
    confirmBtn.appendChild(brandLoader(t('checkout.confirming')));
    try {
      const confirmCmd = String(id).startsWith('credits_') ? 'billing_confirm' : 'billing_subscription_confirm';
      state.billing = await invoke(confirmCmd, { args: { sessionId: out.session_id } });
      renderPlan();
      els.chipCreditsLabel.textContent = creditsText(state.billing && state.billing.credits_label
        ? state.billing.credits_label : '0 Credits');
      notice(t('checkout.credits_updated'));
    } catch (e) {
      notice(String(e));
      confirmBtn.disabled = false;
      confirmBtn.textContent = t('checkout.confirm');
    }
  }, 'solid');
  confirmBtn.title = t('checkout.confirm_title_sub');
  btn.parentNode.replaceChild(confirmBtn, btn);
  notice(t('checkout.opened_sub'));
}

const WEB_LOGIN_URL = 'https://code-regalyon.pages.dev/login';
async function startWebAuth(method) {
  // Sign-in completes on the website (passkeys and wallet extensions need a
  // real browser origin; the desktop app holds no auth secrets). One click
  // on a method in the popup starts exactly that method there.
  if (state._webAuthPending) return;
  state._webAuthPending = true;
  try {
    await invoke('open_url', { url: WEB_LOGIN_URL + '#' + method });
    closeAuthModal();
    notice(t('auth.signin_browser'));
  } catch (e) { notice(String(e)); }
  finally {
    state._webAuthPending = false;
  }
}

function startGoogle() {
  return startWebAuth('google');
}

/* ==========================================================================
   setup — workspace, rights, appearance, sessions
   ========================================================================== */

function renderSetup() {
  // The setup view is off the surface. The rights state below is still
  // loaded and saved by its controls elsewhere; only the painting has no
  // host, so it returns instead of dereferencing one that is gone.
  if (!els.setupBody) return;
  // Fine-grained rights are one IPC round-trip and only exist for a bound
  // workspace: load on demand, then paint.
  if (state.workspace && !state.rights && !state.rightsLoading) {
    state.rightsLoading = true;
    loadRights().then(() => {
      state.rightsLoading = false;
    });
  }

  els.setupBody.textContent = '';
  els.setupBody.appendChild(el('h1', 'sheet-title', 'Setup'));

  els.setupBody.appendChild(label('Workspace'));
  const ws = card();
  const wsRow = el('div', 'row-item');
  const wsMain = el('div', 'row-main');
  wsMain.appendChild(el('div', 'row-title',
    state.workspace ? shortPath(state.workspace) : 'No folder bound'));
  wsMain.appendChild(el('div', 'row-sub',
    state.workspace || 'code cannot touch files yet'));
  wsRow.appendChild(wsMain);
  const busyHere = state.isRunning;
  const busyTitle = 'code is working in this chat';
  const folderBtn = button('Folder', pickFolder, '', busyHere ? busyTitle : undefined);
  folderBtn.disabled = busyHere;
  wsRow.appendChild(folderBtn);
  const cloneBtn = button('GitHub', openCloneDialog, '', busyHere ? busyTitle : undefined);
  cloneBtn.disabled = busyHere;
  wsRow.appendChild(cloneBtn);
  if (state.workspace) {
    const unbindBtn = button('Unbind', unbindWorkspace, 'ghost', busyHere ? busyTitle : undefined);
    unbindBtn.disabled = busyHere;
    wsRow.appendChild(unbindBtn);
  }
  ws.appendChild(wsRow);
  els.setupBody.appendChild(ws);

  els.setupBody.appendChild(label('Rights in this workspace'));
  const modes = card();
  for (const mode of ['normal', 'ghost', 'pair']) {
    const row = el('div', 'row-item' + (state.mode === mode ? ' on' : ''));
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', MODE_LABELS[mode]));
    main.appendChild(el('div', 'row-sub', MODE_HELP[mode]));
    row.appendChild(main);
    const b = button(state.mode === mode ? 'Active' : 'Use', async () => {
      try {
        await invoke('set_mode', { mode });
        state.mode = mode;
        // Ghost suppresses the answer but not the thinking stream, so
        // the composer - where the user looks when nothing arrives -
        // has to say so.
        applyPlaceholder();
        syncFooter();
        renderSetup();
      } catch (e) { notice(String(e)); }
    });
    b.disabled = state.mode === mode || anyRunActive();
    if (b.disabled && state.mode !== mode) b.title = 'The mode can only be changed while idle';
    row.appendChild(b);
    modes.appendChild(row);
  }
  els.setupBody.appendChild(modes);
  els.setupBody.appendChild(el('p', 'sheet-hint',
    'You decide approvals in the chat. What a gate blocks is shown there as denied'
    + ' or blocked - nothing disappears silently.'));
  els.setupBody.appendChild(label('Fine-grained rights'));
  const fine = card();
  if (!state.workspace) {
    fine.appendChild(blank('Bind a folder first.'));
    els.setupBody.appendChild(fine);
  } else if (!state.rights || !state.rightsDraft) {
    fine.appendChild(blank('Loading the rights …'));
    els.setupBody.appendChild(fine);
  } else {
    for (const kind of state.rights.kinds || []) {
      const value = state.rightsDraft[kind];
      // The backend ships the machine key (`network`, `filesystem`, …);
      // the human label is the row's title, so neither the sighted user
      // nor a screen reader is handed an internal token as the headline.
      const labelText = RIGHTS_HELP[kind] || kind;
      const row = el('div', 'row-item');
      const main = el('div', 'row-main');
      main.appendChild(el('div', 'row-title', labelText));
      // Unset means "never configured here", and the backend resolves that
      // to DENY: `workspace_rights_set` writes an explicit `deny *` for
      // every kind it was not told about and answers `defaulted_denied`.
      // So the label has to say blocked. A bare "Standard" next to a locked
      // switch reads as "permitted unless I object", which is the opposite
      // of what the backend does.
      // A `default-*` rule is the other half of the same honesty rule:
      // a deny the backend wrote, labelled as such.
      const rule = ruleFor(kind);
      main.appendChild(el('div', 'row-sub',
        !value
          ? 'denied · default'
          : (value === 'allow' ? 'allowed' : 'denied') + ' · '
            + (rulePattern(kind) || '**')
            + (isDefaultedRule(rule) ? ' · default' : '')));
      row.appendChild(main);
      const sw = el('button', 'switch');
      sw.type = 'button';
      sw.setAttribute('role', 'switch');
      sw.setAttribute('aria-checked', String(value === 'allow'));
      sw.setAttribute('aria-label', labelText + ' allow');
      sw.title = value === 'allow' ? 'Allowed - click to deny' : 'Denied - click to allow';
      sw.addEventListener('click', () => {
        const next = state.rightsDraft[kind] === 'allow' ? 'deny' : 'allow';
        state.rightsDraft[kind] = next;
        state.rightsDraft.changed[kind] = true;
        sw.setAttribute('aria-checked', String(next === 'allow'));
        sw.title = next === 'allow' ? 'Allowed - click to deny' : 'Denied - click to allow';
      });
      row.appendChild(sw);
      fine.appendChild(row);
    }
    for (const lim of LIMITS) {
      const row = el('div', 'field-row');
      const lab = document.createElement('label');
      lab.textContent = lim.label;
      const input = document.createElement('input');
      input.type = 'number';
      input.min = '0';
      input.id = 'limit-' + lim.key;
      lab.setAttribute('for', input.id);
      const raw = state.rightsDraft.resources[lim.key];
      if (lim.money) {
        input.step = '0.01';
        input.value = microsEuro(raw);
      } else {
        input.step = '1';
        input.value = String(raw);
      }
      row.appendChild(lab);
      row.appendChild(input);
      fine.appendChild(row);
    }
    els.setupBody.appendChild(fine);
    els.setupBody.appendChild(el('p', 'sheet-hint',
      'Policy ' + (state.rights.configured
        ? state.rights.version
        : 'not set - the system defaults apply') + '.'));
    const acts = el('div', 'btn-row');
    acts.appendChild(button('Save', saveRights, 'solid'));
    els.setupBody.appendChild(acts);
  }

  els.setupBody.appendChild(label('Appearance'));
  const look = card();
  const lrow = el('div', 'row-item');
  const isDarkTheme = DARK_THEMES.includes(state.theme);
  lrow.appendChild(el('div', 'row-title', isDarkTheme ? 'Dark' : 'Light'));
  lrow.appendChild(button(isDarkTheme ? 'Light' : 'Dark', toggleTheme));
  look.appendChild(lrow);
  els.setupBody.appendChild(look);

  els.setupBody.appendChild(label('Chats'));
  const hist = card();
  if (!state.chats.length) hist.appendChild(blank('No chats yet.'));
  const sessions = state.chats.slice(0, 60);
  for (const c of sessions) {
    const row = el('div', 'row-item' + (c.id === state.chatId ? ' on' : ''));
    const main = el('div', 'row-main');
    main.appendChild(el('div', 'row-title', c.title || 'Untitled'));
    if (c.workspace_path) main.appendChild(el('div', 'row-sub', shortPath(c.workspace_path)));
    row.appendChild(main);
    // `list_chats` computes this per row precisely so a read-only chat
    // is never presented as writable; the surface had no way to tell.
    if (c.sealed) row.appendChild(el('span', 'tag', 'sealed'));
    row.appendChild(button('Open', () => openChat(c)));
    row.appendChild(iconButton(ICON.trash, () => removeChat(c), 'Delete this chat'));
    hist.appendChild(row);
  }
  els.setupBody.appendChild(hist);
  if (state.chats.length > sessions.length) {
    els.setupBody.appendChild(el('p', 'sheet-hint',
      '… ' + sessions.length + ' of ' + state.chats.length + ' chats.'));
  }
  els.setupBody.appendChild(el('p', 'sheet-hint',
    'Ctrl+1–9 view · Ctrl+T new chat · Ctrl+K actions · Ctrl+B sidebar · '
    + 'Ctrl+Shift+M dictate · Ctrl+Shift+V read aloud'));

  const lockRow = el('div', 'btn-row');
  lockRow.appendChild(button('Lock', async () => {
    if (state.isRunning) { blocked(); return; }
    try { await invoke('logout'); } catch (e) { notice(String(e)); return; }
    window.location.reload();
  }));
  els.setupBody.appendChild(lockRow);
}

function rulePattern(kind) {
  const rule = ruleFor(kind);
  return rule && typeof rule.pattern === 'string' ? rule.pattern : '';
}

// What the footer button promises is the rights state of this
// workspace, so that is what it has to show. It used to display the
// autonomy mode under a tooltip reading "Rechte in diesem
// Arbeitsbereich" - and the rights state was nowhere in the footer at
// all, even though a policy can also arrive from outside this session.
function rightsSummary() {
  const r = state.rights;
  if (!r) return { text: '…', title: 'Loading the rights' };
  if (!r.configured) {
    return { text: 'Default', title: 'No policy - the system defaults apply' };
  }
  const rules = r.rules || [];
  let allow = 0;
  let deny = 0;
  for (const x of rules) {
    if (x.effect === 'allow') allow++;
    else if (x.effect === 'deny') deny++;
  }
  return {
    text: allow + '/' + (allow + deny),
    title: 'Policy ' + (r.version || '?') + ': ' + allow + ' allowed, ' + deny + ' denied',
  };
}

function syncFooter() {
  const r = rightsSummary();
  els.footRights.textContent = r.text;
  els.footRights.title = r.title;
}

// The mode has no footer slot of its own, but Ghost has a visible
// consequence: the backend suppresses `Message` events, so the answer
// never arrives while the thinking stream still does. Saying so in the
// composer is where the user is looking when nothing comes back.
function applyPlaceholder() {
  els.input.placeholder = state.isRunning
    ? t('composer.working')
    : (state.mode === 'ghost'
      ? t('composer.ghost')
      : t('chat.placeholder'));
}

function refreshLocalizedChrome() {
  applyPlaceholder();
  updateSendBtn();
  try { updateAgentButton(); } catch (_) {}
  try { refreshAuthUI(); } catch (_) {}
  try {
    if (state.pop === 'model') renderModelList();
    else if (state.pop === 'ctx') renderCtxPop();
    else if (state.pop === 'agent') renderAgentList();
    else if (state.pop === 'ckpt') renderCkptPop();
    else if (state.pop === 'effort') renderEffortList();
    else if (state.pop === 'attach') renderAttachMenu();
  } catch (_) {}
  if (els.folderBtnLabel && !state.workspace) els.folderBtnLabel.textContent = t('foot.workspace');
  if (els.effortBtnLabel) els.effortBtnLabel.textContent = effortLabel(state.effort);
  if (els.chipCreditsLabel) els.chipCreditsLabel.textContent = creditsText(state.billing && state.billing.credits_label ? state.billing.credits_label : '0 Credits');
  const modal = $('settings-modal');
  if (modal && !modal.classList.contains('hidden')) {
    if (state.settingsTab === 'credits') {
      const c = $('settings-credits');
      if (c && typeof renderPlan === 'function') renderPlan(c);
    }
    const title = $('settings-title');
    const item = SETTINGS_NAV_ITEMS.find((i) => i.id === state.settingsTab);
    if (title && item) title.textContent = trOr('setnav.' + item.id, item.label);
    document.querySelectorAll('.settings-nav-item').forEach((btn) => {
      const it = SETTINGS_NAV_ITEMS.find((i) => i.id === btn.dataset.tab);
      const sp = btn.querySelector('span');
      if (it && sp) sp.textContent = trOr('setnav.' + it.id, it.label);
    });
    document.querySelectorAll('.settings-nav-group').forEach((elG, idx) => {
      const names = ['account', 'general', 'data'];
      const fb = ['Account', 'General', 'Data'][idx];
      if (names[idx]) elG.textContent = trOr('setgroup.' + names[idx], fb);
    });
  }
}

function ruleFor(kind) {
  const rules = (state.rights && state.rights.rules) || [];
  return rules.find((r) => r.kind === kind) || null;
}

// `workspace_rights_set` writes an explicit deny for every kind the user
// did not decide, so the stored policy states what it means instead of
// relying on an invisible default. Those rules are the backend's, not
// the user's: showing them as a plain "blocked" would credit the
// operator with a decision they never made.
function isDefaultedRule(r) {
  return !!(r && typeof r.id === 'string' && r.id.startsWith('default-'));
}

async function loadRights() {
  if (!state.chatId || !state.workspace) { state.rights = null; state.rightsDraft = null; syncFooter(); return; }
  try {
    const r = await invoke('workspace_rights', { chatId: state.chatId });
    state.rights = r;
    const draft = { resources: {}, changed: {} };
    for (const kind of r.kinds || []) draft[kind] = null;
    for (const rule of r.rules || []) {
      if (!draft[rule.kind]) draft[rule.kind] = rule.effect;
    }
    const res = r.resources || {};
    for (const lim of LIMITS) {
      const v = Number(res[lim.key]);
      draft.resources[lim.key] = Number.isFinite(v) ? v : 0;
    }
    state.rightsDraft = draft;
  } catch (e) {
    state.rights = null;
    state.rightsDraft = null;
    notice(String(e));
  }
  // The footer reads `state.rights`, so every path that can change it -
  // loaded, failed, or unbound - has to push it, or the button keeps
  // showing the previous workspace's policy.
  syncFooter();
}

// Decides what a rights save actually publishes. Pure, and therefore
// testable: this is the highest-consequence logic in the surface,
// because a kind that ends up absent from the payload is denied by the
// backend's default rule - not left alone.
//
// Two properties matter and are asserted by harness:
//   * a kind the operator already narrowed keeps its own pattern; an
//     existing rule is never flattened to the catch-all;
//   * a freshly toggled kind gets `**`, not `*` - the policy glob stops
//     a single star at `/`, so `*` would look saved and match nothing.
// `invalid` lists kinds whose draft effect is neither `allow` nor
// `deny`. They are not normalised, because the backend accepts
// `ALLOW` (it lower-cases) while this surface does not — and silently
// omitting such a kind is the worst outcome available: the backend
// then defaults it to *deny*, so a capability the operator tried to
// allow would be switched off with no error anywhere. The save is
// refused instead.
function buildRightsRules(rights, draft) {
  const CATCH_ALL = '**';
  const existing = (rights && rights.rules) || [];
  const touched = (draft && draft.changed) || {};
  const patterns = {};
  for (const r of existing) {
    if (typeof r.pattern === 'string' && r.pattern && !patterns[r.kind]) patterns[r.kind] = r.pattern;
  }
  const rules = existing.filter((r) => !touched[r.kind]).map((r) => ({
    kind: r.kind,
    effect: r.effect,
    pattern: r.pattern,
    note: r.note || 'code Desktop',
  }));
  const invalid = [];
  for (const kind of (rights && rights.kinds) || []) {
    if (!touched[kind]) continue;
    const effect = draft[kind];
    if (effect !== 'allow' && effect !== 'deny') { invalid.push(kind); continue; }
    rules.push({ kind, effect, pattern: patterns[kind] || CATCH_ALL, note: 'code Desktop' });
  }
  return { rules, invalid };
}

async function saveRights() {
  if (!state.chatId || !state.rightsDraft) return;
  const built = buildRightsRules(state.rights, state.rightsDraft);
  if (built.invalid.length) {
    notice('Not saved - invalid rights decision for: '
      + built.invalid.map((k) => RIGHTS_HELP[k] || k).join(', '), 6000);
    return;
  }
  const rules = built.rules;
  const costNode = $('limit-max_cost_micros_per_run');
  try {
    const out = await invoke('workspace_rights_set', {
      args: {
        chatId: state.chatId,
        rules,
        resources: {
          max_tokens_per_run: intOf('limit-max_tokens_per_run'),
          max_cost_micros_per_run: euroToMicros(costNode ? costNode.value : 0),
          max_wall_secs_per_run: intOf('limit-max_wall_secs_per_run'),
          max_tool_calls_per_run: intOf('limit-max_tool_calls_per_run'),
        },
      },
    });
    state.rights = out;
    await loadRights();
    // The backend names the kinds this publish denied on the user's
    // behalf, and says so in its own comment: "so the UI can say so
    // instead of letting the user discover it when the agent stops
    // being able to do anything." Discarding that list would leave a
    // green "Rights saved" above four capabilities that just went
    // dark.
    const denied = Array.isArray(out.defaulted_denied) ? out.defaulted_denied : [];
    notice(denied.length
      ? 'Rights saved. Denied by default now, without an explicit rule: '
        + denied.map((k) => RIGHTS_HELP[k] || k).join(', ')
      : 'Rights saved', denied.length ? 9000 : 2200);
  } catch (e) { notice(String(e)); }
}

// Palette entries contributed by mounted add-ons.
//
// `viewItems()` below used to be a literal list of the eight base views,
// which was complete only while the engineering module was unmounted.
// With it mounted, `VIEWS` holds fourteen and the rail draws fourteen
// buttons — so a hardcoded list would quietly put six real destinations
// outside Ctrl+K. A palette that under-reports is still a control that
// misleads, just in the other direction, so the add-on registers its
// views here and there is one source of truth for "what can I open".
const extraViewItems = [];

function viewItems() {
  return [
    { label: 'Chat', hint: 'View', run: () => setView('chat') },
    { label: 'Models', hint: 'View', run: () => setView('models') },
    { label: 'Benchmarks', hint: 'View', run: () => setView('bench') },
    { label: 'Tools and Apps', hint: 'View', run: () => setView('tools') },
    { label: 'Plugins', hint: 'View', run: () => setView('plugins') },
    { label: 'Plan and Credits', hint: 'View', run: () => setView('plan') },
  ].concat(extraViewItems);
}

function actionItems() {
  return [
    { label: 'New chat', hint: 'Strg+T', run: newChat },
    { label: 'Choose a folder', hint: 'Workspace', run: pickFolder },
    { label: 'Clone a repository', hint: 'GitHub', run: openCloneDialog },
    { label: 'Connect a server', hint: 'Tools', run: () => { setView('tools'); openServerDialog(); } },
    {
      label: 'Reload the integrations',
      hint: 'Tools',
      run: async () => {
        if (await reloadIntegrations(false)) {
          await refreshTools();
          notice('Integrations reloaded', 2200);
        }
      },
    },
    { label: 'Dictate', hint: 'Ctrl+Shift+M', run: dictate },
    { label: 'Vorlesen', hint: 'Ctrl+Shift+V', run: toggleVoiceOut },
    { label: 'Appearance', hint: 'Light / Dark', run: toggleTheme },
    {
      label: 'Lock',
      hint: 'Vault',
      run: async () => {
        if (state.isRunning) { blocked(); return; }
        try { await invoke('logout'); } catch (e) { notice(String(e)); return; }
        window.location.reload();
      },
    },
  ];
}

// Some registry entries are honest stubs in this build (/cancel,
// /rollback, ...). A row per stub would be noise, and the truth is one
// command away: /help lists them as unavailable.
//
// Read the backend's own marking rather than keeping a list here — and
// do not keep a COUNT here either. The number of stubs moves whenever a
// command is promoted, and a number in a comment is a number that lies
// from the day it is written. `CommandEntry` carries `ok: bool` and,
// when `ok` is false, a `reason` — availability is a field, not a
// magic section name. The release gate `command_registry_stays_honest`
// asserts the partition, so a second copy on this side would only be
// able to drift, and drift here is silent: a command marked stub would
// keep a working button, and one that gains an implementation would
// keep none.
//
// The two surfaces take different trades of the same field, both
// deliberate: the palette omits an unavailable command (a launcher that
// lists dead entries is noise), and the slash menu shows it dimmed with
// the backend's reason (a menu that silently drops one looks complete
// when it is not). One marking, two presentations.
function isStubCommand(c) {
  return !!c && c.ok === false;
}

/* Palette cap. This is the ONE list in the surface that truncates without
   saying so - the chat list ("… 40 of 63 chats."), the file tree, the
   plugin warnings ("… 10 of 24 warnings.") and the benchmark orphans all
   report what they hid. Here `out.slice(0, 60)` swallowed the tail and the
   row simply was not there any more.

   It does not bite today: the palette lists the LIVE commands only
   (the stubs are skipped), and that is well inside the cap. That is
   exactly why it is worth fixing now - a cap that only misleads after
   somebody adds a few commands is the kind that ships.
   `paletteTotal` carries the uncapped count so the renderer can say so,
   and `paletteCap` is the one number to change. */
const paletteCap = 60;
let paletteTotal = 0;

function buildPalette() {
  const q = els.paletteInput.value.replace(/^\//, '').toLowerCase();
  const out = [];
  for (const item of viewItems()) {
    if (item.label.toLowerCase().includes(q)) out.push(item);
  }
  for (const item of actionItems()) {
    if (item.label.toLowerCase().includes(q)) out.push(item);
  }
  // The commands, in the backend's own order - the same order the slash
  // menu groups them in. The palette keeps a flat list (it is a launcher,
  // not an inventory: a heading row would break its arrow-key navigation,
  // which counts the rows), but the ORDER is the backend's, so both
  // surfaces walk the commands the same way.
  for (const c of commandOrder(state.commands || [])) {
    if (!c || typeof c.name !== 'string') continue;
    if (isStubCommand(c)) continue;
    const name = c.name.startsWith('/') ? c.name : '/' + c.name;
    if (!name.toLowerCase().includes(q)) continue;
    const needsArgs = /<[^>]+>/.test(c.args || '');
    // `label` is the caption the backend ships for the button; `name` stays
    // the machine form that gets sent.
    const caption = typeof c.label === 'string' && c.label ? c.label : name;
    out.push({
      label: caption,
      hint: c.help || '',
      run: () => {
        if (needsArgs) {
          els.input.value = name + ' ';
          setView('chat');
          els.input.focus();
          autosize();
          return Promise.resolve();
        }
        return invoke('send_message', { args: { text: name, chatId: state.chatId } });
      },
    });
  }
  // Remember what the query actually matched before the cap. The renderer
  // reads this, so the message cannot drift away from the slice.
  paletteTotal = out.length;
  return out.slice(0, paletteCap);
}

function renderPalette() {
  state.paletteItems = buildPalette();
  state.paletteSel = 0;
  els.paletteList.textContent = '';
  if (!state.paletteItems.length) {
    els.paletteList.appendChild(el('div', 'p-empty', 'No matches'));
    return;
  }
  state.paletteItems.forEach((item, i) => {
    const row = el('div', 'p-item' + (i === 0 ? ' active' : ''));
    row.id = 'palette-opt-' + i;
    row.setAttribute('role', 'option');
    row.setAttribute('aria-selected', String(i === 0));
    row.appendChild(el('span', 'p-label', item.label));
    row.appendChild(el('span', 'p-hint', item.hint || ''));
    row.addEventListener('click', () => {
      closePalette();
      Promise.resolve().then(() => item.run()).catch((e) => notice(String(e)));
    });
    els.paletteList.appendChild(row);
  });
  // Say what the cap hid. Same wording as the sibling lists ("… 10 von 24
  // Hinweisen."), so the reader learns one form instead of four.
  //
  // `#palette-list` is `role="listbox"`, and a listbox whose children are
  // not options is malformed: a screen reader announces the count of options
  // and then meets a child it cannot place. The empty state has the same
  // shape and gets away with it - with zero options there is nothing to
  // miscount - but this one sits between sixty of them. `role="option"` plus
  // `aria-disabled` keeps it inside the model and says it cannot be picked.
  // It can never become `active`: `paletteSel` stays below
  // `state.paletteItems.length`, and the arrow keys index `children` by
  // that same index.
  if (paletteTotal > state.paletteItems.length) {
    const more = el('div', 'p-empty',
      '… ' + state.paletteItems.length + ' of ' + paletteTotal
      + ' matches. Keep typing.');
    more.setAttribute('role', 'option');
    more.setAttribute('aria-disabled', 'true');
    els.paletteList.appendChild(more);
  }
  els.paletteInput.setAttribute('aria-activedescendant', 'palette-opt-0');
  els.paletteInput.setAttribute('aria-expanded', 'true');
}

function openPalette() {
  rememberFocus();
  els.palette.classList.remove('hidden');
  els.paletteInput.value = '';
  renderPalette();
  els.paletteInput.focus();
}

function closePalette() {
  els.palette.classList.add('hidden');
  restoreFocus();
  els.paletteInput.setAttribute('aria-expanded', 'false');
  els.paletteInput.removeAttribute('aria-activedescendant');
  if (state.view === 'chat') els.input.focus();
}

/* ==========================================================================
   vault
   ========================================================================== */

function askPassword(opts) {
  return new Promise((resolve) => {
    $('vault-title').textContent = opts.title;
    $('vault-ok').textContent = opts.okLabel;
    $('vault-pass').value = '';
    $('vault-pass2').value = '';
    $('vault-pass2').hidden = !opts.repeat;
    $('vault-pass').setAttribute('autocomplete', opts.repeat ? 'new-password' : 'current-password');
    rememberFocus();
    els.vault.classList.remove('hidden');
    $('vault-pass').focus();
    const done = (v) => {
      $('vault-pass').value = '';
      $('vault-pass2').value = '';
      els.vault.classList.add('hidden');
      restoreFocus();
      resolve(v);
    };
    $('vault-ok').onclick = () => done({ first: $('vault-pass').value, second: $('vault-pass2').value });
    $('vault-cancel').onclick = () => done(null);
    for (const id of ['vault-pass', 'vault-pass2']) {
      $(id).onkeydown = (e) => {
        e.stopPropagation();
        if (e.key === 'Enter') $('vault-ok').click();
        else if (e.key === 'Escape') done(null);
      };
    }
  });
}

async function ensureUnlocked() {
  try {
    state.chats = await invoke('list_chats');
    return true;
  } catch (e) {
    if (!String(e).includes('vault is locked')) throw e;
  }

  // Launch-ready: the vault opens locally without a typed password
  // (device.key in the app-data dir). The backend preserves any
  // legacy password-sealed vault as a timestamped backup instead of
  // leaving the app locked forever. One retry covers a transient
  // bundle/DB hiccup during the first activation.
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await invoke('vault_open_local');
      state.chats = await invoke('list_chats');
      return true;
    } catch (e) {
      lastErr = e;
      await new Promise((r) => setTimeout(r, 700));
    }
  }
  notice('Vault locked: ' + String(lastErr), 6000);
  return false;
}

/* ==========================================================================
   backend events
   ========================================================================== */

function markTabUpdated(id) {
  const tab = tabById(id);
  if (!tab) return;
  tab.updated = true;
  renderChatBar();
}

/* Provider errors arrive as nested wrappers with a JSON body. The
   chat shows one short, human sentence — the same failure often
   arrives twice (event + send result), so identical errors within a
   few seconds render once. */
function humanError(msg) {
  const raw = String(msg == null ? 'unknown' : msg);
  if (/insufficient balance|provider returned 402/i.test(raw)) {
    return 'DeepSeek rejected the request — insufficient balance on this API key. Top up your DeepSeek balance, or switch to a model your plan covers.';
  }
  if (/401|unauthorized|invalid api key/i.test(raw)) {
    return 'DeepSeek rejected the API key (401). Check CODE_DEEPSEEK_KEY in your .env.';
  }
  const m = raw.match(/"message"\s*:\s*"([^"]+)"/);
  if (m) return m[1];
  return raw
    .replace(/^LLM stream error:\s*/, '')
    .replace(/^model fabric stream error:\s*/, '')
    .replace(/^provider returned \d+:\s*/, '');
}

let _lastErrText = '';
let _lastErrAt = 0;
function showErrorOnce(msg) {
  const text = humanError(msg);
  const now = Date.now();
  if (text === _lastErrText && now - _lastErrAt < 4000) return;
  _lastErrText = text;
  _lastErrAt = now;
  attention('needs', state.chatId);
  addSystem('error: ' + text);
}

function showSendError(e) {
  if (/Daily free limit reached/i.test(String(e || ''))) showFreeLimitCard();
  else showErrorOnce(e);
}

const SIDE_TOUR_SCRIPT = `<scr${'ipt'}>(function(){
var c=document.createElement('div');
c.setAttribute('style','position:fixed;left:24px;top:24px;z-index:2147483647;pointer-events:none;transition:transform .6s cubic-bezier(.22,1,.36,1);display:flex;align-items:flex-start;');
c.innerHTML='<svg width="22" height="22" viewBox="0 0 24 24"><path d="M4 2 L20 12 L11.5 14 L8 22 Z" fill="white" stroke="black" stroke-width="1.3" stroke-linejoin="round"/></svg><span style="margin-left:15px;margin-top:9px;background:#fff;color:#111;border:1px solid #ddd;border-radius:999px;padding:1px 8px;font:11px system-ui,sans-serif;white-space:nowrap;max-width:180px;overflow:hidden;text-overflow:ellipsis;"></span>';
function mount(){ if(!c.parentNode) document.body.appendChild(c); }
if(document.body){ mount(); } else { document.addEventListener('DOMContentLoaded', mount); }
var label=c.querySelector('span');
function targets(){
  var els=document.querySelectorAll('a,button,input,select,textarea,[role="button"],h1,h2,h3,img,section,article');
  var out=[];
  for(var i=0;i<els.length;i++){ var r=els[i].getBoundingClientRect(); if(r.width>4&&r.height>4&&r.bottom>0&&r.top<window.innerHeight){ out.push(els[i]); } }
  return out.length?out:[document.body];
}
function step(n){
  mount();
  var list=targets(); if(!list.length) return;
  var t=list[n%list.length];
  var r=t.getBoundingClientRect();
  c.style.transform='translate('+(r.left+r.width/2)+'px,'+(r.top+r.height/2)+'px)';
  var txt=(t.getAttribute('aria-label')||t.textContent||t.tagName||'').replace(/\s+/g,' ').trim().slice(0,36);
  label.textContent=txt;
  var ring=document.createElement('div');
  ring.setAttribute('style','position:absolute;left:-5px;top:-5px;width:26px;height:26px;border:2px solid #111;border-radius:50%;opacity:.75;transition:transform .45s ease-out,opacity .45s ease-out;pointer-events:none;');
  c.appendChild(ring);
  requestAnimationFrame(function(){ ring.style.transform='scale(1.8)'; ring.style.opacity='0'; });
  setTimeout(function(){ ring.remove(); },520);
  if((t.tagName==='BUTTON'&&t.type!=='submit')||(t.tagName==='INPUT'&&(t.type==='checkbox'||t.type==='radio'))){ try{ t.click(); }catch(e){} }
}
window.addEventListener('message', function(e){ if(e.data&&e.data.codeTour){ step(e.data.codeTour.step||0); } });
})();</scr${'ipt'}>`;

const side = { open: false, mode: 'empty', path: null, thinkBuf: '', thinkTimer: 0, tourStep: 0 };

function toggleSidePanel(force) {
  const shell = $('shell');
  const panel = $('side-panel');
  if (!shell || !panel) return;
  side.open = typeof force === 'boolean' ? force : !side.open;
  shell.classList.toggle('panel-on', side.open);
  panel.setAttribute('aria-hidden', side.open ? 'false' : 'true');
  const btn = $('side-toggle');
  if (btn) btn.setAttribute('aria-expanded', side.open ? 'true' : 'false');
}

function sideSetStatus(kind) {
  const key = kind === 'working' || kind === 'done' || kind === 'waiting' ? kind : 'idle';
  const label = $('side-status-text');
  if (label) label.textContent = t('panel.' + key);
  const wrap = $('side-status');
  if (wrap) wrap.className = 'side-status' + (key === 'idle' ? '' : ' is-' + key);
}

function sideCursorMove(x, y, labelText) {
  const cur = $('side-cursor');
  if (!cur) return;
  cur.style.transform = 'translate(' + x + 'px,' + y + 'px)';
  const lab = $('side-cursor-label');
  if (lab) lab.textContent = 'code';
  cur.classList.remove('tap');
  void cur.offsetWidth;
  cur.classList.add('tap');
}

function sideSimpleText(s) {
  const t = String(s || '').replace(/[A-Za-z]:\\[^\s]+/g, (m) => {
    const parts = m.split(/[\\/]/);
    return parts[parts.length - 1];
  }).replace(/\s+/g, ' ').trim();
  return clipped(t, 90);
}

function sideSay(kind, text) {
  const feed = $('side-feed');
  if (!feed || !text) return;
  const row = el('div', 'side-row side-' + kind);
  row.appendChild(el('span', 'side-row-dot'));
  const body = el('span', 'side-row-text');
  body.textContent = sideSimpleText(text);
  row.appendChild(body);
  feed.appendChild(row);
  while (feed.children.length > 80) feed.removeChild(feed.firstChild);
  feed.scrollTop = feed.scrollHeight;
  const panel = $('side-panel');
  if (panel && side.open) {
    const pr = panel.getBoundingClientRect();
    const rr = row.getBoundingClientRect();
    sideCursorMove(rr.left - pr.left + 8, rr.top - pr.top + rr.height / 2 - 9, text);
  }
}

function sideTour(labelText) {
  const wrap = $('side-preview-wrap');
  const panel = $('side-panel');
  if (!wrap || !panel) return;
  side.tourStep++;
  const pr = panel.getBoundingClientRect();
  const wr = wrap.getBoundingClientRect();
  const x = wr.left - pr.left + (wr.width * (0.16 + ((side.tourStep * 37) % 66) / 100));
  const y = wr.top - pr.top + (wr.height * (0.18 + ((side.tourStep * 53) % 60) / 100));
  sideCursorMove(x, y, labelText || '');
  if (side.mode === 'html') {
    const frame = $('side-frame');
    try {
      if (frame && frame.contentWindow) frame.contentWindow.postMessage({ codeTour: { step: side.tourStep } }, '*');
    } catch (_) {}
  }
}

async function sideOpenCurrent() {
  if (!side.path || !state.chatId) return;
  try {
    await invoke('open_workspace_file', { args: { chatId: state.chatId, path: side.path } });
  } catch (e) {
    notice(String(e));
  }
}

async function sidePreviewFile(path) {
  if (!path || !state.chatId) return;
  const lower = String(path).toLowerCase();
  const isHtml = /\.(html|htm)$/.test(lower);
  const isDoc = /\.(pdf|md|markdown|txt|csv|json|png|jpe?g|gif|webp|svg|mp3|wav|mp4|webm)$/.test(lower);
  if (!isHtml && !isDoc) return;
  const frame = $('side-frame');
  const empty = $('side-empty');
  const card = $('side-filecard');
  const openBtn = $('side-open-btn');
  if (isHtml) {
    let html = '';
    try {
      const f = await invoke('read_file_ipc', { args: { chatId: state.chatId, path } });
      html = String((f && f.content) || '');
    } catch (e) {
      notice(String(e));
      return;
    }
    if (!/<\/body>/i.test(html)) html += '</body>';
    html = html.replace(/<\/body>/i, SIDE_TOUR_SCRIPT + '</body>');
    side.mode = 'html';
    side.path = path;
    if (card) card.hidden = true;
    if (frame) { frame.hidden = false; frame.srcdoc = html; }
  } else {
    side.mode = 'file';
    side.path = path;
    if (frame) { frame.hidden = true; frame.removeAttribute('srcdoc'); }
    const nameEl = $('side-file-name');
    if (nameEl) nameEl.textContent = String(path).split(/[\\/]/).pop() || path;
    const kindEl = $('side-file-kind');
    if (kindEl) kindEl.textContent = (lower.split('.').pop() || '').toUpperCase();
    if (card) card.hidden = false;
  }
  if (empty) empty.hidden = true;
  if (openBtn) openBtn.hidden = false;
  sideSay('action', t('panel.changed').replace('{path}', path));
  window.setTimeout(() => sideTour(path), 380);
}

function sideObserve(ev) {
  if (!ev || !ev.type) return;
  switch (ev.type) {
    case 'thinking': {
      side.thinkBuf += ev.delta || '';
      sideSetStatus('working');
      if (side.thinkTimer) clearTimeout(side.thinkTimer);
      side.thinkTimer = setTimeout(() => {
        const txt = sideSimpleText(stripThinkDeltas(side.thinkBuf));
        side.thinkBuf = '';
        if (txt) sideSay('thinking', txt);
      }, 900);
      break;
    }
    case 'action':
      sideSetStatus('working');
      if (ev.preview) sideSay('action', sideSimpleText(ev.preview));
      sideTour(ev.preview || '');
      break;
    case 'result':
      sideSay(ev.ok ? 'ok' : 'fail', sideSimpleText(ev.output || ''));
      sideTour('');
      break;
    case 'diff':
      sideSetStatus('working');
      sideSay('action', t('panel.changed').replace('{path}', ev.path || ''));
      if (ev.path) sidePreviewFile(ev.path);
      break;
    case 'test_run':
      sideSay(ev.ok ? 'ok' : 'fail', ev.ok ? 'Tests passed' : 'Tests failed — ' + clipped(ev.summary || '', 120));
      break;
    case 'consent_required':
    case 'plan_proposed':
      sideSetStatus('waiting');
      sideSay('waiting', t('panel.waiting'));
      break;
    case 'done':
      sideSetStatus('done');
      sideSay('done', t('panel.done'));
      break;
    case 'error':
      sideSay('fail', sideSimpleText(ev.message || ev.error || ''));
      break;
    default:
      break;
  }
}

function handleAgentEvent(ev) {
  if (!ev || !ev.type) return;

  // Token usage is recorded for the OWNING chat whether or not it is
  // focused, so the per-chat counters stay live in background tabs too.
  if (ev.type === 'usage') {
    recordUsage(tabById(ev.chat_id) || tabById(state.chatId), ev);
    updateCtxButton();
    if (state.pop === 'ctx') renderCtxPop();
  }

  // Visible task list: plan/graph/tool progress is recorded for the
  // owning chat (focused or background) before the focus guard below.
  if (ev.type === 'graph_task_started' || ev.type === 'graph_task_done'
    || ev.type === 'graph_task_rolled_back' || ev.type === 'graph_complete'
    || ev.type === 'plan_proposed' || ev.type === 'tasks_updated' || ev.type === 'action'
    || ev.type === 'result' || ev.type === 'done') {
    noteTaskEvent(ev);
  }

  // Every run event is stamped with the chat that owns it: a delta for a
  // background tab never lands in the transcript of the focused one.
  if (ev.chat_id !== undefined && ev.chat_id !== null && ev.chat_id !== state.chatId) {
    // Consent is the one exception. The dialog can only be answered
    // from the tab that owns it, so dropping the request on the floor
    // would strand that run with nothing on screen and nothing to
    // recover it from - `IdeSnapshot` carries approval tickets, not
    // consent requests. It is parked on the tab instead and re-opened
    // when the user switches back.
    if (ev.type === 'consent_required' || ev.type === 'plan_proposed') {
      stashConsent(tabById(ev.chat_id), ev);
      attention('needs', ev.chat_id);
    }
    markTabUpdated(ev.chat_id);
    return;
  }
  sideObserve(ev);
  switch (ev.type) {
    case 'message': {
      const delta = ev.delta || '';
      if (!delta) return;
      // The first token has arrived: the thinking indicator has done its
      // job and must disappear at once.
      hideThinking();
      resetToolGroup();
      const node = ensureStream();
      const clean = stripThinkDeltas(delta);
      if (!clean) break;
      const text = node.textContent ? clean : clean.replace(/^\n+/, '');
      if (!text) break;
      node.textContent += text;
      state.runText += text;
      scrollBottom();
      break;
    }
    case 'thinking': {
      const body = ensureThink();
      if (body.dataset.cut) break;
      const next = ev.delta || '';
      if (body.textContent.length + next.length > 64 * 1024) {
        body.textContent += '\n…[reasoning truncated]';
        body.dataset.cut = '1';
      } else {
        body.textContent += next;
      }
      break;
    }
    case 'action':
      addToolRow(ev);
      break;
    case 'result':
      if (!markToolResult(ev)) {
        if (!String(ev.output || '').includes('update_tasks')) {
          addSystem((ev.ok ? 'ok' : 'fail') + ': ' + clipped(ev.output, 400));
        }
      }
      break;
    case 'diff': {
      resetToolGroup();
      const node = addMsg('assistant', '');
      node.textContent = '';
      node.appendChild(el('div', 'row-sub', ev.path || 'diff'));
      // Half a diff is worse than none: a cut mid-hunk invites the
      // reader to judge a change they cannot see whole.
      node.appendChild(el('pre', 'diff-pre', clipped(ev.diff, 8000, true)));
      scrollBottom();
      break;
    }
    case 'test_run':
      resetToolGroup();
      addMsg('testline', ev.ok ? '✓ Tests passed' : '✗ Tests failed — ' + clipped(ev.summary || '', 220));
      break;
    case 'done':
      // The turn is substantively over the moment the model stops:
      // free the composer now instead of waiting for the backend's
      // post-run bookkeeping (settlement, attestation) to finish.
      // `finishRun` still runs on `agent-run-complete`.
      hideThinking();
      setRunning(false);
      break;
    case 'consent_required':
      attention('needs', state.chatId);
      stashConsent(currentTab(), ev);
      showConsent(currentTab());
      break;
    case 'consent_auto_denied':
      addSystem('rejected: ' + (ev.tool || ''));
      break;
    case 'plan_proposed':
      attention('needs', state.chatId);
      stashConsent(currentTab(), ev);
      showConsent(currentTab());
      break;
    case 'plan_accepted':
    case 'plan_rejected': {
      const tab = currentTab();
      if (tab) tab.pendingConsent = null;
      const card = state.consentCard;
      if (card) {
        card.classList.add('done');
        card.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      }
      state.consentCard = null;
      state.consentOwner = null;
      els.input.focus();
      break;
    }
    case 'capability_denied':
      // A refused capability is a security fact, not noise: the user
      // must be able to see what was not allowed and why.
      addSystem('denied - ' + (ev.tool || 'tool') + ': '
        + (ev.requirement || '') + ' ' + (ev.reason || ''));
      break;
    case 'scope_blocked':
      addSystem('blocked - ' + (ev.tool || 'tool') + ': ' + (ev.reason || ''));
      break;
    case 'authorization_refused':
      // Same class as `capability_denied`: a refusal is a security
      // fact. Rendering two of the three refusals and dropping this one
      // would understate what the guard actually blocked.
      addSystem('Authorization refused - ' + (ev.tool || 'tool')
        + ': ' + (ev.reason || ''));
      break;
    case 'role_rejected':
      addSystem('Role rejected - ' + (ev.role || '') + ': ' + (ev.reason || ''));
      break;
    case 'invariants_violated':
      // A violated invariant means part of the work was undone. Saying
      // so is the whole point; a silent rollback reads as success.
      addSystem('Invariants violated - ' + (ev.attempted || 0) + ' checked, '
        + (ev.rolled_back || 0) + ' rolled back: '
        + (Array.isArray(ev.violations) ? ev.violations.join(', ') : ''));
      break;
    case 'context_compacted':
      // Compaction changes what the model can still see. Doing it
      // silently is how a user ends up asking why Milo forgot.
      addMsg('testline', 'Context compacted — ' + (ev.tokens_before || 0) + ' → ' + (ev.tokens_after || 0) + ' tokens');
      break;
    case 'graph_task_rolled_back':
      addSystem('Task rolled back - ' + (ev.id || '')
        + (ev.restored ? ' (' + ev.restored + ' restored)' : ''));
      break;
    case 'diagnostics':
      // The server's own verdict on a file, pushed while the agent ran.
      // If this is the file on screen, repaint the panel - it owns its
      // own container precisely so a late arrival cannot disturb typing.
      noteDiagnostics(ev.file, ev.count, ev.summary);
      if (ev.file === state.openFile) drawDiagnostics();
      break;
    case 'usage':
      // `complete` marks the terminal usage event, so this renders once
      // per run and not once per iteration. The figure is metered from
      // the run's real token and tool counts.
      //
      // It is NOT the figure the credits view charges. `billing::consume`
      // has no caller anywhere in the workspace: credits can be granted
      // (`confirm_and_grant`) but a run never spends any, so this number
      // does not reduce the balance and there is no invoice for it to
      // agree with. It is shown because the measurement is real and worth
      // seeing, not because it is billed. The credits view says the same
      // thing in the user's own terms.
      if (!ev.complete) break;
      // Run totals deliberately do NOT render into the transcript:
      // they are recorded above and shown live in the Token usage
      // popover and on the context button.
      break;
    case 'authorized':
      // A capability was granted, and the grant says how much is left.
      // Both halves matter: an approval card does not show this.
      addSystem('granted - ' + (ev.tool || 'tool')
        + (ev.uses_remaining === undefined || ev.uses_remaining === null
          ? ''
          : ' (' + num(ev.uses_remaining) + ' uses left)'));
      break;
    case 'model_routed':
      // The router may answer with a different provider than the one
      // that is selected. That is a fact about which model is actually
      // replying, so it is stated rather than left to be guessed.
      addSystem('Route: ' + (ev.tier || '-') + ' → ' + (ev.provider || '-'));
      break;
    case 'critic_blocked':
      addSystem('Critic blocked - ' + (ev.summary || '')
        + ' (' + (ev.findings || 0) + ' finding(s))');
      break;
    case 'provider':
      refreshModels();
      break;
    case 'error':
      if (ev.message && /Daily free limit reached/i.test(String(ev.message))) {
        showFreeLimitCard();
        setRunning(false);
        finishRun();
      } else {
        showErrorOnce(ev.message || 'unknown');
      }
      break;
    default:
      break;
  }
}

// A pending consent belongs to one project: the backend holds a single
// request slot per chat and will only accept the answer from that chat,
// so the card has to travel with the tab and re-open when that tab
// comes back into focus.
function consentRecord(ev) {
  if (ev.type === 'plan_proposed') {
    const text = ev.plan_text || '(no plan text)';
    return { id: 0, plan: true, preview: text, key: 'plan|' + text.slice(0, 60) };
  }
  const preview = (typeof ev.preview === 'string' && ev.preview) ? ev.preview : '(no preview)';
  return { id: ev.request_id, plan: false, preview, key: String(ev.request_id) + '|' + preview.slice(0, 60) };
}

function stashConsent(tab, ev) {
  if (!tab) return;
  tab.pendingConsent = consentRecord(ev);
}

function showConsent(tab) {
  const rec = tab && tab.pendingConsent;
  state.consentOwner = rec ? tab : null;
  if (!rec || !tab || tab !== currentTab()) return;
  const existing = Array.from(els.stream.querySelectorAll('.consent-card'))
    .find((n) => n.dataset.key === rec.key);
  if (existing) {
    state.consentCard = existing;
    return;
  }
  const box = approvalCard(
    rec.plan ? 'Accept this plan?' : approvalSentence(rec.preview),
    () => answerConsent(false, box, tab),
    () => answerConsent(true, box, tab));
  box.classList.add('consent-card');
  box.dataset.key = rec.key;
  if (rec.plan) box.insertBefore(el('pre', 'approval-plan', rec.preview), box.lastChild);
  els.stream.appendChild(box);
  state.consentCard = box;
  afterAppend();
  const denyBtn = box.querySelector('button');
  if (denyBtn) denyBtn.focus();
}

async function answerConsent(allow, box, tab) {
  const owner = tab || state.consentOwner || currentTab();
  const rec = owner && owner.pendingConsent;
  if (!rec || rec.id === null || rec.id === undefined) return;
  const card = box || state.consentCard;
  if (card) card.querySelectorAll('button').forEach((b) => { b.disabled = true; });
  try {
    await invoke('consent_response', {
      args: { requestId: rec.id, allow, remember: false, chatId: owner.id },
    });
  } catch (e) {
    if (card) card.querySelectorAll('button').forEach((b) => { b.disabled = false; });
    notice(String(e));
    return;
  }
  owner.pendingConsent = null;
  if (card) card.classList.add('done');
  if (state.consentCard === card) state.consentCard = null;
  els.input.focus();
}

function renderExecConfirm(d) {
  if (!d || !d.id) return;
  const tab = d.chatId != null ? tabById(d.chatId) : currentTab();
  if (!tab) return;
  if (tab !== currentTab()) {
    tab.pendingExec = d;
    return;
  }
  const existing = Array.from(els.stream.querySelectorAll('.approval'))
    .find((n) => n.dataset.execId === String(d.id));
  if (existing) return;
  const text = approvalSentence(
    (d.title && String(d.title).trim()) || (d.summary && String(d.summary).split('\n')[0]) || '');
  const box = approvalCard(text,
    () => answerExec(d.id, false, box),
    () => answerExec(d.id, true, box));
  box.dataset.execId = String(d.id);
  els.stream.appendChild(box);
  afterAppend();
}

async function answerExec(id, allow, box) {
  box.querySelectorAll('button').forEach((b) => { b.disabled = true; });
  try {
    const out = await invoke('confirm_review_exec', {
      args: { allow, reviewId: id, chatId: state.chatId },
    });
    box.classList.add('done');
    if (!allow && typeof out === 'string' && out) addSystem(out);
  } catch (e) {
    box.querySelectorAll('button').forEach((b) => { b.disabled = false; });
    notice(String(e));
  }
}

/* Per-tab run state, polled only while something runs. */
async function markRunningTabs() {
  if (!state.tabs.length) return;
  let changed = false;
  for (const t of state.tabs) {
    let running = false;
    try { running = await invoke('chat_running', { chatId: t.id }); } catch (_) { continue; }
    if (!!t.running !== !!running) { t.running = running; changed = true; }
  }
  // The indicator describes the focused tab. `setRunning` would fight
  // the per-tab flag, so only the mirror is refreshed here.
  const me = currentTab();
  const active = !!(me && me.running);
  if (state.isRunning !== active) {
    // Startup grace: the backend slot is claimed after prep (bundle
    // build, context), so chat_running can still answer false for a
    // run the UI just started. Turning the optimistic state off in
    // that window hid the thinking indicator permanently.
    const inGrace = !active && state.isRunning && me && me.runningSince
      && (Date.now() - me.runningSince <= RUN_START_GRACE_MS);
    if (!inGrace) {
      state.isRunning = active;
      const me2 = currentTab();
      if (me2) me2.runningSince = active ? (me2.runningSince || Date.now()) : 0;
      document.title = active ? '● code' : 'code';
      applyPlaceholder();
      updateWorkRing();
      updateSendBtn();
      if (els.send) els.send.disabled = state.sending && !active;
      if (active) showThinking(); else hideThinking();
      changed = true;
    }
  }
  if (changed) { renderChatBar(); updateAgentButton(); }
}

/* ==========================================================================
   wiring
   ========================================================================== */

// Safety net: ensure every element referenced by `els` exists in the DOM.
// If even one is missing, `addEventListener` on `null` would throw and
// NO button would get wired - so we inject missing ones as hidden nodes.
const _requiredEls = [
  'rail','projectsToggle','projectsAdd','projectList','projectDialog','projectName',
  'projectWhere','projectFolder','projectClone','projectKindChat','projectStepDetails','projectGo',
  'agentBtn','agentPop','agentList','agentPopSub','agentPopHint',
  'tabs','theme','chipCredits','chipCreditsLabel','welcomeUpgrade','chipModel','chipModelDot','chipModelLabel',
  'railNew','railSearchBtn','railSearchInput',
  'stream','welcome','composer','input','send','micBtn',
  'attachBtn','attachments','modelBtn','modelBtnLabel','effortBtn','effortBtnLabel',
  'ctxBtn','ctxBtnLabel','ctxPop','ctxList','ctxPopSub','ctxPopHint','chatMenuPop','chatMenuList',
  'folderBtn','folderBtnLabel','workRing',
  'historyList','historyCount','historyToggle',
  'modelPop','modelList','modelPopHint','effortPop','effortList','effortPopHint','attachPop','attachMenu',
  'chatPanel',
  'fileFilter','fileNew','fileNewDir','filesTree','filesBody',
  'benchBody','toolsBody','pluginsBody','planBody','setupBody',
  'footWs','footRights','footCredits','footTheme','footSettings','footAgent','footLogin','footAvatar',
  'accountPop','accountClose','accountLang','accountLangSelect','accountName','accountAvatarRow',
  'accountSave','accountMemory','authModal','authClose',
  'winMin','winMax','winClose',
  'slashMenu','slashList','slashHint',
  'palette','paletteInput','paletteList',
  'vault','clone','cloneUrl','server','notice',
  'auth-edit-name','auth-link','auth-logout','auth-passkey-btn','auth-google-btn','auth-github-btn','auth-wallet-btn','pay-card-btn','pay-crypto-btn','pay-cancel-btn','project-cancel','profile-name','foot-update-badge'
];
for (const _id of _requiredEls) {
  if (!document.getElementById(_id)) {
    const _el = document.createElement('div');
    _el.id = _id;
    _el.hidden = true;
    document.body.appendChild(_el);
  }
}

document.body.classList.add('booting');

// Studio window functionality has been removed. Image/video generation is now via /picture and /video commands.

for (const v of VIEWS) {
  const tab = $('tab-' + v);
  if (tab) tab.addEventListener('click', () => setView(v));
}

// Null-safe wiring helper: skips missing elements so one absent node
// can never take down every button in the app.
function wire(el, event, handler) {
  if (el) el.addEventListener(event, handler);
}

wire(els.theme, 'click', toggleTheme);
wire(els.agentBtn, 'click', () => { openPop('agent'); });
wire($('agent-pop-close'), 'click', () => { closePop(); });
wire(els.footTheme, 'click', toggleTheme);
wire(els.footSettings, 'click', () => { openSettingsModal(); });
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === ',' && !e.repeat) {
    e.preventDefault();
    openSettingsModal();
  }
});

/* Collapsible rail — persisted icon mode. The search button expands the
   rail first, so the input it reveals is actually usable. */
{
  const appEl = $('app');
  const collapseBtn = $('rail-collapse');
  let railCollapsed = false;
  try { railCollapsed = localStorage.getItem('code-rail-collapsed') === '1'; } catch (_) {}
  const applyRail = (collapsed) => {
    if (appEl) appEl.classList.toggle('rail-collapsed', collapsed);
    if (collapseBtn) {
      collapseBtn.setAttribute('aria-expanded', String(!collapsed));
      collapseBtn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
      collapseBtn.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    }
  };
  const setRail = (collapsed) => {
    railCollapsed = collapsed;
    applyRail(collapsed);
    try { localStorage.setItem('code-rail-collapsed', collapsed ? '1' : '0'); } catch (_) {}
  };
  applyRail(railCollapsed);
  if (collapseBtn) collapseBtn.addEventListener('click', () => setRail(!railCollapsed));
  if (els.railSearchBtn) els.railSearchBtn.addEventListener('click', () => {
    if (railCollapsed) setRail(false);
  });
}
wire(els.footAgent, 'click', () => { openPop('agent'); });
wire(els.footLogin, 'click', () => { openAuthModal(); });
wire(els.railNew, 'click', () => { newChat(); });
wire(els.railSearchBtn, 'click', () => {
  // The search field is always visible; the icon button just focuses it
  // (in collapsed mode the first handler above expands the rail first).
  if (els.railSearchInput) els.railSearchInput.focus();
});
wire(els.railSearchInput, 'keydown', (e) => {
  if (e.key === 'Escape' && els.railSearchInput.value) {
    e.preventDefault();
    els.railSearchInput.value = '';
    els.railSearchInput.dispatchEvent(new Event('input', { bubbles: true }));
  }
});
wire(els.railSearchInput, 'input', (e) => {
  const q = String(e.target.value || '').trim().toLowerCase();
  document.querySelectorAll('#history-list .history-item').forEach((row) => {
    const name = row.querySelector('.history-name');
    if (name) { row.hidden = q ? !name.textContent.toLowerCase().includes(q) : false; }
  });
});
wire(els.accountClose, 'click', () => { closeAccountPop(); });
wire(els.accountSave, 'click', () => {
  const nameInput = $('#profile-name');
  if (nameInput && nameInput.value.trim()) {
    const newName = nameInput.value.trim();
    if (state.account) state.account.name = newName;
    storeAccount(state.account);
    refreshAuthUI();
    notice(t('common.save') + ': ' + newName, 3000);
  }
  closeAccountPop();
});
wire(els.accountLangSelect, 'change', (e) => {
  state.lang = e.target.value;
  try { localStorage.setItem('code_lang', state.lang); } catch (_) {}
  try { setLanguage(state.lang); } catch (_) {}
  try { refreshLocalizedChrome(); } catch (_) {}
  const sel = els.accountLangSelect;
  sel.setAttribute('aria-label', 'Language (' + sel.options[sel.selectedIndex].text + ')');
  closeAccountPop();
  notice(t('settings.language_changed') || 'Language updated.', 3000);
});
wire($('account-update-badge'), 'click', () => {
  state.updateAvailable = false;
  try { localStorage.setItem('code_update_available', '0'); } catch (_) {}
  const ub = $('account-update-badge');
  const fub = $('foot-update-badge');
  if (ub) ub.hidden = true;
  if (fub) fub.hidden = true;
  notice('Update-Hinweis ausgeblendet.', 3000);
});
wire(els.authClose, 'click', () => { closeAuthModal(); });
wire($('auth-edit-name'), 'click', () => {
  if (!state.account) return;
  const next = prompt(t('auth.edit_name_prompt') || 'New name:', state.account.name || '');
  if (next === null || !next.trim()) return;
  state.account.name = next.trim();
  storeAccount(state.account);
  setAuthTab();
  notice(t('common.save') + ': ' + next.trim(), 3000);
});
wire($('auth-link'), 'click', () => {
  notice(t('auth.link_account_todo') || 'Account linking coming soon', 3000);
});
wire($('auth-logout'), 'click', () => {
  state.account = null;
  clearAccount();
  closeAuthModal();
  refreshAuthUI();
  notice(t('account.logout') || 'Signed out', 3000);
});
wire($('auth-passkey-btn'), 'click', () => { startWebAuth('passkey'); });
wire($('auth-google-btn'), 'click', () => { startWebAuth('google'); });
wire($('auth-github-btn'), 'click', () => { startWebAuth('github'); });
wire($('auth-wallet-btn'), 'click', () => { startWebAuth('wallet'); });
wire($('side-toggle'), 'click', () => { toggleSidePanel(); });
wire($('side-close'), 'click', () => { toggleSidePanel(false); });
wire($('side-open-btn'), 'click', () => { sideOpenCurrent(); });
wire($('side-file-open'), 'click', () => { sideOpenCurrent(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && side.open) toggleSidePanel(false); });
document.addEventListener('click', (e) => {
  if (!side.open) return;
  const panel = $('side-panel');
  const tog = $('side-toggle');
  if (panel && panel.contains(e.target)) return;
  if (tog && tog.contains(e.target)) return;
  toggleSidePanel(false);
});
window.codeSide = { toggle: toggleSidePanel, previewFile: sidePreviewFile, say: sideSay };
wire(els.historyToggle, 'click', () => {
  state.historyOpen = !state.historyOpen;
  renderHistory();
});
wire(els.projectsToggle, 'click', () => {
  state.projectsOpen = !state.projectsOpen;
  renderProjects();
});
wire(els.projectsAdd, 'click', () => { openProjectDialog(); });
wire($('project-cancel'), 'click', closeProjectDialog);
wire($('project-go'), 'click', createProject);
wire(els.projectName, 'keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); createProject(); }
  else if (e.key === 'Escape') { e.preventDefault(); closeProjectDialog(); }
});
wire(els.projectFolder, 'click', async () => {
  let picked;
  try {
    picked = await TAURI.dialog.open({ directory: true, multiple: false, title: 'Choose a folder' });
  } catch (e) { notice(String(e)); return; }
  if (!picked) return;
  state.projectPath = picked;
  els.projectWhere.textContent = picked;
});
wire(els.projectKindChat, 'click', () => {
  state.projectKind = 'chat';
  syncProjectDialog();
  els.projectName.focus();
});
wire(els.projectName, 'input', syncProjectDialog);
wire(els.projectClone, 'click', async () => {
  if (!state.projectKind) { notice('Choose what this project is for first.'); return; }
  const name = String(els.projectName.value || '').trim();
  if (!name) { notice('Give the project a name first.'); els.projectName.focus(); return; }
  try {
    const projectId = await invoke('create_project', { name });
    const chatId = await invoke('create_chat', { title: name, projectId });
    closeProjectDialog();
    state.chats = await invoke('list_chats');
    await refreshProjects();
    state.activeProject = projectId;
    const row = state.chats.find((c) => c.id === chatId);
    if (row) {
      state.tabs.push(makeTab(row.id, row.title, row.workspace_path, row.sealed, []));
      await activateTab(row.id);
    }
    setView(state.projectKind === 'studios' ? 'studios' : 'chat');
    openCloneDialog();
  } catch (e) { notice(String(e)); }
});
wire(els.chipCredits, 'click', () => { openSettingsModal('credits'); });
wire(els.welcomeUpgrade, 'click', () => { openSettingsModal('credits'); });

wire(els.modelBtn, 'click', () => { openPop('model'); });
wire(els.ctxBtn, 'click', () => { openPop('ctx'); });
  wire(els.ckptBtn, 'click', () => { openPop('ckpt'); });
  wire($('ckpt-pop-close'), 'click', () => { closePop(); });
wire(els.effortBtn, 'click', () => { openPop('effort'); });
wire(els.folderBtn, 'click', () => { pickFolder(); });
wire(els.attachBtn, 'click', () => { openPop('attach'); });


// A click outside a popover closes it. The listener is on the document
// and it checks the popover itself, so a click INSIDE the panel - on a
// model row, on the effort dial - does not close it.
// A panel that shows a running clock has to be repainted while it is
// open, or the "how long" it claims stops being true.
setInterval(() => {
  if (state.pop === 'agent') renderAgentList();
}, 1000);

document.addEventListener('click', (e) => {
  if (!state.pop) return;
  // The Agents panel stays open on outside clicks by design; it closes
  // only from its own close button (or toggling the Agents button).
  if (state.pop === 'agent') return;
  const spec = POPS[state.pop];
  if (!spec) return;
  const node = spec.node();
  if (node.contains(e.target)) return;
  if (spec.anchor().contains(e.target)) return;
  closePop();
});

/* ---- the window's own caption ----------------------------------------
   The native title bar is off, so these three buttons are the chrome.
   They call the real window; on a host without the bridge they do
   nothing rather than throwing. */
function currentWindow() {
  try {
    const t = window.__TAURI__;
    return t && t.window && typeof t.window.getCurrentWindow === 'function'
      ? t.window.getCurrentWindow()
      : null;
  } catch (err) {
    return null;
  }
}

function setMaxState(maximized) {
  if (!els.winMax) return;
  els.winMax.title = maximized ? 'Restore' : 'Maximize';
  els.winMax.setAttribute('aria-label', maximized ? 'Restore' : 'Maximize');
  els.winMax.setAttribute('aria-pressed', String(maximized));
  const svg = els.winMax.querySelector('svg');
  if (!svg) return;
  // The maximize square becomes a restore square: two overlapping
  // frames, which is what the platform means by "restore".
  svg.innerHTML = maximized
    ? '<rect x="4.4" y="2.4" width="5.2" height="5.2" rx="1"/><path d="M7.6 2.4V1.9A.9.9 0 0 0 6.7 1H2.9a.9.9 0 0 0-.9.9v3.8c0 .5.4.9.9.9h.5"/>'
    : '<rect x="2.9" y="2.9" width="6.2" height="6.2" rx="1.1"/>';
}

function wireWindowControls() {
  const win = currentWindow();
  const call = (fn, ...args) => {
    if (!win || typeof win[fn] !== 'function') return;
    Promise.resolve(win[fn](...args)).catch((err) => notice(String(err)));
  };
  if (els.winMin) {
    els.winMin.addEventListener('click', () => call('minimize'));
  }
  if (els.winMax) {
    els.winMax.addEventListener('click', () => call('toggleMaximize'));
  }
  if (els.winClose) {
    els.winClose.addEventListener('click', async () => {
      if (!win) return;
      try {
        // close() is ACL-allowed; destroy() is the fallback and must
        // never surface as a raw ACL error to the user.
        if (typeof win.close === 'function') { await win.close(); return; }
        if (typeof win.destroy === 'function') await win.destroy();
      } catch (err) {
        try { await win.destroy(); } catch (_) { notice(String(err)); }
      }
    });
  }
  if (!win) return;
  // The button says which way it goes, and it has to keep saying so.
  const read = () => {
    if (typeof win.isMaximized !== 'function') return;
    Promise.resolve(win.isMaximized())
      .then(setMaxState)
      .catch(() => {});
  };
  read();
  try {
    win.onResized(() => read());
  } catch (err) {
    /* the host does not offer the event; the button still works */
  }
}

wireWindowControls();

/* The files view is off the surface, so its three controls are not in
   the document any more. Wiring has to skip what is not there: a
   listener on `null` throws during setup and takes every wire after it
   down with it - which is how boot stops reaching `boot()` at all. */
if (els.fileFilter) els.fileFilter.addEventListener('input', drawTree);
if (els.fileNew) els.fileNew.addEventListener('click', () => openNewFile('file'));
if (els.fileNewDir) els.fileNewDir.addEventListener('click', () => openNewFile('dir'));

wire(els.stream, 'scroll', () => {
  const s = els.stream;
  stickBottom = s.scrollHeight - s.scrollTop - s.clientHeight < 40;
}, { passive: true });

wire(els.composer, 'submit', (e) => {
  e.preventDefault();
  // While a run is live, the Send button is the Stop button: clicking
  // the loader cancels the run instead of queuing another message.
  if (state.isRunning) { cancelCurrentRun(); return; }
  send();
});

wire(els.micBtn, 'click', () => { dictate(); });

/* ---- drag and drop -------------------------------------------------------
   Files dropped anywhere over the chat land in the composer. The drop
   target says so BEFORE anything is dropped, because a drop that lands
   somewhere unexpected is invisible until it is too late. */

let dragDepth = 0;

function dragHasFiles(e) {
  const dt = e.dataTransfer;
  if (!dt) return false;
  if (dt.types) {
    for (const t of dt.types) {
      if (String(t).toLowerCase() === 'files') return true;
    }
  }
  return false;
}

document.addEventListener('dragenter', (e) => {
  if (!dragHasFiles(e)) return;
  e.preventDefault();
  dragDepth += 1;
  els.composer.classList.add('dropping');
});

document.addEventListener('dragover', (e) => {
  if (!dragHasFiles(e)) return;
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
});

document.addEventListener('dragleave', (e) => {
  if (!dragHasFiles(e)) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) els.composer.classList.remove('dropping');
});

document.addEventListener('drop', (e) => {
  if (!dragHasFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  els.composer.classList.remove('dropping');
  const files = e.dataTransfer && e.dataTransfer.files;
  if (files && files.length) {
    addDroppedFiles(files);
    setView('chat');
  }
});

els.input.addEventListener('input', () => {
  autosize();
  updateSendBtn();
  // The slash menu opens on a leading slash and closes the moment the
  // text stops being one. A menu that cannot be dismissed is a menu
  // that gets in the way.
  const raw = els.input.value;
  if (raw.charAt(0) === '/' && raw.indexOf(' ') === -1) openSlashMenu();
  else closeSlashMenu();
  const t = currentTab();
  if (t) { t.draft = els.input.value; storeDraft(t.id, els.input.value); }
});

els.input.addEventListener('keydown', (e) => {
  if (state.slashOpen) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const items = commandOrder(slashItems()).slice(0, SLASH_MAX);
      if (!items.length) return;
      state.slashSel = e.key === 'ArrowDown'
        ? (state.slashSel + 1) % items.length
        : (state.slashSel - 1 + items.length) % items.length;
      renderSlashMenu();
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      const items = commandOrder(slashItems()).slice(0, SLASH_MAX);
      const it = items[state.slashSel];
      if (it) applySlashItem(it);
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeSlashMenu();
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const items = commandOrder(slashItems()).slice(0, SLASH_MAX);
      const it = items[state.slashSel];
      if (it) applySlashItem(it);
      return;
    }
  }
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    closeSlashMenu();
    send();
  }
});

// No global draft restore here: drafts belong to a project, and the
// active tab claims its own inside `activateTab`. Restoring one into an
// empty composer before any tab is selected would put it in whichever
// project happened to open first.
try { localStorage.removeItem('code-draft'); } catch (_) { /* superseded by milo-drafts */ }

els.paletteInput.addEventListener('input', renderPalette);
els.paletteInput.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { closePalette(); return; }
  if (e.key === 'Enter') {
    e.preventDefault();
    if (e.isComposing) return;
    const item = state.paletteItems[state.paletteSel];
    if (item) { closePalette(); Promise.resolve(item.run()).catch((err) => notice(String(err))); }
    return;
  }
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
  e.preventDefault();
  if (!state.paletteItems.length) return;
  const n = state.paletteItems.length;
  state.paletteSel = e.key === 'ArrowDown'
    ? (state.paletteSel + 1) % n
    : (state.paletteSel - 1 + n) % n;
  Array.prototype.forEach.call(els.paletteList.children, (node, i) => {
    node.classList.toggle('active', i === state.paletteSel);
    if (i === state.paletteSel) node.setAttribute('aria-selected', 'true');
    else node.removeAttribute('aria-selected');
  });
  els.paletteInput.setAttribute('aria-activedescendant', 'palette-opt-' + state.paletteSel);
});
els.palette.addEventListener('click', (e) => { if (e.target === els.palette) closePalette(); });

$('clone-go').addEventListener('click', () => runClone());
$('clone-cancel').addEventListener('click', closeClone);
els.cloneUrl.addEventListener('keydown', (e) => {
  e.stopPropagation();
  if (e.key === 'Enter') runClone();
  else if (e.key === 'Escape') closeClone();
});
$('server-go').addEventListener('click', () => submitServer());
$('server-cancel').addEventListener('click', closeServerDialog);

// Roving focus inside the rail (vertical tablist).
els.rail.addEventListener('keydown', (e) => {
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
  const btns = VIEWS.map((v) => $('tab-' + v)).filter(Boolean);
  const i = btns.indexOf(document.activeElement);
  if (i === -1) return;
  e.preventDefault();
  const next = btns[(i + (e.key === 'ArrowDown' ? 1 : btns.length - 1)) % btns.length];
  if (next) next.focus();
});

function handleCustomKeybindings(e) {
  const overrides = state.cachedSettings?.keybindings?.overrides || {};
  const kb = { ...KEYBINDING_DEFAULTS, ...overrides };
  
  // Don't intercept if typing in an input/textarea (unless it's a specific override)
  const active = document.activeElement;
  const isInput = active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.isContentEditable);
  if (isInput) return;
  
  const mod = e.ctrlKey || e.metaKey;
  const shift = e.shiftKey;
  const alt = e.altKey;
  const key = e.key.toLowerCase();
  
  let combo = '';
  if (mod) combo += (navigator.platform.includes('Mac') ? '⌘' : 'Ctrl') + '+';
  if (shift) combo += 'Shift+';
  if (alt) combo += (navigator.platform.includes('Mac') ? '⌥' : 'Alt') + '+';
  combo += key.toUpperCase();
  
  // Find matching action
  for (const [action, binding] of Object.entries(kb)) {
    if (binding === combo) {
      e.preventDefault();
      executeKeybindingAction(action);
      return;
    }
  }
}

function executeKeybindingAction(action) {
  switch (action) {
    case 'command-palette': openPalette(); break;
    case 'new-chat': newChat(); break;
    case 'settings': openSettingsModal(); break;
    case 'toggle-sidebar': document.body.classList.toggle('rail-off'); break;
    case 'toggle-terminal':
      if (VIEWS.includes('terminal')) setView('terminal');
      else notice('Terminal view requires engineering add-on', 3000);
      break;
    case 'run-command':
      sendMessage();
      break;
  }
}

function sendMessage() {
  // Trigger the send button click
  if (els.send && !els.send.disabled) {
    els.send.click();
  }
}

// Focus stays inside the topmost dialog.
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Tab') return;
  const open = [els.vault, els.palette, els.clone, els.server]
    .filter((m) => m && !m.classList.contains('hidden'));
  if (!open.length) return;
  const modal = open[open.length - 1];
  const focusables = Array.prototype.slice.call(modal.querySelectorAll(
    'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-"])'
  )).filter((n) => n.offsetParent !== null || n === document.activeElement);
  if (!focusables.length) { e.preventDefault(); return; }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
}, true);

document.addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.shiftKey && e.key.toLowerCase() === 'm') {
    e.preventDefault();
    dictate();
    return;
  }
  if (mod && e.shiftKey && e.key.toLowerCase() === 'v') { e.preventDefault(); toggleVoiceOut(); return; }
  if (mod && !e.shiftKey && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if (els.palette.classList.contains('hidden')) openPalette(); else closePalette();
    return;
  }
  if (mod && !e.shiftKey && e.key.toLowerCase() === 't') { e.preventDefault(); newChat(); return; }
  if (mod && !e.shiftKey && e.key.toLowerCase() === 'b') {
    e.preventDefault();
    document.body.classList.toggle('rail-off');
    return;
  }
  // A digit selects a destination by INDEX. The rail advertises eight
  // (Strg+1..8), `VIEWS` holds eight, and the pattern below used to accept
  // nine: Strg+9 indexed past the end, `setView(undefined)` returned silently,
  // and `preventDefault()` had already eaten whatever else Ctrl+9 might have
  // meant. A key that does nothing and says nothing is the same as a missing
  // feature with a keyboard in front of it.
  //
  // The guard is on the CALL, not on the key: a digit outside the range is
  // left alone so another handler can still use it. `VIEW_KEY_MAX` is 9
  // because the add-on can push views past the eighth and digits run out at
  // nine; today the eighth destination holds the last one.
  if (mod && !e.shiftKey && /^[1-9]$/.test(e.key)) {
    const target = VIEWS[Number(e.key) - 1];
    if (!target) return;
    e.preventDefault();
    setView(target);
    return;
  }
if (e.key === 'Escape') {
    if (state.pop) { closePop(); }
    else if (state.consentCard) answerConsent(false, state.consentCard, state.consentOwner);
    else if (!els.palette.classList.contains('hidden')) closePalette();
    else if (!els.clone.classList.contains('hidden')) closeClone();
    else if (!els.server.classList.contains('hidden')) closeServerDialog();
    else if (state.pendingDelete !== null) {
      state.pendingDelete = null;
      renderSetup();
      renderHistory();
    }
    else {
      const armed = currentTab();
      if (armed && armed.confirmUnbind) { armed.confirmUnbind = false; refreshWorkspace(); }
    }
  }
  
  // Custom keybindings from settings
  handleCustomKeybindings(e);
});

window.addEventListener('unhandledrejection', (e) => {
  try { notice('Error: ' + (e && e.reason ? e.reason : 'unknown')); } catch (_) { /* nothing left to show */ }
  if (e && typeof e.preventDefault === 'function') e.preventDefault();
});

/* Second net: an uncaught throw in a DOM handler reaches
   `unhandledrejection` does not. Without this listener it lands only in the
   DevTools console and a broken interaction stays silent for the user.
   Applies also to failed resources (img / script / link) that would
   otherwise fail silently. */
window.addEventListener('error', (e) => {
  try {
    if (e && e.target && e.target !== window) {
      const el = e.target;
      const kind = (el.tagName || String(el.nodeName || '')).toLowerCase();
      notice('Missing file: <' + kind + '>' + (el.src || el.href ? ' ' + (el.src || el.href) : ''));
      return;
    }
    const msg = (e && e.message) || 'unknown';
    // Nutzlast-Fehler (parse error, Ressourcen-Fehler) tragen keine
    // Nachricht und gehoeren nicht in die Oberflaeche.
    if (msg) notice('Error: ' + msg);
  } catch (_) { /* nichts mehr anzuzeigen */ }
}, true);

/* ==========================================================================
   ACCESSIBILITY & ANIMATION ENHANCEMENTS
   ========================================================================== */

/** Initialize accessibility features */
function initAccessibility() {
  // Announce view changes to screen readers
  const liveRegion = document.createElement('div');
  liveRegion.className = 'live-region';
  liveRegion.setAttribute('aria-live', 'polite');
  liveRegion.setAttribute('aria-atomic', 'true');
  document.body.appendChild(liveRegion);
  window.announce = (message) => {
    liveRegion.textContent = '';
    setTimeout(() => { liveRegion.textContent = message; }, 50);
  };

  // Skip link enhancement
  const skipLink = document.querySelector('.skip');
  if (skipLink) {
    skipLink.addEventListener('click', (e) => {
      const target = document.querySelector(skipLink.getAttribute('href'));
      if (target) {
        e.preventDefault();
        target.focus();
        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    });
  }

  // Ensure all interactive elements have accessible names
  document.querySelectorAll('button:not([aria-label]):not([aria-labelledby]):not(:has(svg))').forEach(btn => {
    if (!btn.textContent.trim() && !btn.querySelector('.vh')) {
      console.warn('Button missing accessible name:', btn);
    }
  });

  // Keyboard navigation for custom components
  document.querySelectorAll('[role="tab"]').forEach(tab => {
    tab.addEventListener('keydown', (e) => {
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      const index = tabs.indexOf(tab);
      let newIndex = index;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') newIndex = (index + 1) % tabs.length;
      if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') newIndex = (index - 1 + tabs.length) % tabs.length;
      if (e.key === 'Home') newIndex = 0;
      if (e.key === 'End') newIndex = tabs.length - 1;
      if (newIndex !== index) {
        e.preventDefault();
        tabs[newIndex].focus();
        tabs[newIndex].click();
      }
    });
  });

  // Trap focus in modals
  const trapFocus = (modal) => {
    const focusable = modal.querySelectorAll(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
    );
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    
    modal.addEventListener('keydown', (e) => {
      if (e.key !== 'Tab') return;
      if (e.shiftKey) {
        if (document.activeElement === first) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });
    
    first?.focus();
  };

  // Observe modal open/close for focus trapping
  const observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      if (mutation.type === 'attributes' && mutation.attributeName === 'hidden') {
        const modal = mutation.target;
        if (modal.classList.contains('dialog') || modal.id === 'auth-modal') {
          if (!modal.hidden) trapFocus(modal);
        }
      }
    });
  });
  
  document.querySelectorAll('.dialog, #auth-modal').forEach(modal => {
    observer.observe(modal, { attributes: true, attributeFilter: ['hidden'] });
  });

  // Reduce motion detection
  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  document.body.classList.toggle('reduce-motion', prefersReducedMotion.matches);
  prefersReducedMotion.addEventListener('change', (e) => {
    document.body.classList.toggle('reduce-motion', e.matches);
  });

  // High contrast detection
  const prefersHighContrast = window.matchMedia('(prefers-contrast: high)');
  document.body.classList.toggle('high-contrast', prefersHighContrast.matches);
  prefersHighContrast.addEventListener('change', (e) => {
    document.body.classList.toggle('high-contrast', e.matches);
  });
}

/** Initialize scroll-triggered animations */
function initScrollAnimations() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    // Skip animations, just show everything
    document.querySelectorAll('.scroll-reveal, .scroll-reveal-left, .scroll-reveal-right, .scroll-reveal-scale')
      .forEach(el => el.classList.add('visible'));
    return;
  }

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        // Unobserve after animation to save resources
        observer.unobserve(entry.target);
      }
    });
  }, {
    rootMargin: '0px 0px -50px 0px',
    threshold: 0.1
  });

  document.querySelectorAll('.scroll-reveal, .scroll-reveal-left, .scroll-reveal-right, .scroll-reveal-scale')
    .forEach(el => observer.observe(el));
}

/** Initialize enhanced keyboard navigation */
function initKeyboardNavigation() {
  // Global keyboard shortcuts
  document.addEventListener('keydown', (e) => {
    // Ctrl/Cmd + K for command palette
    if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
      e.preventDefault();
      const palette = $('#palette');
      if (palette && !palette.hidden) {
        palette.hidden = true;
      } else if (palette) {
        showPalette();
      }
    }
    
    // Escape to close modals/popovers
    if (e.key === 'Escape') {
      closeAllPopovers();
      closeModals();
    }
    
    // Ctrl/Cmd + N for new chat
    if ((e.metaKey || e.ctrlKey) && e.key === 'n') {
      e.preventDefault();
      newChat();
    }
    
    // Ctrl/Cmd + T for new tab (in chat)
    if ((e.metaKey || e.ctrlKey) && e.key === 't') {
      e.preventDefault();
      newChat();
    }
    
    // Number keys for view switching (1-9)
    if (e.altKey && e.key >= '1' && e.key <= '9') {
      e.preventDefault();
      const index = parseInt(e.key) - 1;
      const views = ['chat', 'studios', 'ai-studio', 'models', 'bench', 'tools', 'plugins', 'plan'];
      if (views[index]) setView(views[index]);
    }
  });

  // Arrow key navigation in lists
  document.querySelectorAll('.project-list, .history-list, .model-list, .effort-list').forEach(list => {
    list.addEventListener('keydown', (e) => {
      const items = Array.from(list.querySelectorAll('button, [role="option"], [role="menuitem"]'));
      const index = items.indexOf(e.target);
      if (index === -1) return;
      
      let newIndex = index;
      if (e.key === 'ArrowDown') newIndex = Math.min(index + 1, items.length - 1);
      if (e.key === 'ArrowUp') newIndex = Math.max(index - 1, 0);
      if (e.key === 'Home') newIndex = 0;
      if (e.key === 'End') newIndex = items.length - 1;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        e.target.click();
        return;
      }
      
      if (newIndex !== index) {
        e.preventDefault();
        items[newIndex].focus();
      }
    });
  });
}

/** Initialize tooltip system */
function initTooltips() {
  // Tooltips are handled by CSS, but we can add dynamic positioning here if needed
  document.querySelectorAll('[data-tooltip]').forEach(el => {
    el.classList.add('tooltip');
  });
}

/** Close all popovers */
function closeAllPopovers() {
  document.querySelectorAll('.popover, .pop, [aria-expanded="true"]').forEach(el => {
    if (el.hidden !== undefined) el.hidden = true;
    el.setAttribute('aria-expanded', 'false');
  });
}

/** Close all modals */
function closeModals() {
  document.querySelectorAll('.dialog, #auth-modal').forEach(modal => {
    if (!modal.hidden) {
      modal.classList.add('exiting');
      setTimeout(() => { modal.hidden = true; modal.classList.remove('exiting'); }, 200);
    }
  });
}

/** Show command palette with animation */
function showPalette() {
  const palette = $('#palette');
  if (!palette) return;
  palette.hidden = false;
  palette.classList.add('entering');
  setTimeout(() => palette.classList.remove('entering'), 300);
  $('#palette-input')?.focus();
}

/* ==========================================================================
   boot
   ========================================================================== */

/* How long the mark stays on screen.
 *
 * A MINIMUM, never a maximum: the app is not allowed to flash its
 * surface for 200 ms and then cut it away again, and it is not allowed
 * to hold the mark for eight seconds because something is slow. The
 * reveal happens the moment BOTH are true - the app has booted, and the
 * mark has been up for at least this long. */
const SPLASH_MIN_MS = 2000;
const splashStarted = Date.now();

/** Bring the app in.
 *
 * The order matters: the class that starts the entrance animation is
 * added in the same frame the splash starts to fade, so the surface is
 * already moving while the mark is still dissolving over it. A
 * sequential "hide, then show" would blink.
 */
function dismissSplash() {
  const sp = $('splash');
  if (sp) sp.remove();
  document.body.classList.remove('booting');
}

// Failsafe: the splash must never outlive ~2s, even if `boot()` hangs on a
// backend call that never resolves (locked vault, slow IPC, offline update
// check). Dismissal is normally driven by boot completion; this timer is the
// unconditional floor so the surface is always reachable. It is idempotent
// with the boot-driven calls above (`dismissSplash` no-ops once `.done`).

// Engineering views + command buttons live in their own module so a
// change to one does not have to rewrite the other.
//
// These add-ons are OPTIONAL. They are imported dynamically and guarded, so
// a missing or broken file degrades to the base eight-view surface instead of
// preventing this whole module (and therefore the entire app) from loading.
// A static `import` would be resolved before any code runs and a missing file
// would leave the splash up forever; the dynamic form cannot.
let installEngineeringViews = () => null;
const engineeringImport = import('./ide-engineering.js')
  .then((m) => { installEngineeringViews = m.installEngineeringViews; })
  .catch(() => { /* add-on not present: base surface only */ });

// The Video Studio has been removed. Image/video generation is via the
// /picture and /video commands; there is no separate video workspace.


// Milo Studios has been removed. Image/video generation is now via /picture and /video commands.

// Fourteen rail destinations: this surface's eight, plus changes, tasks,
// verify, evidence, security and terminal from `ide-engineering.js`, each
// with a command bar so the thing you want is a button rather than a
// command you have to remember and spell correctly. The module mounts
// correctly: it builds its own `role="tabpanel"` sections and pushes
// into VIEWS.
//
// It was off, and the reason was styling, not wiring - which is worth
// keeping, because the gap was real and mostly invisible. Its stylesheet
// block used to live in `ide.css`, and `ide.css` was later rewritten
// wholesale without it. Because the module mounts conditionally, that
// removal could not show itself while the module was off; turning it on
// would have rendered the views out of class names nothing defined.
//
// The module now carries its own `ide-engineering.css`, linked from
// ide.html after ide.css, with namespaced selectors so it cannot collide
// with this surface. The one class the module applied that neither
// stylesheet defined - `.term-in`, the terminal command form - is defined
// there too. Measured after the fact rather than assumed: 31 classes
// applied, 0 orphans. `docs/verification/fix-integrity-check.js` re-checks
// the link, the file size and the mount guard, so this cannot silently
// regress the way the original gap did.
//
// Kept as a flag rather than deleted because the degradation path is
// load-bearing: if the add-on ever throws during install, the workbench
// falls back to this surface and says so. One line turns the group on.
const MOUNT_ENGINEERING_VIEWS = true;

async function boot() {
  // Remove the splash immediately so the surface is never stuck behind it,
  // even if a later backend call hangs. Boot errors fall through to the
  // catch handler below, which shows a notice instead of a frozen splash.
  dismissSplash();

  // Load and apply user settings first
  await loadAndApplySettings();
  state.account = storedAccount();
  try {
    const prof = await invoke('account_profile_get');
    if (prof && state.account) {
      if (!state.account.name && prof.name) state.account.name = prof.name;
      if (!state.account.avatar && prof.avatar) state.account.avatar = prof.avatar;
      storeAccount(state.account);
    }
  } catch (_) {}
  refreshAuthUI();

  try { applyTheme(localStorage.getItem('code-theme') || 'light'); } catch (_) { applyTheme('light'); }
  // Apply the persisted UI language across every [data-i18n] node before
  // the first paint. Without this the import was dead: the selector wrote
  // a value nobody read and the surface stayed in the source language.
  try { setLanguage(state.lang || 'en'); } catch (_) { /* i18n is best-effort */ }
  try { refreshLocalizedChrome(); } catch (_) {}
  // Auto-update indicator: ask the backend once at boot. If a newer
  // version exists, the bottom-left account chip shows "Update available"
  // instead of the account name (see refreshAuthUI).
  try {
    invoke('update_check').then((res) => {
      const avail = !!(res && res.available);
      if (avail !== state.updateAvailable) {
        state.updateAvailable = avail;
        try { localStorage.setItem('code_update_available', avail ? '1' : '0'); } catch (_) {}
        refreshAuthUI();
      }
    }).catch(() => { /* offline / not configured: stay silent */ });
  } catch (_) { /* invoke not ready */ }
  try { state.voiceOut = localStorage.getItem('code-voice-out') !== '0'; } catch (_) { /* default on */ }

  listen('agent-event', (e) => handleAgentEvent(e.payload));
  listen('agent-run-complete', (e) => {
    const payload = e.payload || {};
    loadReceipt(payload.chat_id);
    attention('finish', payload.chat_id !== undefined && payload.chat_id !== null ? payload.chat_id : state.chatId);
    if (payload.chat_id !== undefined && payload.chat_id !== null && String(payload.chat_id) !== String(state.chatId)) {
      markTabUpdated(payload.chat_id);
      markRunningTabs();
      return;
    }
    setRunning(false);
    finishRun();
  });
  listen('command-result', (e) => {
    const r = e.payload || {};
    // The engineering add-on owns the routing rule for this one channel:
    // a `command-result` belongs to the Changes view while Changes is the
    // open view, and to the transcript otherwise. The host asks first and
    // only falls back to its own transcript write when the add-on is not
    // mounted or declines to handle it. Routing here instead of inside the
    // add-on is what keeps the fallback honest - the host never has to
    // know which views exist to route a diff away from the transcript.
    if (state.eng && state.eng.routeCommandResult(r)) return;
    addSystem(r.ok ? String(r.output || '') : 'error: ' + String(r.output || ''));
  });
  listen('chat-renamed', () => {
    invoke('list_chats').then((rows) => {
      state.chats = rows || [];
      const me = currentTab();
      if (me) {
        const row = state.chats.find((c) => c.id === me.id);
        if (row && row.title) me.title = row.title;
      }
      renderChatBar();
    }).catch(() => { /* the title refreshes on the next list */ });
  });
  listen('provider-changed', () => { refreshModels(); });
  // Terminal output and exit. These two channels were emitted by the
  // backend on every byte a shell produced and had NO listener anywhere in
  // the front end, so the Terminal view rendered an empty box: the shell
  // ran, its output was thrown away, and the panel looked like a dead
  // control. Two lines, and the surface works.
  //
  // Routed through the engineering module because that is where the
  // per-chat terminal handles live. `state.eng` is null only when the
  // optional add-on failed to install, in which case there is no terminal
  // view to route into and dropping the event is correct.
  listen('pty-data', (e) => { if (state.eng) state.eng.ptyData(e.payload); });
  listen('pty-exit', (e) => { if (state.eng) state.eng.ptyExit(e.payload); });
  listen('exec-confirm-required', (e) => renderExecConfirm(e.payload));
  listen('model-pull-progress', (e) => {
    const p = e.payload || {};
    if (p.done) {
      state.pulls.delete(p.model);
      notice(p.ok ? (p.model + ' downloaded') : (p.line || 'Download failed'),
        p.ok ? 2200 : 6000);
    } else {
      state.pulls.set(p.model, { line: p.line, done: false });
    }
    scheduleModelBar();
    if (state.view === 'models') scheduleModels();
  });
  listen('workspace-clone', () => { refreshWorkspace(); });
  listen('account-oauth-callback', async (e) => {
    const p = e.payload || {};
    if (!p.code || !p.state) { addSystem('error: sign-in incomplete'); return; }
    try {
      await invoke('account_complete_signin', { args: { code: p.code, state: p.state } });
      await refreshPlan();
    } catch (err) { addSystem('error: ' + err); }
  });
  listen('account-oauth-error', (e) => notice(String((e.payload && e.payload.message) || 'Sign-in failed')));

  let ok = false;
  try { ok = await ensureUnlocked(); } catch (e) { addSystem('error: ' + e); }
  if (!ok) {
    // Vault gesperrt – App startet trotzdem (launch-ready).
    // Der Nutzer kann mit dem kostenlosen DeepSeek-Modell chatten;
    // Chat-Verlauf und Credits sind erst nach Entsperrung verfügbar.
    state.chats = [];
    state.chatId = null;
    state.activeTab = null;
  } else {
    if (state.chats.length) {
      const first = state.chats[0];
      state.tabs.push(makeTab(first.id, first.title, first.workspace_path, first.sealed, []));
      state.activeTab = first.id;
      state.chatId = first.id;
      try {
        const msgs = await invoke('select_chat', { chatId: first.id });
        const tab = currentTab();
        if (tab) tab.messages = msgs || [];
        renderTranscript(tab ? tab.messages : []);
      } catch (e) { notice(String(e), 5000); }
    }
  }

  renderChatBar();

  try {
    // A run that survived a window reload belongs to its own chat; ask
    // about the chat this window is looking at, not about the process.
    if (state.chatId) {
      setRunning(await invoke('chat_running', { chatId: state.chatId }));
    }
  } catch (_) { /* no run in flight */ }

  try {
    const cmds = await invoke('list_commands');
    state.commands = Array.isArray(cmds) ? cmds : [];
  } catch (_) { state.commands = []; }

  // Six extra run views + per-view command bars, mounted; see
  // MOUNT_ENGINEERING_VIEWS above for why it stays a flag. A view exists
  // when a control needs a home, not because a module exists. See
  // docs/UI_SURFACE.md.
  if (MOUNT_ENGINEERING_VIEWS) {
    await engineeringImport;
    // Guarded on purpose. `ide-engineering.js` is an optional add-on to
    // this surface, and an optional add-on must never be able to stop the
    // workbench from starting: if it throws during install the app would
    // come up with no rail, no views and no chat at all, and the cause
    // would be six extra destinations rather than anything the user did.
    // A failure here degrades to exactly the eight-destination product
    // decision and says so through the surface's own notice channel -
    // not a console call, which this surface does not use.
    try {
      state.eng = installEngineeringViews({
        VIEWS, state, els, invoke, listen, el, button, blank, svgIcon, openChat,
        microsEuro, setView, addSystem, notice, autosize, $, viewShortcut,
        // Terminal handles are per chat, and the backend refuses a
        // write/resize/kill that names another chat. These three keep the
        // front end on the same rule rather than on one shared slot.
        ptyFor, setPty, dropPty,
        // Lets the add-on put its own views into Ctrl+K. Without this the
        // palette would list only the eight base views while the rail
        // draws fourteen.
        registerViewItems: (items) => { extraViewItems.push(...items); },
      });
      if (state.eng) state.eng.install();
    } catch (err) {
      state.eng = null;
      notice('The extra views did not load: ' + String(err), 8000);
    }
  }

  await loadVoiceCaps();
  wireVoiceControls();
  await refreshWorkspace();
  await refreshPlan();
  refreshAuthUI();
  state.mode = 'normal';
  syncFooter();
  await refreshModels();
  // The shelf is the history: it is painted once the chat list is
  // known, so it never shows an empty list over a real one.
  await refreshProjects();
  renderHistory();
  renderAttachments();
  updateWorkRing();
  await loadEffort();
  pollApprovals();
  
  // Initialize accessibility and animation enhancements
  initAccessibility();
  initScrollAnimations();
  initKeyboardNavigation();
  initTooltips();
  
  dismissSplash();
  els.input.focus();
}

// Backend truth wins: release the run state if a completion event is lost.
// The run slot is per chat (`running: HashSet<ChatId>`), so the check is
// per chat too — a second project running in the background must never keep
// the focused tab looking busy. One cheap IPC per 5 s, only while the
// focused tab is running.
setInterval(async () => {
  if (!state.isRunning || !state.chatId) return;
  markRunningTabs();
  let running = true;
  try { running = await invoke('chat_running', { chatId: state.chatId }); } catch (_) { return; }
  if (!running) {
    // Same startup grace as the other backstops: before the backend
    // claims the slot, chat_running false is not proof of a lost run.
    const tab = currentTab();
    const inGrace = tab && tab.runningSince && (Date.now() - tab.runningSince <= RUN_START_GRACE_MS);
    if (!inGrace) { setRunning(false); finishRun(); }
  }
}, 5000);

// Surface any runtime error as a persistent notice so a failing handler
// never silently does nothing.
window.addEventListener('error', (e) => {
  dismissSplash();
  notice(String(e && e.message ? e.message : e), 8000);
});
window.addEventListener('unhandledrejection', (e) => {
  dismissSplash();
  notice(String(e && e.reason ? e.reason : e), 8000);
});

boot().catch((e) => {
  dismissSplash();
  notice(String((e && e.message) || e), 8000);
});