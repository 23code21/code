// Milo — engineering views.
//
// Split out of ide.js on purpose: this file is additive and
// self-contained, so the shell and this module can evolve without one
// rewrite swallowing the other. Everything here is READ-ONLY over the
// run snapshot and the bound workspace — no state is invented, and a
// value that the backend has not produced stays absent rather than
// being filled in.
//
// Public surface (called once from ide.js boot):
//   installEngineeringViews(ctx) -> mounts panels + rail buttons
//
// There is no command bar. The commands are reached from the palette
// (Ctrl+K) and from the slash menu (/) in the composer, and the slash
// menu says what each command does - which a strip of buttons never
// could.
//
// THE ORDER OF THE COMMAND SECTIONS IS THE BACKEND'S
//
// The registry serialises every command row with `section` (the command's
// real home) and `sectionOrder` (that home's place in the backend's own
// order), so that a front end can group the commands without keeping a
// copy of the section names.
//
// This file used to keep one: `KNOWN_SECTION_ORDER`, a second list of the
// same names, and the second list could only be checked by a script that
// re-parsed both sides. That script did not exist. Three wrong ways to
// decide the order all shipped here at some point, and they are worth
// naming once:
//
//   * reading the `group` field - a UI grouping label used as a truth
//     value - and comparing it to the magic section name. `group` stopped
//     being a field in the rename to `section`, so that read `undefined`
//     and every stub rendered as a working button.
//   * matching an English suffix inside the help text. Reword the
//     description and sixteen controls light up.
//   * a hardcoded list of the sixteen names - a fourth copy of a fact
//     that already had three.
//
// There is no such list here, and there must not be one. This module
// renders panels, not commands: the surface that renders the commands
// (the slash menu and the palette) reads the rank off the row, and when
// the payload does not carry one it says so instead of inventing an
// order. The gate that owns the property is
// `docs/verification/check-section-order-check.js`; it goes red when a
// list of section names appears anywhere in this directory.
//
// `ctx` is the host application's already-loaded state and helpers:
//   { VIEWS, state, els, invoke, listen, el, button, blank, svgIcon,
//     microsEuro, setView, addSystem, notice, $ }

// The surface shows ONE engineering panel: Tasks. Changes, Review,
// Evidence, Security and Terminal were removed from the navigation
// together with Files and Setup - the rail is a map of what this build
// can actually open, and every entry here has to be one of those.
const EXTRA_VIEWS = [
  { id: 'tasks', label: 'Tasks', icon: 'M3 6.5h2v2H3zM7 7.5h9M3 12.5h2v2H3zM7 13.5h9' },
];

function build(ctx) {
  const { el, $ } = ctx;
  let host = null;

  // No command rows are read here, so there is nothing to order: this
  // module renders panels, and the command surface lives in the host. The
  // header says why this file must not grow a list of section names.
  /* ---- empty state ---- */
  function empty(title, note) {
    const w = el('div', 'empty');
    w.appendChild(el('div', 'empty-t', title));
    if (note) w.appendChild(el('div', 'empty-n', note));
    return w;
  }

  function kv(term, value) {
    const r = el('div', 'kv');
    r.appendChild(el('span', 'k', term));
    r.appendChild(el('span', 'v', value == null || value === '' ? '—' : String(value)));
    return r;
  }

  function block(title, children) {
    const s = el('div', 'block');
    s.appendChild(el('h2', null, title));
    const list = el('div', 'rows');
    for (const c of children) if (c) list.appendChild(c);
    s.appendChild(list);
    return s;
  }

  function ago(unix) {
    if (!unix) return '—';
    const d = Math.max(0, Math.floor(Date.now() / 1000) - unix);
    if (d < 60) return d + ' s';
    if (d < 3600) return Math.floor(d / 60) + ' min';
    if (d < 86400) return Math.floor(d / 3600) + ' h';
    return Math.floor(d / 86400) + ' d';
  }

  /** Replace a panel body. */
  function resetBody(id) {
    const n = $('view-' + id);
    if (!n) return null;
    n.textContent = '';
    const body = el('div', 'sheet');
    n.appendChild(body);
    return body;
  }

  function fmtTokens(n) {
    const v = Number(n) || 0;
    if (v < 1000) return String(v);
    const k = v / 1000;
    return (k >= 100 ? String(Math.round(k)) : k.toFixed(1).replace(/\.0$/, '')) + 'k';
  }

  function fmtDur(secs) {
    const d = Math.max(0, Math.floor(Number(secs) || 0));
    if (d < 60) return d + 's';
    if (d < 3600) return Math.floor(d / 60) + 'm ' + String(d % 60).padStart(2, '0') + 's';
    return Math.floor(d / 3600) + 'h ' + String(Math.floor((d % 3600) / 60)).padStart(2, '0') + 'm';
  }

  function locateInChat(prompt, target, summary) {
    const stream = document.getElementById('stream');
    if (!stream) return;
    const kids = Array.from(stream.children);
    const isUser = (n) => n.classList && n.classList.contains('user');
    const isAssistant = (n) => n.classList && n.classList.contains('assistant');
    let userIdx = -1;
    for (let i = kids.length - 1; i >= 0; i--) {
      if (!isUser(kids[i])) continue;
      if (prompt && kids[i].textContent.includes(prompt.slice(0, 40))) { userIdx = i; break; }
      if (userIdx < 0) userIdx = i;
    }
    const after = userIdx >= 0 ? kids.slice(userIdx + 1) : kids;
    const assistantAfter = after.find(isAssistant);
    const assistantLast = [...kids].reverse().find(isAssistant);
    const strip = document.querySelector('.task-strip');
    let node = null;
    if (target === 'tasks' && strip) {
      const body = strip.querySelector('.ts-body');
      if (body && getComputedStyle(body).display === 'none') {
        const head = strip.querySelector('.ts-head');
        if (head) head.click();
      }
      node = strip;
    } else if (target === 'done' && summary) {
      const needle = summary.slice(0, 40);
      node = [...kids].reverse().find((n) => isAssistant(n) && n.textContent.includes(needle)) || assistantAfter || assistantLast;
    } else if (target === 'tool') {
      node = after.find((n) => n.classList && (n.classList.contains('toolgroup') || n.classList.contains('assistant'))) || assistantAfter || assistantLast;
    } else {
      node = assistantAfter || assistantLast;
    }
    if (!node && userIdx >= 0) node = kids[userIdx];
    if (!node) return;
    node.scrollIntoView({ behavior: 'smooth', block: 'center' });
    node.classList.add('jump-flash');
    setTimeout(() => node.classList.remove('jump-flash'), 1800);
  }

  async function jumpToEvent(chatId, prompt, target, summary) {
    try {
      if (chatId != null && ctx.state.chatId !== chatId && ctx.openChat) {
        await ctx.openChat({ id: chatId });
      }
    } catch (_) { /* fall through to the focused chat */ }
    ctx.setView('chat');
    setTimeout(() => locateInChat(prompt, target, summary), 150);
  }

  function humanEvent(e, hasTasksUpdated) {
    const s = String(e.summary || e.kind || '');
    if (e.kind === 'tasks_updated') {
      const m = s.match(/(\d+)\/(\d+)\s+done/);
      return { text: m ? 'Task list · ' + m[1] + '/' + m[2] + ' done' : 'Task list updated', target: 'tasks', summary: s };
    }
    if (s.startsWith('ok tool:') || s.startsWith('usage:') || s.startsWith('done:')) return null;
    if (e.kind === 'custom' && s.startsWith('tasks_updated:')) return null;
    if (e.kind === 'action' && hasTasksUpdated && s.includes('update_tasks')) return null;
    if (e.kind === 'done') return { text: s, target: 'done', summary: s };
    if (e.kind === 'action') {
      const m = s.match(/^[a-z_][a-z0-9_]*: ([\s\S]+)$/);
      return { text: m ? m[1] : s, target: 'tool', summary: s };
    }
    return { text: s, target: 'assistant', summary: s };
  }

  /* ---- timeline ---- */
  function timeline(snap, criticalOnly) {
    const all = Array.isArray(snap.timeline) ? snap.timeline : [];
    const hasTasksUpdated = all.some((e) => e.kind === 'tasks_updated');
    const prompt = (snap.run && snap.run.prompt_preview) || (snap.machine && snap.machine.goal) || '';
    const chatId = ctx.state.chatId;
    const list = all
      .filter((e) => !criticalOnly || e.severity !== 'info')
      .slice(-80)
      .reverse();
    const rows = [];
    for (const e of list) {
      const h = humanEvent(e, hasTasksUpdated);
      if (!h) continue;
      const sev = String(e.severity || '');
      const bad = sev === 'error' || sev === 'critical';
      const r = el('button', 'ev-rowbtn' + (bad ? ' bad' : ''));
      r.type = 'button';
      r.appendChild(el('span', 'ev-text', h.text.slice(0, 200)));
      r.appendChild(el('span', 'ev-time', ago(e.at_unix)));
      r.addEventListener('click', () => jumpToEvent(chatId, prompt, h.target, h.summary));
      rows.push(r);
    }
    if (!rows.length) return block('Activity', [el('div', 'note', 'No activity yet.')]);
    return block('Activity', rows);
  }

  /* ---- per-view renderers ---- */
  function renderTasks(snap) {
    const b = resetBody('tasks');
    if (!b) return;
    const m = snap.machine;
    const run = snap.run || {};
    const chatId = ctx.state.chatId;
    const prompt = run.prompt_preview || (m && m.goal) || '';
    const st = String((m && m.state) || '').toLowerCase();
    const tlDone = Array.isArray(snap.timeline) && snap.timeline.some((e) => e.kind === 'done');
    const finished = !!(run.finished_at_unix || (m && m.finished_at_unix) || tlDone);
    const status = st === 'completed' ? 'Done'
      : st === 'failed' ? 'Failed'
      : st === 'rolled_back' ? 'Rolled back'
      : finished ? 'Finished'
      : (m || run.run_id) ? 'Running' : '';
    const head = el('div', 'run-head');
    if (prompt) head.appendChild(el('div', 'run-goal', String(prompt).slice(0, 200)));
    const meta = [];
    if (status) meta.push(status);
    if (m && m.elapsed_secs) meta.push(fmtDur(m.elapsed_secs));
    if (m && m.tool_calls) meta.push(m.tool_calls + (m.tool_calls === 1 ? ' tool call' : ' tool calls'));
    if (m && m.tokens) meta.push(fmtTokens(m.tokens) + ' tokens');
    if (run.model) meta.push(String(run.model));
    if (meta.length) head.appendChild(el('div', 'run-meta', meta.join(' · ')));
    if (head.children.length) b.appendChild(head);
    if (m && m.budget_exhausted) b.appendChild(el('div', 'note warn', String(m.budget_exhausted)));
    if (!m && !run.run_id) b.appendChild(el('div', 'note', 'No runs yet in this chat.'));

    const g = snap.task_graph;
    if (g && Array.isArray(g.tasks) && g.tasks.length) {
      const grows = [];
      grows.push(el('div', 'note', (g.done_count || 0) + '/' + g.total_count + ' done'));
      const list = el('div', 'rows');
      for (const t of g.tasks) {
        const row = el('button', 'task');
        row.type = 'button';
        row.appendChild(el('span', t.done ? 'st on' : 'st'));
        const gg = el('div', 'g');
        gg.appendChild(el('div', 't', t.title || t.id));
        if (t.detail_preview) gg.appendChild(el('div', 'd', t.detail_preview));
        row.appendChild(gg);
        if (t.result) row.appendChild(el('span', 'tag', String(t.result).slice(0, 24)));
        row.addEventListener('click', () => jumpToEvent(chatId, prompt, 'tasks', ''));
        list.appendChild(row);
      }
      grows.push(list);
      b.appendChild(block('Tasks', grows));
    }
    b.appendChild(timeline(snap));
  }

  function renderVerify(snap) {
    const b = resetBody('verify');
    if (!b) return;
    const a = snap.attestation;
    const rows = [];
    if (!a) {
      rows.push(empty('No attestation', 'It is written as soon as a run ends.'));
    } else {
      rows.push(kv('Run', a.run_id));
      rows.push(kv('Signed', a.signed ? 'ja' : 'nein'));
      if (a.signer_fingerprint) rows.push(kv('Signatur', String(a.signer_fingerprint).slice(0, 24)));
      rows.push(kv('SLSA', a.slsa_level));
      rows.push(kv('Artifacts', a.artifact_count));
      rows.push(kv('Evidence', a.evidence_count));
      rows.push(kv('Done', a.finished_at_unix ? ago(a.finished_at_unix) : '—'));
      if (a.content_hash) rows.push(kv('Hash', String(a.content_hash).slice(0, 32)));
    }
    b.appendChild(block('Attestation', rows));
    b.appendChild(timeline(snap, true));
  }

  function renderEvidence(snap) {
    const b = resetBody('evidence');
    if (!b) return;
    const list = Array.isArray(snap.evidence) ? snap.evidence : [];
    const rows = [];
    if (!list.length) {
      rows.push(empty('No evidence', 'Nothing has been proven for this project yet.'));
    } else {
      for (const e of list) {
        const r = el('div', 'ev-row');
        const g = el('div', 'g');
        g.appendChild(el('div', 't', e.claim || '—'));
        g.appendChild(el('div', 'd', (e.subject || '') + ' · ' + (e.evidence_count || 0) + ' proofs · ' + (e.refutation_count || 0) + ' Widerlegungen'));
        r.appendChild(g);
        const ok = String(e.status || '').toLowerCase() === 'verified';
        r.appendChild(el('span', 'tag' + (ok ? ' ok' : ''), e.status || '—'));
        rows.push(r);
      }
    }
    b.appendChild(block('Provenance', rows));

    const ctxSnap = snap.context;
    const crows = [];
    if (!ctxSnap || !Array.isArray(ctxSnap.fragments) || !ctxSnap.fragments.length) {
      crows.push(empty('No context', 'No context compiled yet.'));
    } else {
      crows.push(kv('Token', ctxSnap.total_tokens + ' / ' + ctxSnap.effective_budget));
      crows.push(kv('Verworfen', ctxSnap.dropped_count));
      crows.push(kv('Deduplicated', ctxSnap.deduplicated_count));
      const fl = el('div', 'rows');
      for (const f of ctxSnap.fragments) {
        const r = el('div', 'ev-row');
        const g = el('div', 'g');
        g.appendChild(el('div', 't', f.source_label || f.id));
        if (f.content_preview) g.appendChild(el('div', 'd', String(f.content_preview).slice(0, 200)));
        r.appendChild(g);
        r.appendChild(el('span', 'tag', String(f.priority || '').toLowerCase()));
        fl.appendChild(r);
      }
      crows.push(fl);
    }
    b.appendChild(block('Context', crows));
  }

  function renderSecurity(snap) {
    const b = resetBody('security');
    if (!b) return;
    const p = snap.policy;
    const rows = [];
    if (!p || !p.active) {
      rows.push(empty('No team policy is active', 'Runs use the default budget and the approval path.'));
    } else {
      const chain = (p.chain || []).map((c) => c.id + '@' + c.version).join(', ');
      if (chain) rows.push(kv('Kette', chain));
      const res = p.resources || {};
      rows.push(kv('Tokens / run', res.max_tokens_per_run));
      rows.push(kv('Cost / run', ctx.microsEuro(res.max_cost_micros_per_run || 0)));
      rows.push(kv('Duration / run', (res.max_wall_secs_per_run || 0) + ' s'));
      rows.push(kv('Calls / run', res.max_tool_calls_per_run));
      for (const kind of Object.keys(p.denies || {})) {
        const v = p.denies[kind];
        if (v && v.length) rows.push(kv('Verboten · ' + kind, v.join(', ')));
      }
      for (const kind of Object.keys(p.allows || {})) {
        const v = p.allows[kind];
        if (v && v.length) rows.push(kv('Allowed · ' + kind, v.join(', ')));
      }
      for (const kind of Object.keys(p.approvals || {})) {
        const v = p.approvals[kind];
        if (v && v.length) rows.push(kv('Approval · ' + kind, v.join(', ')));
      }
    }
    b.appendChild(block('Policy', rows));

    const warns = Array.isArray(snap.warnings) ? snap.warnings : [];
    b.appendChild(block('Warnungen', warns.length
      ? warns.map((w) => el('div', 'note warn', w))
      : [empty('No warnings')]));
    b.appendChild(block('Workspace', [
      // The setup sheet is off the surface; AI Studio is where the
      // remaining workspace configuration lives.
      ctx.button('Show the rights', () => ctx.setView('ai-studio')),
    ]));
  }

  async function refreshSnapshotViews() {
    let snap = null;
    try { snap = await ctx.invoke('ide_snapshot', { chatId: ctx.state.chatId }); } catch (_) { snap = null; }
    if (!snap || snap.schema !== 1) {
      for (const id of ['tasks', 'verify', 'evidence', 'security']) {
        const b = resetBody(id);
        if (b) b.appendChild(empty('No run snapshot', 'There is none for this project yet.'));
      }
      return;
    }
    renderTasks(snap);
    renderVerify(snap);
    renderEvidence(snap);
    renderSecurity(snap);
  }

  /* ---- changes: the real working-tree diff ---- */
  function diffBlock(name, raw) {
    const box = el('div', 'diff');
    box.appendChild(el('div', 'diff-head', name));
    const pre = el('pre');
    for (const ln of String(raw || '').slice(0, 200000).split('\n')) {
      const cls = ln.startsWith('@@') ? 'hunk' : ln.startsWith('+') ? 'add' : ln.startsWith('-') ? 'del' : '';
      pre.appendChild(el('span', cls, ln + '\n'));
    }
    box.appendChild(pre);
    return box;
  }

  async function renderChanges() {
    const b = resetBody('changes');
    if (!b) return;
    if (!ctx.state.chatId || !ctx.state.workspace) {
      b.appendChild(empty('No workspace', 'Bind a folder to see the changes.'));
      return;
    }
    b.appendChild(el('div', 'note', 'Loading the worktree against HEAD …'));
    try {
      const res = await ctx.invoke('send_message', { args: { text: '/diff', chatId: ctx.state.chatId } });
      if (res && res.ok === false) {
        const body = resetBody('changes');
        if (body) body.appendChild(el('div', 'note warn', res.error || 'The diff could not be read.'));
      }
    } catch (e) {
      const body = resetBody('changes');
      if (body) body.appendChild(el('div', 'note warn', String(e)));
    }
  }

  /**
   * `command-result` is the one channel the backend answers inline on.
   * When Changes is open that answer belongs to Changes, not to the
   * transcript of whatever view the user wandered into.
   *
   * Returns `true` when the payload was rendered into Changes, so the host
   * knows not to ALSO write it into the transcript. The return value is
   * load-bearing: a routed result that is then repeated in the transcript
   * is the same diff printed twice, and a caller that cannot tell whether
   * its payload was taken has to guess - which is how the answer ended up
   * in both places.
   */
  function routeCommandResult(payload) {
    const r = payload || {};
    const text = String(r.output || '');
    if (ctx.state.view !== 'changes') return false;
    const b = resetBody('changes');
    if (!b) return false;
    if (!r.ok) { b.appendChild(el('div', 'note warn', text)); return true; }
    const files = text.split(/^(?=diff --git )/m).filter((x) => x.trim());
    if (!files.length) { b.appendChild(el('div', 'note', text.trim() || 'No changes.')); return true; }
    for (const f of files) {
      const m = f.match(/^\+\+\+ b\/(.+)$/m);
      b.appendChild(diffBlock(m ? m[1] : 'diff', f));
    }
    return true;
  }

/* ---- terminal: a real PTY in the bound workspace ---- */
  //
  // PER CHAT, not per window. Every helper below takes the chat the
  // terminal belongs to and passes `chatId` on every single invoke, which
  // is what the backend now requires: `pty_write`, `pty_resize` and
  // `pty_kill` refuse an id owned by another chat.
  //
  // Before this, the shell handle lived in one `ctx.state.pty` slot shared
  // by every tab. Opening a terminal in a second project replaced the
  // handle, so the first project's shell stayed alive with no way to reach
  // or kill it — and returning to the first tab showed and drove the
  // SECOND project's shell, running in the second repository. The chat id
  // now travels with the handle and with every call.
  function ptyFor(chatId) {
    return ctx.ptyFor(chatId);
  }

  function dropPty(chatId) {
    const p = ctx.ptyFor(chatId);
    if (!p) return;
    if (p.observer) { p.observer.disconnect(); p.observer = null; }
    ctx.dropPty(chatId);
    if (p.id === null || p.id === undefined) return;
    ctx
      .invoke('pty_kill', { args: { id: p.id, chatId: chatId } })
      .catch(() => { /* already gone */ });
  }

  function ensurePty(chatId) {
    const existing = ctx.ptyFor(chatId);
    if (existing && !existing.dead) return existing;
    // `rows`/`cols` are the geometry the shell was last told about, kept so
    // the resize observer can tell "changed" from "already correct" and not
    // re-issue an IPC on every observer tick. `observer` is the live
    // ResizeObserver and is torn down with the handle.
    const fresh = { id: null, out: '', dead: false, pre: null, rows: 0, cols: 0, observer: null };
    ctx.setPty(chatId, fresh);
    return fresh;
  }

  async function startPty(chatId) {
    const p = ensurePty(chatId);
    if (!p || p.id !== null) return;
    try {
      const r = await ctx.invoke('pty_spawn', {
        args: { chatId: chatId, shell: null, rows: 28, cols: 110, cwd: null },
      });
      // A reply that is not a reply is a sentence, not a TypeError. The
      // backend answers with an id or with an error; anything else is a
      // contract it broke, and the person reading the terminal is owed
      // a reason rather than a stack.
      if (!r || r.id === undefined || r.id === null) {
        throw new Error('the shell did not answer with an id');
      }
      p.id = r.id;
    } catch (e) {
      p.dead = true;
      if (p.pre) p.pre.textContent += '\nThe terminal is not available: ' + String(e) + '\n';
    }
  }

  // Keep the shell's geometry equal to what is on screen.
  //
  // `pty_resize` was implemented, correctly scoped and registered, with no
  // caller: a terminal spawned at a fixed 28x110 and never told otherwise.
  // That is not cosmetic. A shell believes it is 110 columns wide, so
  // every `ls`, every progress bar and every full-screen TUI lays itself
  // out for a window the user is no longer looking at — and the output has
  // to be wrapped by the pane to be read at all.
  //
  // CLOSED. `fitTo` below now calls it, so the sentence "with no caller"
  // above is history rather than a description of this code. It is left in
  // place deliberately: the reason the call exists is the reason the
  // command was left unreachable in the first place, and deleting the
  // paragraph would leave a reader who wonders why the geometry is measured
  // at all.
  //
  // What the caller does: reads the rendered box, derives the grid from the
  // measured metrics of one character cell, clamps rows, cols and the
  // total cell count, skips when nothing changed, and sends `chatId` so the
  // backend's ownership rule applies — a resize cannot address a shell
  // rooted in another project's tab.
  //
  // Measured, not guessed: the character grid is derived from the rendered
  // metrics of a single character cell, and the result is clamped by the
  // backend, so an estimate that is a little off costs nothing.
  const PTY_MIN = { rows: 4, cols: 20 };
  const PTY_MAX = { rows: 200, cols: 400 };
  const PTY_MAX_CELLS = 12000;

  function cellSize(node) {
    if (!node || typeof document === 'undefined') return null;
    const probe = document.createElement('span');
    probe.className = 'term-cell';
    probe.setAttribute('aria-hidden', 'true');
    probe.textContent = 'M';
    node.appendChild(probe);
    const r = probe.getBoundingClientRect();
    probe.remove();
    if (!r.width || !r.height) return null;
    return { w: r.width, h: r.height };
  }

  function fitTo(node, p) {
    if (!p || p.id === null) return;
    if (typeof ResizeObserver === 'undefined') return;
    const cell = cellSize(node);
    if (!cell) return;
    const box = node.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const rows = Math.floor(box.height / cell.h);
    const cols = Math.floor(box.width / cell.w);
    if (!rows || !cols) return;
    const clampedRows = Math.min(PTY_MAX.rows, Math.max(PTY_MIN.rows, rows));
    const clampedCols = Math.min(PTY_MAX.cols, Math.max(PTY_MIN.cols, cols));
    if (clampedRows * clampedCols > PTY_MAX_CELLS) return;
    if (p.rows === clampedRows && p.cols === clampedCols) return;
    p.rows = clampedRows;
    p.cols = clampedCols;
    ctx
      .invoke('pty_resize', {
        args: { id: p.id, rows: clampedRows, cols: clampedCols, chatId: chatId },
      })
      .catch(() => { /* the shell is gone; the next render respawns it */ });
  }

  function watchSize(node, p, chatId) {
    if (!node || typeof ResizeObserver === 'undefined') return;
    if (p.observer) p.observer.disconnect();
    const ro = new ResizeObserver(() => fitTo(node, p));
    ro.observe(node);
    p.observer = ro;
  }

  async function renderTerminal() {
    const b = resetBody('terminal');
    if (!b) return;
    const chatId = ctx.state.chatId;
    if (!chatId || !ctx.state.workspace) {
      b.appendChild(empty('No workspace', 'Bind a folder to open a terminal.'));
      return;
    }
    const shell = el('div', 'term');
    const pre = el('pre', 'term-out', '');
    const form = el('form', 'term-in');
    const input = el('input');
    input.type = 'text';
    input.placeholder = 'Enter a command';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('aria-label', 'Terminal input');
    const stop = el('button', 'btn', 'Stop');
    stop.type = 'button';
    stop.title = 'Stop the shell';
    form.appendChild(input);
    form.appendChild(stop);
    shell.appendChild(pre);
    shell.appendChild(form);
    b.appendChild(shell);

    const p = ensurePty(chatId);
    p.pre = pre;
    // Scrollback that arrived while the view was closed.
    if (p.out) pre.textContent = p.out;
    pre.scrollTop = pre.scrollHeight;

    // The Stop button is enabled exactly when there is a shell to stop.
    // A button that is drawn, is clickable, and does nothing is the one
    // thing this surface must not have.
    const syncStop = () => {
      const live = p.id !== null && !p.dead;
      stop.disabled = !live;
      stop.title = live ? 'Stop the shell' : 'There is no shell to stop';
      stop.setAttribute('aria-disabled', String(!live));
    };
    syncStop();

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const cmd = input.value;
      if (!cmd.trim()) return;
      input.value = '';
      await startPty(chatId);
      syncStop();
      if (p.id === null) return;
      try {
        await ctx.invoke('pty_write', {
          args: { id: p.id, data: cmd + '\n', chatId: chatId },
        });
      } catch (err) { ctx.notice(String(err)); }
    });
    stop.addEventListener('click', async () => {
      if (p.id === null) return;
      if (p.observer) { p.observer.disconnect(); p.observer = null; }
      try {
        await ctx.invoke('pty_kill', { args: { id: p.id, chatId: chatId } });
      } catch (_) { /* already gone */ }
      p.dead = true;
      p.id = null;
      pre.textContent += '\n[finished]\n';
      syncStop();
    });

    await startPty(chatId);
    syncStop();
    // Only after the spawn: resizing a session that does not exist is a
    // refusal, and the observer would fire before `p.id` is set.
    fitTo(shell, p);
    watchSize(shell, p, chatId);
  }

  function ptyData(payload) {
    if (!payload) return;
    // The backend stamps every terminal event with its owner, so the
    // right pane is found by chat rather than by "whichever handle this
    // window happens to be holding". With two terminals open, the old
    // single-slot lookup dropped one of them on the floor.
    for (const [chatId, p] of ctx.state.ptys) {
      if (!p || p.id !== payload.id) continue;
      p.out = (p.out + String(payload.data || '')).slice(-200000);
      if (p.pre) {
        p.pre.textContent = p.out;
        p.pre.scrollTop = p.pre.scrollHeight;
      }
      return;
    }
  }

  function ptyExit(payload) {
    if (!payload) return;
    for (const p of ctx.state.ptys.values()) {
      if (!p || p.id !== payload.id) continue;
      p.out += '\n[finished: ' + (payload.code == null ? '?' : payload.code) + ']\n';
      p.dead = true;
      p.id = null;
      if (p.pre) {
        p.pre.textContent = p.out;
        p.pre.scrollTop = p.pre.scrollHeight;
      }
      return;
    }
  }

  /* ---- mount ---- */
  function install() {
    const anchor = $('view-chat');
    if (!anchor || !anchor.parentNode) return null;
    let tail = anchor;
    for (const v of EXTRA_VIEWS) {
      if (ctx.VIEWS.indexOf(v.id) === -1) ctx.VIEWS.push(v.id);
      if (!$('view-' + v.id)) {
        const sec = el('section', 'view');
        sec.id = 'view-' + v.id;
        sec.hidden = true;
        sec.setAttribute('role', 'tabpanel');
        // The eight panels in ide.html carry these. A panel without a
        // name is announced as nothing, and a tab without `aria-controls`
        // has no declared relationship to it.
        sec.setAttribute('aria-labelledby', 'tab-' + v.id);
        const body = el('div', 'sheet');
        body.id = v.id + '-body';
        sec.appendChild(body);
        if (v.id === 'terminal') sec.classList.add('term-view');
        // Siblings of #view-chat. The composer lives INSIDE #view-chat,
        // so inserting "before the dock" would nest the panel into the
        // chat view, and appending would drop it below the footer.
        tail.insertAdjacentElement('afterend', sec);
        tail = sec;
      }
      if (!$('tab-' + v.id)) {
        const b = el('button', 'nav-btn');
        b.type = 'button';
        b.id = 'tab-' + v.id;
        b.setAttribute('role', 'tab');
        b.setAttribute('aria-selected', 'false');
        b.setAttribute('aria-controls', 'view-' + v.id);
        // Ask the host which digit it binds instead of counting VIEWS
        // here. Counting produced "Ctrl+9".."Strg+14" for six views past
        // the last bound digit, i.e. six tooltips for chords the key
        // handler never sees. No digit, no claim in the tooltip.
        const digit = ctx.viewShortcut ? ctx.viewShortcut(v.id) : 0;
        b.title = digit ? v.label + ' (Ctrl+' + digit + ')' : v.label;
        b.appendChild(ctx.svgIcon([v.icon]));
        b.appendChild(el('span', null, v.label));
        b.addEventListener('click', () => ctx.setView(v.id));
        const nav = document.querySelector('.rail-nav');
        if (nav) nav.appendChild(b);
      }
    }
    // Put these six into Ctrl+K as well. The host's palette is built from
    // its own view list plus whatever an add-on registers; if this call
    // is missing, the rail shows fourteen destinations and the palette
    // can open eight of them. Guarded because the host is optional.
    if (typeof ctx.registerViewItems === 'function') {
      ctx.registerViewItems(EXTRA_VIEWS.map((v) => ({
        label: v.label,
        hint: 'View',
        run: () => ctx.setView(v.id),
      })));
    }
    host = true;
    return api;
  }

  /** Called from setView so the data views refresh on entry. */
  function onView(name) {
    if (name === 'changes') renderChanges();
    else if (name === 'tasks' || name === 'verify' || name === 'evidence' || name === 'security') refreshSnapshotViews();
    else if (name === 'terminal') renderTerminal();
  }

  const api = { install, onView, routeCommandResult, ptyData, ptyExit, dropPty, refreshSnapshotViews };
  return api;
}

export function installEngineeringViews(ctx) {
  return build(ctx);
}
