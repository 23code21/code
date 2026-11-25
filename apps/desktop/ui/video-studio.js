// Milo — Video Studio.
//
// A first-class workspace, mounted from ide.js the same way the
// engineering views are: this file owns the whole Video Studio surface,
// ide.js owns the shell. Nothing here invents state. Every number, state
// label and capability comes from `milo_core::video_studio` over IPC, and
// a value the backend did not produce is shown as absent rather than
// filled in.
//
// Public surface (called once from ide.js boot):
//   installVideoStudio(ctx) -> { install, onView }
//
// `ctx` is the host's already-loaded state and helpers:
//   { VIEWS, invoke, el, button, blank, svgIcon, setView, notice,
//     viewShortcut, convertFileSrc, dialog, registerViewItems }
//
// THREE RULES THIS FILE KEEPS
// ---------------------------
//  1. NO FABRICATED PROGRESS. A job whose `progress` is null renders an
//     indeterminate bar, never a percentage. A provider that reports 40% and
//     a provider that reports nothing must not look the same.
//  2. NO CLIENT-SIDE PRICING. The estimate comes from `video_quote`, which
//     is the same function that prices the submission. The cost shown
//     before the click and the amount reserved after it cannot disagree.
//  3. NO SILENT FALLBACK. An unconfigured provider disables generation and
//     says which variable is missing. It never swaps in another model.

const VIEW_ID = 'video';
const VIEW_LABEL = 'Video Studio';
// 24 px stroke icon, same 20×20 grid as the rest of the rail.
const VIEW_ICON = [
  'M2.5 6.5h9v7h-9z',
  'M11.5 9.5l6-3v7l-6-3z',
];

// How often the thread is re-read while at least one job is live.
//
// Only while something is actually running: an idle studio must not
// spend an IPC round trip every few seconds forever.
const LIVE_POLL_MS = 2500;

// Debounce for the quote. Long enough that dragging a duration slider does
// not fire a request per frame, short enough that the price is already
// correct when the user looks at it.
const QUOTE_DEBOUNCE_MS = 350;

export function installVideoStudio(ctx) {
  const { el, blank, invoke, notice } = ctx;

  // -------------------------------------------------------------------
  // STATE
  // -------------------------------------------------------------------

  const S = {
    booted: false,
    overview: null,
    caps: null,
    wallet: null,
    projects: [],
    filter: '',
    // 'all' | 'live' | 'video'. A separate field from the text needle
    // so typing in the search box never silently changes the status
    // filter, and vice versa.
    filterMode: 'all',

    project: null,
    transcript: [],
    jobs: [],
    assets: [],
    locations: new Map(),

    // The generation request under construction. Seeded from the
    // capability table's documented defaults, never from a guess.
    draft: null,
    quote: null,
    quoteIssues: [],

    sending: false,
    uploading: 0,
    busy: false,
    liveTimer: null,
    quoteTimer: null,
    pollToken: 0,
    // The crash reconciler runs once per session, not once per view
    // entry: it is expensive, idempotent, and repeating it on every
    // switch would be work with no second answer.
    reconciled: false,
  };

  // -------------------------------------------------------------------
  // DOM REFS (created once, never looked up by id string)
  // -------------------------------------------------------------------

  let panel = null;
  let projectListEl = null;
  let threadEl = null;
  let composerEl = null;
  let inputEl = null;
  let settingsEl = null;
  let headTitleEl = null;
  let headReadyEl = null;
  let fileInput = null;

  // -------------------------------------------------------------------
  // SMALL HELPERS
  // -------------------------------------------------------------------

  function when(unix) {
    if (!unix) return '—';
    const d = Math.max(0, Math.floor(Date.now() / 1000) - Number(unix));
    if (d < 60) return 'gerade eben';
    if (d < 3600) return Math.floor(d / 60) + ' min her';
    if (d < 86400) return Math.floor(d / 3600) + ' h her';
    return Math.floor(d / 86400) + ' d her';
  }

  function euro(micros) {
    const n = Number(micros);
    if (!Number.isFinite(n)) return '—';
    return (n / 1e6).toFixed(2).replace('.', ',') + ' €';
  }

  /** A labelled row. Used in cards and in the settings pane alike. */
  function kv(term, value) {
    const r = el('div', 'st-kv');
    r.appendChild(el('dt', null, term));
    r.appendChild(el('dd', null, value));
    return r;
  }

  function seg(options, current, onPick, disabled) {
    const box = el('div', 'st-seg');
    box.setAttribute('role', 'group');
    for (const o of options) {
      const b = el('button', null, o.label);
      b.type = 'button';
      b.setAttribute('aria-pressed', String(o.value === current));
      if (disabled && disabled(o)) {
        b.disabled = true;
        b.title = disabled(o);
      } else if (o.title) {
        b.title = o.title;
      }
      b.addEventListener('click', () => onPick(o.value));
      box.appendChild(b);
    }
    return box;
  }

  function toggle(label, checked, onChange, disabled, title) {
    const row = el('div', 'st-toggle' + (disabled ? ' off' : ''));
    const id = 'st-t-' + label.replace(/[^a-z0-9]/gi, '').toLowerCase();
    const input = el('input');
    input.type = 'checkbox';
    input.id = id;
    input.checked = !!checked;
    input.disabled = !!disabled;
    if (title) input.title = title;
    const lab = el('label', null, label);
    lab.htmlFor = id;
    input.addEventListener('change', () => onChange(input.checked));
    row.appendChild(lab);
    row.appendChild(input);
    return row;
  }

  function field(labelText, control, hint) {
    const f = el('div', 'st-field');
    f.appendChild(el('span', null, labelText));
    f.appendChild(control);
    if (hint) f.appendChild(el('span', null, hint));
    return f;
  }

  // -------------------------------------------------------------------
  // MEDIA LOCATIONS
  // -------------------------------------------------------------------
  //
  // Playback goes through Tauri's `asset:` protocol, whose scope is the
  // studio media directory and nothing else (see tauri.conf.json). The
  // backend hands over a path it already verified belongs to this account;
  // the WebView cannot widen that scope from here.
  //
  // Cached per asset id, because a re-render of a finished job must not
  // ask the backend where a file it already asked about lives.

  async function locationFor(assetId) {
    const key = String(assetId);
    if (S.locations.has(key)) return S.locations.get(key);
    const loc = await invoke('video_asset_location', { args: { assetId: Number(assetId) } });
    const url = ctx.convertFileSrc(loc.path);
    S.locations.set(key, { url, contentType: loc.content_type, byteSize: loc.byte_size });
    return S.locations.get(key);
  }

  function thumb(asset) {
    const box = el('div', 'st-attach');
    box.title = asset.label || 'Reference';
    const img = el('img');
    img.alt = asset.label || 'Reference image';
    img.loading = 'lazy';
    locationFor(asset.id).then((loc) => { img.src = loc.url; }).catch(() => {
      box.appendChild(el('span', 'sheet-hint', 'Preview not available'));
    });
    box.appendChild(img);
    return box;
  }

  // -------------------------------------------------------------------
  // REFERENCE MODE
  // -------------------------------------------------------------------
  //
  // Three roles, and the model's own rule makes them mutually exclusive:
  // pinning the first frame means there are no free-form references. The
  // control enforces the rule so a request the validator would reject is
  // never assembled in the first place — and the server still validates,
  // because this is convenience, not authority.

  const ROLE_REF = 'reference';
  const ROLE_START = 'start';
  const ROLE_END = 'end';

  function roleOf(assetId) {
    const id = Number(assetId);
    if (S.draft.start_image_asset === id) return ROLE_START;
    if (S.draft.end_image_asset === id) return ROLE_END;
    if ((S.draft.reference_image_assets || []).includes(id)) return ROLE_REF;
    return null;
  }

  function clearRoles() {
    S.draft.start_image_asset = null;
    S.draft.end_image_asset = null;
    S.draft.reference_image_assets = [];
  }

  function setRole(assetId, role) {
    const id = Number(assetId);
    // One role per image: drop the others before setting the new one.
    S.draft.reference_image_assets = (S.draft.reference_image_assets || []).filter((x) => x !== id);
    if (S.draft.start_image_asset === id) S.draft.start_image_asset = null;
    if (S.draft.end_image_asset === id) S.draft.end_image_asset = null;

    if (role === ROLE_START) {
      // A pinned first frame excludes every free reference. Clearing them
      // here, visibly, beats a generate button that fails with a
      // validation message the user has to translate.
      clearRoles();
      S.draft.start_image_asset = id;
    } else if (role === ROLE_END) {
      // The start frame is read BEFORE the roles are cleared. Clearing
      // first and then restoring would restore `null`, and an end frame
      // without a start frame is exactly the request the provider
      // rejects. When no start frame exists yet, this image becomes it:
      // an end frame implies one, and a UI that offered "Endbild" with
      // nothing to anchor it would be a control that only ever fails.
      const start = S.draft.start_image_asset;
      clearRoles();
      S.draft.start_image_asset = start === null ? id : start;
      S.draft.end_image_asset = id;
    } else if (role === ROLE_REF) {
      const caps = S.caps;
      const list = S.draft.reference_image_assets || [];
      if (list.length >= (caps ? caps.max_reference_images : 0)) {
        notice('Maximal ' + (caps ? caps.max_reference_images : 0) + ' Referencebilder.');
        return;
      }
      clearRoles();
      S.draft.reference_image_assets = list.concat([id]);
    } else {
      clearRoles();
    }
    renderSettings();
    scheduleQuote();
  }

  // -------------------------------------------------------------------
  // QUOTING
  // -------------------------------------------------------------------

  function scheduleQuote() {
    if (S.quoteTimer) clearTimeout(S.quoteTimer);
    S.quoteTimer = setTimeout(refreshQuote, QUOTE_DEBOUNCE_MS);
  }

  async function refreshQuote() {
    if (!S.draft || !S.project) { renderEstimate(); return; }
    try {
      const q = await invoke('video_quote', { args: { request: S.draft } });
      S.quote = q;
      S.quoteIssues = q && q.issues ? q.issues : [];
    } catch (e) {
      S.quote = null;
      S.quoteIssues = [{ message: String(e) }];
    }
    renderEstimate();
  }

  // -------------------------------------------------------------------
  // THREAD
  // -------------------------------------------------------------------

  function renderThread() {
    if (!threadEl) return;
    threadEl.textContent = '';

    if (!S.project) {
      // Names the CONTROL, not a position. "Rechts" was wrong twice
      // over: the project list is on the left, and below 1180px the
      // whole left column collapses into a drawer that opens over the
      // view — so any sentence about left or right describes a layout
      // that is only true on one screen size.
      threadEl.appendChild(blank(
        'No project is open. Create a video project with "New" in the project list.'
      ));
      return;
    }

    const images = S.assets.filter((a) => a.kind === 'reference_image');
    for (const m of S.transcript) {
      const role = m.role === 'user' ? 'user' : m.role === 'proposal' ? 'assistant' : 'system';
      const wrap = el('div', 'st-msg ' + role);
      wrap.appendChild(el('div', 'who', m.role === 'user' ? 'Du'
        : m.role === 'proposal' ? 'Vorschlag' : m.role === 'assistant' ? 'Assistant' : 'System'));
      wrap.appendChild(el('div', 'body', m.content || ''));
      threadEl.appendChild(wrap);
      // Reference images are shown once, under the newest user turn that
      // could have referenced them, rather than on every bubble: a
      // transcript that repeats the same thumbnails on every message is
      // a transcript nobody reads.
      if (m.role === 'user' && images.length) {
        const row = el('div', 'st-attach-row');
        for (const a of images.slice(0, 8)) row.appendChild(thumb(a));
        threadEl.appendChild(row);
      }
    }

    for (const j of S.jobs) threadEl.appendChild(jobCard(j));
    threadEl.scrollTop = threadEl.scrollHeight;
  }

  // -------------------------------------------------------------------
  // JOB CARD
  // -------------------------------------------------------------------

  const JOB_LABEL = {
    draft: 'Entwurf',
    queued: 'In der Warteschlange',
    submitting: 'Being sent',
    processing: 'The provider is rendering',
    downloading: 'Loading',
    completed: 'Done',
    failed: 'Fehlgeschlagen',
    cancelled: 'Abgebrochen',
  };

  const LIVE_STATES = new Set(['queued', 'submitting', 'processing', 'downloading']);

  function jobCard(job) {
    const state = String(job.state || '');
    const card = el('div', 'st-card'
      + (LIVE_STATES.has(state) ? ' live' : '')
      + (state === 'failed' ? ' failed' : ''));

    const head = el('div', 'st-card-head');
    head.appendChild(el('span', 'st-state', JOB_LABEL[state] || state));
    head.appendChild(el('span', 'st-when', when(job.created_at)));
    card.appendChild(head);

    if (LIVE_STATES.has(state)) {
      // Progress the provider reported, or nothing. `progress` is an
      // integer percentage or null; there is no interpolation here and no
      // fake ramp, because a bar that moves on its own is a claim about
      // the provider's work that nobody made.
      const pct = Number(job.progress);
      const bar = el('div', 'st-bar');
      const fill = el('i');
      if (Number.isFinite(pct) && pct > 0) {
        fill.style.width = Math.min(100, Math.max(2, pct)) + '%';
      } else {
        bar.classList.add('indet');
      }
      bar.appendChild(fill);
      card.appendChild(bar);
    }

    const body = el('div', 'st-card-body');
    if (job.request && job.request.prompt) {
      body.appendChild(el('div', 'st-prompt', job.request.prompt));
    }

    const req = job.request || {};
    const facts = el('dl', 'st-kv');
    facts.appendChild(kv('Duration', (req.duration_secs || 0) + ' s'));
    facts.appendChild(kv('Resolution', String(req.resolution || '—')));
    facts.appendChild(kv('Format', Array.isArray(req.aspect_ratio) ? req.aspect_ratio.join(':') : '—'));
    facts.appendChild(kv('Audio', req.generate_audio ? 'ja' : 'no'));
    const q = job.quote || {};
    if (q.customer_micros_eur !== undefined) {
      facts.appendChild(kv('Cost according to the price', euro(q.customer_micros_eur)));
    }
    if (job.settled_micros !== null && job.settled_micros !== undefined) {
      facts.appendChild(kv('Abgerechnet', euro(job.settled_micros)));
    } else if (job.reserved_micros) {
      facts.appendChild(kv('Reserviert', euro(job.reserved_micros)));
    }
    if (job.provider_job_id) facts.appendChild(kv('Job', String(job.provider_job_id).slice(0, 18)));
    body.appendChild(facts);

    if (state === 'completed' && job.asset_id) {
      body.appendChild(videoPlayer(job.asset_id));
    }

    if (state === 'failed' && job.error_message) {
      card.appendChild(el('div', 'st-card-error', job.error_message));
    }

    card.appendChild(body);
    card.appendChild(jobActions(job));
    return card;
  }

  function videoPlayer(assetId) {
    const box = el('div');
    const video = el('video', 'st-video');
    video.controls = true;
    video.preload = 'metadata';
    video.playsInline = true;
    locationFor(assetId).then((loc) => {
      video.src = loc.url;
    }).catch((e) => {
      box.appendChild(el('div', 'st-card-error',
        'The video could not be loaded: ' + String(e)));
    });
    video.addEventListener('error', () => {
      if (!video.dataset.told) {
        video.dataset.told = '1';
        box.appendChild(el('div', 'st-card-error',
          'The file is missing or damaged. Check it again with "Save".'));
      }
    });
    box.appendChild(video);
    return box;
  }

  function jobActions(job) {
    const row = el('div', 'st-card-actions');
    const state = String(job.state || '');

    if (LIVE_STATES.has(state)) {
      const b = ctx.button('Cancel', async () => {
        b.disabled = true;
        try {
          await invoke('video_cancel', { args: { jobId: job.id } });
          await reloadProject();
        } catch (e) { notice(String(e)); b.disabled = false; }
      });
      b.title = 'Cancels and returns the reserved credits in full';
      row.appendChild(b);
    }

    if (state === 'completed' && job.asset_id) {
      const id = job.asset_id;
      const full = ctx.button('Vollbild', () => {
        const v = threadEl.querySelector('video');
        if (v && v.requestFullscreen) v.requestFullscreen();
      });
      full.title = 'Full-screen video';
      row.appendChild(full);
      row.appendChild(ctx.button('Save', () => exportAsset(id)));
      row.appendChild(ctx.button('Rename', () => renameAsset(id)));
    }

    if (job.request && job.request.prompt) {
      const copy = ctx.button('Copy the prompt', async () => {
        try {
          await navigator.clipboard.writeText(job.request.prompt);
          notice('Prompt kopiert');
        } catch (_) {
          notice('Copying is not possible - mark the text and copy it.');
        }
      });
      row.appendChild(copy);

      const vary = ctx.button('Variation', () => {
        S.draft = Object.assign({}, S.draft, {
          prompt: job.request.prompt,
          start_image_asset: null,
          end_image_asset: null,
          reference_image_assets: [],
        });
        renderSettings();
        scheduleQuote();
        notice('Taken over as a new draft - check the settings, then generate.');
        if (inputEl) inputEl.focus();
      });
      vary.title = 'Render this job again with the unchanged prompt';
      row.appendChild(vary);
    }
    return row;
  }

  // -------------------------------------------------------------------
  // ASSET ACTIONS
  // -------------------------------------------------------------------

  async function exportAsset(assetId) {
    try {
      // The save dialog is the one place a path enters the system, and it
      // enters it as a user's choice rather than as something we chose.
      const dest = await ctx.dialog.save({
        defaultPath: 'video.mp4',
        filters: [{ name: 'Video', extensions: ['mp4', 'mov', 'webm'] }],
      });
      if (!dest) return;
      const written = await invoke('video_asset_export', {
        args: { assetId: Number(assetId), destination: dest },
      });
      notice('Saved: ' + written);
    } catch (e) {
      notice(String(e));
    }
  }

  async function renameAsset(assetId) {
    const current = (S.assets.find((a) => a.id === assetId) || {}).label || '';
    const next = window.prompt('New name', current);
    if (next === null) return;
    if (!next.trim()) { notice('The name must not be empty.'); return; }
    try {
      await invoke('video_asset_rename', {
        args: { assetId: Number(assetId), label: next.trim() },
      });
      await reloadProject();
    } catch (e) { notice(String(e)); }
  }

  async function deleteAsset(assetId) {
    // Two-step for an irreversible delete, matching the workbench's own
    // rule: arm, then confirm. The arming expires, so it cannot be left
    // waiting for a click the user has forgotten about.
    if (S.pendingDelete !== assetId) {
      S.pendingDelete = assetId;
      S.pendingDeleteAt = Date.now();
      notice('Click again to delete for good.', 3200);
      renderLibrary();
      setTimeout(() => {
        if (S.pendingDelete === assetId && Date.now() - S.pendingDeleteAt > 3200) {
          S.pendingDelete = null;
          renderLibrary();
        }
      }, 3400);
      return;
    }
    S.pendingDelete = null;
    S.locations.delete(String(assetId));
    try {
      await invoke('video_asset_delete', { args: { assetId: Number(assetId) } });
      await reloadProject();
    } catch (e) { notice(String(e)); }
  }

  function renderLibrary() {
    if (!settingsEl) return;
    // The library lives in the settings pane, below the controls, and is
    // rebuilt wholesale on every project change.
    let host = settingsEl.querySelector('.st-library');
    if (!host) {
      host = el('div', 'st-library');
      settingsEl.appendChild(host);
    }
    host.textContent = '';
    host.appendChild(el('div', 'sheet-label', 'Library'));

    const videos = (S.assets || []).filter((a) => a.kind === 'video');
    // A last-frame still is not decoration: the model was asked for it
    // and it is the still the user can use as the first frame of the
    // next render. Showing videos only would hide a deliverable the
    // settings pane explicitly offers.
    const stills = (S.assets || []).filter((a) => a.kind === 'last_frame');
    if (!videos.length && !stills.length) {
      host.appendChild(el('p', 'st-unsupported', 'No finished video in this project yet.'));
      return;
    }
    const entry = (a, playable) => {
      const row = el('div', 'st-project');
      const armed = S.pendingDelete === a.id
        && Date.now() - S.pendingDeleteAt <= 3200;
      row.appendChild(el('div', 't', a.label || (playable ? 'Video' : 'Endbild')));
      row.appendChild(el('div', 's',
        (a.byte_size ? Math.round(Number(a.byte_size) / 1e6) + ' MB' : '')
        + (playable ? '' : ' · Standbild')));
      if (!playable) {
        locationFor(a.id).then((loc) => { row.prepend(thumb(a)); })
          .catch(() => { /* a still that cannot load is still listed */ });
      }
      const acts = el('div', 'btn-row');
      acts.appendChild(ctx.button('Save', () => exportAsset(a.id)));
      // NO "use as start frame" here. Only a REFERENCE IMAGE can pin
      // the first frame, and the server enforces exactly that: a control
      // here offering a video as a start frame would be a button that
      // can only ever fail. Reuse lives on the reference rows above,
      // where the thing being offered is already an image.
      const del = ctx.button(armed ? 'Delete for real' : 'Delete', () => deleteAsset(a.id));
      if (armed) del.classList.add('solid');
      acts.appendChild(del);
      row.appendChild(acts);
      return row;
    };
    for (const a of videos) host.appendChild(entry(a, true));
    for (const a of stills) host.appendChild(entry(a, false));
  }

  // -------------------------------------------------------------------
  // SETTINGS PANE
  // -------------------------------------------------------------------

  function renderSettings() {
    if (!settingsEl || !S.caps || !S.draft) return;
    settingsEl.textContent = '';
    const caps = S.caps;

    settingsEl.appendChild(el('div', 'sheet-label', 'Generierung'));

    // The prompt under edit.
    //
    // The conversation is how a request gets BUILT, but the generated
    // request must also be readable and correctable before it costs
    // money: the assistant proposed it from prose, and a proposal the
    // user cannot edit is a proposal the user can only accept. This
    // field is the actual `prompt` that gets submitted — not a summary
    // of it, and not a copy that has to be pasted anywhere.
    const promptBox = el('div', 'st-field');
    promptBox.appendChild(el('span', null, 'Bildauftrag'));
    const promptInput = el('textarea');
    promptInput.className = 'st-prompt-input';
    promptInput.rows = 4;
    promptInput.spellcheck = false;
    promptInput.placeholder = 'What should be seen?';
    promptInput.setAttribute('aria-label', 'Bildauftrag');
    promptInput.value = S.draft.prompt || '';
    const capsForPrompt = S.caps;
    if (capsForPrompt && capsForPrompt.max_prompt_chars) {
      promptInput.maxLength = capsForPrompt.max_prompt_chars;
    }
    promptInput.addEventListener('input', () => {
      S.draft.prompt = promptInput.value;
      scheduleQuote();
    });
    promptBox.appendChild(promptInput);
    const promptCount = el('span', null, '');
    if (capsForPrompt && capsForPrompt.max_prompt_chars) {
      promptCount.textContent = promptInput.value.length + ' / '
        + capsForPrompt.max_prompt_chars + ' characters';
    }
    promptBox.appendChild(promptCount);
    settingsEl.appendChild(promptBox);

    // Duration: only the values inside the model's own bounds. The
    // bounds come from the capability table, so this list cannot offer a
    // duration the server would reject.
    settingsEl.appendChild(field('Duration',
      seg(durationOptions(caps), S.draft.duration_secs, (v) => {
        S.draft.duration_secs = v;
        renderSettings();
        scheduleQuote();
      })));

    settingsEl.appendChild(field('Resolution',
      seg(caps.resolutions.map((r) => ({
        value: r, label: String(r).toUpperCase(), title: 'Model resolution',
      })), S.draft.resolution, (v) => {
        S.draft.resolution = v;
        renderSettings();
        scheduleQuote();
      })));

    settingsEl.appendChild(field('Seitenverhältnis',
      seg(caps.aspect_ratios.map((r) => ({
        value: r, label: Array.isArray(r) ? r.join(':') : String(r),
      })), S.draft.aspect_ratio, (v) => {
        S.draft.aspect_ratio = v;
        renderSettings();
        scheduleQuote();
      })));

    settingsEl.appendChild(toggle('Audio erzeugen', S.draft.generate_audio, (v) => {
      S.draft.generate_audio = v;
      renderSettings();
      scheduleQuote();
    }, !caps.supports_generate_audio,
      caps.supports_generate_audio ? undefined : 'The model produces no audio.'));

    settingsEl.appendChild(toggle('Deliver the last frame', S.draft.return_last_frame, (v) => {
      S.draft.return_last_frame = v;
      renderSettings();
    }, !caps.supports_return_last_frame,
      caps.supports_return_last_frame ? undefined : 'The provider delivers no end frame.'));

    // Every parameter the provider documents as unavailable is listed in
    // words. A control that is simply missing reads as "this build does
    // not know about it"; a sentence reads as "this model cannot do it".
    if (caps.unsupported && caps.unsupported.length) {
      const box = el('div');
      for (const u of caps.unsupported) {
        box.appendChild(el('p', 'st-unsupported', u.name + ': ' + u.reason));
      }
      settingsEl.appendChild(box);
    }

    settingsEl.appendChild(el('div', 'sheet-label', 'Referenzen'));
    renderReferenceRoles();

    settingsEl.appendChild(el('div', 'sheet-label', 'Cost'));
    renderEstimate();

    renderLibrary();
  }

  function renderReferenceRoles() {
    if (!settingsEl || !S.caps) return;
    // Remove the previous block only, so this can be called on its own
    // after an upload without rebuilding every control (and losing the
    // focus the user has).
    const old = settingsEl.querySelector('.st-refs');
    if (old) old.remove();

    const block = el('div', 'st-refs');
    const images = (S.assets || []).filter((a) => a.kind === 'reference_image');

    // Whether Milo can hand this provider ANY reference at all.
    //
    // Not a cosmetic switch: the server REFUSES a request carrying
    // reference media when this is false, naming the variable to set.
    // Showing an upload control that leads to a refusal five steps
    // later is the same dishonesty in a different place, so the control
    // is replaced by the reason, where the user would have looked.
    //
    // Unknown counts as unavailable. The field is computed by the core on
    // every overview, so a missing field means a mismatched build, and
    // the one thing an upload control must not do in that state is
    // promise a delivery the server will refuse.
    const ready = S.caps.reference_media_ready === true;
    if (!ready) {
      block.appendChild(el('p', 'st-unsupported',
        'References are not available in this installation: '
        + (S.caps.reference_media_reason
          || 'The provider only accepts public URLs and offers no upload.')));
      if (images.length) {
        block.appendChild(el('p', 'st-unsupported',
          images.length + ' Reference' + (images.length === 1 ? '' : 'bilder')
          + ' are local, but cannot be transmitted. A request with '
          + 'a reference is rejected, not sent without the reference.'));
      }
      settingsEl.appendChild(block);
      return;
    }

    const drop = el('input');
    drop.type = 'file';
    drop.accept = 'image/png,image/jpeg,image/webp,image/gif';
    drop.multiple = true;
    drop.style.display = 'none';
    drop.addEventListener('change', () => {
      uploadFiles(drop.files);
      drop.value = '';
    });
    block.appendChild(drop);

    if (!images.length) {
      block.appendChild(el('p', 'st-unsupported',
        'No reference images. Drag a file into the input field or choose "Image" above - '
        + 'you set the role (reference, start frame, end frame) afterwards, here.'));
    }

    for (const a of images) {
      const row = el('div', 'st-project');
      row.appendChild(thumb(a));
      const current = roleOf(a.id);
      row.appendChild(seg([
        { value: ROLE_REF, label: 'Reference', title: ' style template for the provider' },
        { value: ROLE_START, label: 'Startbild', title: 'First frame of the video' },
        { value: ROLE_END, label: 'Endbild', title: 'Last frame of the video' },
      ], current, (role) => setRole(a.id, role), (o) => {
        const atCap = roleOf(a.id) === ROLE_REF
          && (S.draft.reference_image_assets || []).length >= S.caps.max_reference_images;
        if (o.value === ROLE_REF && atCap) return 'Maximal ' + S.caps.max_reference_images + ' Referencebilder.';
        if (o.value === ROLE_END && S.draft.start_image_asset === null && S.draft.end_image_asset === null) {
          return 'The end frame needs a start frame.';
        }
        return null;
      }));
      const acts = el('div', 'btn-row');
      const rm = ctx.button('Remove', async () => {
        rm.disabled = true;
        try {
          await invoke('video_asset_delete', { args: { assetId: Number(a.id) } });
          S.locations.delete(String(a.id));
          clearRoles();
          await reloadProject();
        } catch (e) { notice(String(e)); rm.disabled = false; }
      });
      acts.appendChild(rm);
      row.appendChild(acts);
      block.appendChild(row);
    }

    const add = ctx.button('Add image', () => drop.click());
    add.disabled = S.uploading > 0;
    if (S.uploading > 0) add.textContent = 'Lädt ' + S.uploading + ' …';
    block.appendChild(el('div', 'btn-row')).appendChild(add);
    settingsEl.appendChild(block);
  }

  function durationOptions(caps) {
    const min = Number(caps.min_duration_secs) || 1;
    const max = Number(caps.max_duration_secs) || 1;
    const out = [];
    // The model documents whole seconds. Offering a slider over a range
    // that the provider bills per second is honest; offering "5, 6, 7,
    // …" as thirty buttons is not a UI, it is a spreadsheet.
    for (let s = min; s <= Math.min(max, 12); s++) {
      out.push({ value: s, label: s + ' s' });
    }
    if (max > 12) {
      for (let s = 15; s <= max; s += 5) out.push({ value: s, label: s + ' s' });
      if (!out.some((o) => o.value === max)) out.push({ value: max, label: max + ' s' });
    }
    return out;
  }

  // -------------------------------------------------------------------
  // ESTIMATE
  // -------------------------------------------------------------------

  function renderEstimate() {
    if (!settingsEl) return;
    let box = settingsEl.querySelector('.st-cost');
    if (!box) {
      box = el('div', 'st-cost');
      settingsEl.appendChild(box);
    }
    box.textContent = '';

    // The purchase action is rebuilt with the box, so a re-render cannot
    // stack three "Buy credits" buttons on top of each other. It
    // lives here and not in the header because a shortfall is a property
    // of THIS request, and the fix belongs next to the number that is
    // short.
    let oldBuy = settingsEl.querySelector('.st-buy');
    if (oldBuy) oldBuy.remove();

    const q = S.quote;
    if (!q) {
      box.appendChild(el('div', 'n', '—'));
      box.appendChild(el('div', 'd', 'The price is being calculated …'));
      renderGenerateButton();
      return;
    }
    if (!q.valid || !q.quote) {
      box.classList.add('short');
      box.appendChild(el('div', 'n', 'not calculable'));
      const first = (q.issues && q.issues[0]) ? q.issues[0].message : 'The request is not complete yet.';
      box.appendChild(el('div', 'd', String(first)));
      renderGenerateButton();
      return;
    }

    const v = q.quote;
    box.classList.toggle('short', !q.sufficient);
    box.appendChild(el('div', 'n', v.customer_micros_eur_label || euro(v.customer_micros_eur)));
    const lines = [];
    lines.push('Provider cost ' + (v.provider_micros_usd_label || '—')
      + ' · Faktor ' + (v.multiplier_label || '—'));
    if (v.price_stale) {
      lines.push('The stored provider price is ' + v.price_age_days
        + ' days old and should be checked.');
    }
    if (!q.sufficient) {
      const avail = q.available_micros_eur === null || q.available_micros_eur === undefined
        ? 'unknown' : euro(q.available_micros_eur);
      lines.push('Verfügbar ' + avail + ' — es fehlen ' + euro(q.shortfall_micros_eur) + '.');
    }
    if (q.disclosure) lines.push(q.disclosure);
    box.appendChild(el('div', 'd', lines.join('\n')));

    if (!q.sufficient) {
      const buy = ctx.button('Buy credits', () => {
        // The draft lives in this module, not in the view, so switching
        // to the billing view and coming back keeps the user's work.
        ctx.setView('plan');
      });
      buy.classList.add('st-buy');
      buy.title = 'Opens the plan and the credits. The draft and the settings are kept.';
      settingsEl.insertBefore(buy, box.nextSibling);
    }
    renderGenerateButton();
  }

  /** The one-line estimate next to the composer button.
   *
   * The full figure with its assumptions lives in the settings pane; this
   * is the number that has to be visible at the moment the button is
   * pressed, so it is placed where the eye already is.
   */
  function renderComposerEstimate() {
    if (!composerEl) return;
    const est = composerEl.querySelector('.st-est');
    if (!est) return;
    const q = S.quote;
    if (!q || !q.valid || !q.quote) {
      est.textContent = '';
      est.classList.remove('bad');
      return;
    }
    est.textContent = q.quote.customer_micros_eur_label || euro(q.quote.customer_micros_eur);
    est.classList.toggle('bad', !q.sufficient);
    est.title = !q.sufficient
      ? 'The credits are missing - the generation stays locked.'
      : 'The cost of this generation, calculated on the server.';
  }

  function renderGenerateButton() {
    if (!composerEl) return;
    let b = composerEl.querySelector('.st-generate');
    if (!b) {
      b = ctx.button('Generate the video', onGenerate, 'solid');
      b.classList.add('st-generate');
      composerEl.appendChild(b);
    }
    const q = S.quote;
    const readiness = S.overview && S.overview.readiness ? S.overview.readiness.state : 'ready';
    const canRun = !!(q && q.valid && q.sufficient && readiness === 'ready' && S.project);
    b.disabled = S.busy || !canRun;

    renderComposerEstimate();

    if (!S.project) b.title = 'Create or open a project first.';
    else if (readiness === 'not_configured') {
      b.title = (S.overview.readiness && S.overview.readiness.reason) || 'No provider is configured.';
    } else if (readiness === 'misconfigured') {
      b.title = (S.overview.readiness && S.overview.readiness.reason) || 'Preiskonfiguration ungültig.';
    } else if (!S.booted) b.title = 'Not loaded yet.';
    else if (q && !q.valid) {
      b.title = ((q.issues && q.issues[0]) ? q.issues[0].message : '') || 'The request is not complete yet.';
    } else if (q && !q.sufficient) b.title = 'Not enough credits.';
    else b.title = 'Reserves credits and starts the generation in the background.';
  }

  // -------------------------------------------------------------------
  // ACTIONS
  // -------------------------------------------------------------------

  async function onGenerate() {
    if (S.busy || !S.project || !S.draft) return;
    S.busy = true;
    renderGenerateButton();
    try {
      // The retry key is minted ONCE per attempt and reused if the IPC
      // call itself is retried, so a flaky invoke cannot become a second
      // paid render. A second click needs a second intent, and gets a
      // second key, because it mints one only after this one resolves.
      const key = requestKey();
      await invoke('video_generate', {
        args: { projectId: Number(S.project.id), request: S.draft, idempotencyKey: key },
      });
      await reloadProject();
      startLivePolling();
      notice('Generierung gestartet.');
    } catch (e) {
      notice(String(e));
    } finally {
      S.busy = false;
      renderGenerateButton();
    }
  }

  function requestKey() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    const a = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      window.crypto.getRandomValues(a);
    } else {
      for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256);
    }
    return Array.prototype.map.call(a, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function send() {
    if (S.sending) return;
    const text = inputEl.value.trim();
    if (!text || !S.project) return;
    S.sending = true;
    const sendBtn = composerEl.querySelector('.st-send');
    if (sendBtn) sendBtn.disabled = true;
    inputEl.value = '';
    autosize();
    // Say that something is happening.
    //
    // An assistant turn is one IPC call that can take a minute, and a
    // composer with a greyed button is not an answer to "is it working?".
    // This is an ACTIVITY marker, not a fabricated reply: it is removed
    // the moment the real transcript arrives, and it is never stored, so
    // it cannot be mistaken for something the assistant said.
    const thinking = el('div', 'st-msg assistant');
    thinking.appendChild(el('div', 'who', 'Assistant'));
    const thinkingBody = el('div', 'body st-thinking', 'is thinking …');
    thinking.appendChild(thinkingBody);
    threadEl.appendChild(thinking);
    threadEl.scrollTop = threadEl.scrollHeight;
    const dropThinking = () => { if (thinking.parentNode) thinking.parentNode.removeChild(thinking); };
    try {
      const turn = await invoke('video_message_post', {
        args: { projectId: Number(S.project.id), text },
      });
      await reloadProject();
      // The assistant's proposal BECOMES the draft — that is what the
      // conversation is for. The user still edits it, still sees the
      // price, and still has to press generate. A proposal is never a
      // submission.
      if (turn && turn.proposal) {
        const keep = S.draft || defaultsFromCaps();
        S.draft = Object.assign(defaultsFromCaps(), turn.proposal, {
          // The proposal describes the video, not the user's files.
          // Keep the image roles they picked, which the assistant cannot
          // see and the proposal never carries.
          start_image_asset: keep.start_image_asset,
          end_image_asset: keep.end_image_asset,
          reference_image_assets: keep.reference_image_assets,
        });
        renderSettings();
        scheduleQuote();
      }
      if (turn && turn.failed) {
        notice('The assistant did not answer: '
          + (turn.failure_detail || 'unknown error'), 7000);
      }
    } catch (e) {
      notice(String(e));
      inputEl.value = text;
      autosize();
    } finally {
      // Cleared before the transcript is redrawn so the marker is never
      // on screen together with its own replacement.
      dropThinking();
      S.sending = false;
      if (sendBtn) sendBtn.disabled = false;
      inputEl.focus();
    }
  }

  async function uploadFiles(files) {
    if (!S.project || !files || !files.length) return;

    // The one funnel for every reference upload: the file input, the
    // "Add image" button and the drag-and-drop handler all land
    // here. Guarding HERE rather than at each call site is deliberate -
    // three call sites is three chances to forget one.
    //
    // `!== true`, not `=== false`: a backend that predates this field
    // sends `undefined`, and "unknown" must mean the same thing here as in
    // the render above. It is tempting to treat a missing field as
    // "allowed" so an older server keeps working — but this provider has
    // never had an upload endpoint, so the only thing that older server
    // would do with the file is fail. Unknown = unavailable is the honest
    // default, and it cannot disagree with the control the user can see.
    if (!S.caps || S.caps.reference_media_ready !== true) {
      notice('References are not available in this installation: '
        + (S.caps.reference_media_reason
          || 'the provider only accepts public URLs and offers no upload.'),
        8000);
      return;
    }

    const list = Array.prototype.slice.call(files, 0, 8);
    S.uploading += list.length;
    renderSettings();
    for (const f of list) {
      try {
        const base64 = await readAsBase64(f);
        const asset = await invoke('video_upload', {
          args: { projectId: Number(S.project.id), filename: f.name, dataBase64: base64 },
        });
        // A first image becomes the start frame automatically: the common
        // case is "animate this picture", and making the user choose a
        // role for their only upload is a step with no information in it.
        if (!S.draft.start_image_asset
          && !S.draft.reference_image_assets.length) {
          clearRoles();
          S.draft.start_image_asset = Number(asset.id);
        }
      } catch (e) {
        notice(f.name + ': ' + String(e));
      }
    }
    S.uploading = 0;
    await reloadProject();
    scheduleQuote();
  }

  function readAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('The file cannot be read'));
      reader.onload = () => {
        const s = String(reader.result || '');
        const comma = s.indexOf(',');
        resolve(comma >= 0 ? s.slice(comma + 1) : s);
      };
      reader.readAsDataURL(file);
    });
  }

  function autosize() {
    if (!inputEl) return;
    inputEl.style.height = 'auto';
    inputEl.style.height = Math.min(220, inputEl.scrollHeight) + 'px';
  }

  // -------------------------------------------------------------------
  // PROJECTS
  // -------------------------------------------------------------------

  function renderProjects() {
    if (!projectListEl) return;
    projectListEl.textContent = '';
    const live = new Set(S.jobs.filter((j) => LIVE_STATES.has(String(j.state))).map((j) => j.project_id));
    const withVideo = new Set((S.assets || []).filter((a) => a.kind === 'video').map((a) => a.project_id));
    const needle = S.filter.trim().toLowerCase();

    // Three real filters, not one: a studio with eight projects needs
    // "what is running RIGHT NOW" to be one click, and that is a
    // different question from "what contains a video I made".
    const filters = [
      { id: 'all', label: 'All' },
      { id: 'live', label: 'Running' },
      { id: 'video', label: 'With video' },
    ];
    const bar = el('div', 'st-filters');
    bar.setAttribute('role', 'group');
    bar.setAttribute('aria-label', 'Filter projects');
    for (const f of filters) {
      const b = el('button', null, f.label);
      b.type = 'button';
      b.setAttribute('aria-pressed', String(S.filterMode === f.id));
      b.addEventListener('click', () => { S.filterMode = f.id; renderProjects(); });
      bar.appendChild(b);
    }
    projectListEl.appendChild(bar);

    const rows = S.projects.filter((p) => {
      if (needle && !String(p.title).toLowerCase().includes(needle)) return false;
      if (S.filterMode === 'live') return live.has(p.id);
      if (S.filterMode === 'video') return withVideo.has(p.id);
      return true;
    });
    if (!rows.length) {
      projectListEl.appendChild(blank(
        S.projects.length ? 'No project matches this filter.' : 'No project yet.'
      ));
      return;
    }
    for (const p of rows) {
      const b = el('button', 'st-project' + (S.project && S.project.id === p.id ? ' on' : ''));
      b.type = 'button';
      b.appendChild(el('div', 't', p.title || 'New project'));
      const meta = el('div', 's');
      const dot = el('span', 'st-live' + (live.has(p.id) ? ' on' : ''));
      dot.title = live.has(p.id) ? 'The generation is running' : 'ready';
      meta.appendChild(dot);
      meta.appendChild(el('span', null, when(p.updated_at)));
      b.appendChild(meta);
      b.addEventListener('click', () => openProject(p.id));
      projectListEl.appendChild(b);
    }
  }

  async function newProject() {
    try {
      const p = await invoke('video_project_create', { args: { title: 'New video' } });
      S.projects.unshift(p);
      await openProject(p.id);
    } catch (e) { notice(String(e)); }
  }

  async function openProject(id) {
    S.locations.clear();
    try {
      const view = await invoke('video_project_open', { args: { projectId: Number(id) } });
      S.project = view.project;
      S.transcript = view.transcript || [];
      S.jobs = view.jobs || [];
      S.assets = view.assets || [];
      S.draft = defaultsFromCaps();
      headTitleEl.textContent = S.project.title || 'Video project';
      renderProjects();
      renderThread();
      renderSettings();
      scheduleQuote();
      startLivePolling();
    } catch (e) {
      notice(String(e));
    }
  }

  async function reloadProject() {
    if (!S.project) return;
    const id = S.project.id;
    try {
      const view = await invoke('video_project_open', { args: { projectId: Number(id) } });
      S.project = view.project;
      S.transcript = view.transcript || [];
      S.jobs = view.jobs || [];
      S.assets = view.assets || [];
      renderProjects();
      renderThread();
      renderSettings();
    } catch (e) {
      notice(String(e));
    }
  }

  function defaultsFromCaps() {
    const caps = S.caps;
    const ratio = caps.default_aspect_ratio;
    return {
      prompt: S.draft ? S.draft.prompt : '',
      duration_secs: caps.default_duration_secs,
      resolution: caps.default_resolution,
      aspect_ratio: Array.isArray(ratio) ? ratio.slice() : ratio,
      generate_audio: !!caps.default_generate_audio,
      return_last_frame: false,
      seed: null,
      start_image_asset: null,
      end_image_asset: null,
      reference_image_assets: [],
    };
  }

  async function renameProject() {
    if (!S.project) return;
    const next = window.prompt('New project name', S.project.title || '');
    if (next === null) return;
    if (!next.trim()) { notice('The name must not be empty.'); return; }
    try {
      await invoke('video_project_rename', {
        args: { projectId: Number(S.project.id), title: next.trim() },
      });
      await refreshOverview();
      await reloadProject();
      renderProjects();
    } catch (e) { notice(String(e)); }
  }

  async function archiveProject() {
    if (!S.project) return;
    const open = S.jobs.some((j) => LIVE_STATES.has(String(j.state)));
    if (open) { notice('A generation is still running in this project.'); return; }
    if (!window.confirm('Remove the project from the list? The videos and the history are kept.')) return;
    try {
      await invoke('video_project_delete', { args: { projectId: Number(S.project.id) } });
      S.project = null;
      S.transcript = [];
      S.jobs = [];
      S.assets = [];
      S.draft = defaultsFromCaps();
      await refreshOverview();
      renderProjects();
      renderThread();
      renderSettings();
    } catch (e) { notice(String(e)); }
  }

  // -------------------------------------------------------------------
  // LOADING
  // -------------------------------------------------------------------

  async function refreshOverview() {
    const o = await invoke('video_overview');
    S.overview = o;
    S.caps = o.capabilities;
    S.wallet = o.wallet;
    S.projects = o.projects || [];
    return o;
  }

  async function refresh() {
    try {
      const o = await refreshOverview();
      S.booted = true;
      if (headReadyEl) {
        const st = o.readiness ? o.readiness.state : 'ready';
        headReadyEl.textContent = o.readiness && o.readiness.reason
          ? o.readiness.reason
          : (o.disclosure || '');
        headReadyEl.classList.toggle('bad', st !== 'ready');
      }
      await reconcileOnce();
      if (!S.project && S.projects.length) {
        await openProject(S.projects[0].id);
      } else {
        renderProjects();
        renderSettings();
        renderGenerateButton();
      }
    } catch (e) {
      // A locked vault lands here. Say so in the surface rather than as a
      // toast that disappears before it has been read.
      if (threadEl) {
        threadEl.textContent = '';
        threadEl.appendChild(blank(String(e)));
      }
    }
  }

  /** Walk jobs a previous process left behind. Once per session.
   *
   * A desktop that was killed between submitting a render and settling
   * it leaves a job in a non-terminal state and credits held for it.
   * Reconciling at open is what makes those credits and that render come
   * back, and it is the only place it happens automatically — a user
   * never has to know the command exists.
   */
  async function reconcileOnce() {
    if (S.reconciled) return;
    S.reconciled = true;
    try {
      const r = await invoke('video_reconcile');
      if (r && (r.resumed || r.completed || r.failed || r.cancelled || r.orphaned
        || r.stale_reservations_released)) {
        notice(
          'Repaired after an earlier abort: '
          + r.resumed + ' fortgesetzt, ' + r.completed + ' finished, '
          + r.failed + ' fehlgeschlagen, ' + r.stale_reservations_released
          + ' reservations released.', 9000);
      }
    } catch (e) {
      // Without a provider there is nothing to reconcile against. That
      // is not an error worth a red surface; it is what `video status`
      // is for.
    }
  }

  // -------------------------------------------------------------------
  // POLLING
  // -------------------------------------------------------------------
  //
  // Only while a job is live, and only for the open project. There is no
  // interval running over an idle studio.

  function startLivePolling() {
    stopLivePolling();
    if (!S.jobs.some((j) => LIVE_STATES.has(String(j.state)))) return;
    const token = ++S.pollToken;
    S.liveTimer = setInterval(async () => {
      if (token !== S.pollToken || !S.project) return;
      try {
        // Only the job rows, not the whole project. A poll that dragged
        // the full transcript and every asset past the IPC boundary every
        // two and a half seconds would be a transfer whose only purpose
        // is to be thrown away.
        const jobs = await invoke('video_jobs', {
          args: { projectId: Number(S.project.id) },
        });
        if (token !== S.pollToken) return;
        const before = JSON.stringify(S.jobs.map((j) => [j.id, j.state, j.progress, j.settled_micros]));
        S.jobs = Array.isArray(jobs) ? jobs : [];
        const after = JSON.stringify(S.jobs.map((j) => [j.id, j.state, j.progress, j.settled_micros]));
        const liveBefore = S.liveTimer !== null;
        const stillLive = S.jobs.some((j) => LIVE_STATES.has(String(j.state)));
        if (before === after && liveBefore === stillLive) {
          // Nothing moved and the live set did not change. No re-render:
          // a card that repaints identically every two seconds is motion
          // that means nothing.
          if (!stillLive) stopLivePolling();
          return;
        }
        // A finished job can carry a new asset, so the library is read
        // again exactly when a job reaches a terminal state — not on
        // every tick.
        const settled = S.jobs.some((j) => String(j.state) === 'completed' || String(j.state) === 'failed');
        if (settled) {
          try {
            S.assets = await invoke('video_assets', {
              args: { projectId: Number(S.project.id) },
            });
          } catch (_) { /* the next full reload fixes it */ }
        }
        renderThread();
        renderProjects();
        renderSettings();
        if (!stillLive) {
          stopLivePolling();
          // The wallet is the other thing the user watches while a render
          // runs, and a reservation moving is the number they want to see
          // move.
          try {
            const w = await invoke('video_overview');
            S.overview = w;
            S.wallet = w.wallet;
          } catch (_) { /* the next open refreshes it anyway */ }
        }
      } catch (_) {
        // A failed poll is not a failed job. The next tick tries again,
        // and nothing on screen changes until the backend says so.
      }
    }, LIVE_POLL_MS);
  }

  function stopLivePolling() {
    if (S.liveTimer) clearInterval(S.liveTimer);
    S.liveTimer = null;
  }

  // -------------------------------------------------------------------
  // BUILD
  // -------------------------------------------------------------------

  function build() {
    panel = el('section', 'view studio');
    panel.id = 'view-' + VIEW_ID;
    panel.hidden = true;
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', 'tab-' + VIEW_ID);

    const grid = el('div', 'studio');
    panel.appendChild(grid);

    /* --- projects --- */
    const left = el('aside', 'st-projects');
    const lhead = el('div', 'st-projects-head');
    const search = el('input', 'st-search');
    search.type = 'search';
    search.placeholder = 'Projects';
    search.setAttribute('aria-label', 'Search projects');
    search.addEventListener('input', () => { S.filter = search.value; renderProjects(); });
    lhead.appendChild(search);
    const plus = ctx.button('New', newProject, 'icon', 'New video project');
    plus.textContent = 'New';
    lhead.appendChild(plus);
    left.appendChild(lhead);

    projectListEl = el('div', 'st-project-list');
    left.appendChild(projectListEl);
    left.appendChild(el('div', 'st-projects-foot',
      'A project has its own history, its own generations and its own library.'));
    grid.appendChild(left);

    /* --- main --- */
    const main = el('div', 'st-main');
    const head = el('div', 'st-head');
    const menuBtn = ctx.button('Projects', () => panel.classList.toggle('drawer-projects'));
    menuBtn.classList.add('st-only-narrow');
    head.appendChild(menuBtn);
    headTitleEl = el('div', 'st-title', 'Video Studio');
    head.appendChild(headTitleEl);
    head.appendChild(el('span', 'grow'));
    headReadyEl = el('span', 'st-ready', '');
    head.appendChild(headReadyEl);
    const renameBtn = ctx.button('Rename', renameProject, '', 'Rename project');
    renameBtn.classList.add('st-only-narrow');
    head.appendChild(renameBtn);
    const delBtn = ctx.button('Remove', archiveProject, '', 'Remove project from the list');
    delBtn.classList.add('st-only-narrow');
    head.appendChild(delBtn);
    const drawerBtn = ctx.button('Settings', () => panel.classList.toggle('drawer-settings'));
    drawerBtn.classList.add('st-only-narrow');
    head.appendChild(drawerBtn);
    main.appendChild(head);

    threadEl = el('div', 'st-thread');
    threadEl.setAttribute('role', 'log');
    threadEl.setAttribute('aria-live', 'polite');
    threadEl.setAttribute('aria-label', 'History');
    main.appendChild(threadEl);

    composerEl = el('div', 'st-composer');
    const box = el('div', 'st-composer-box');
    inputEl = el('textarea');
    inputEl.rows = 1;
    inputEl.placeholder = 'Describe the video - style, movement, camera, mood.';
    inputEl.spellcheck = false;
    inputEl.setAttribute('aria-label', 'Message to the video assistant');
    box.appendChild(inputEl);

    const row = el('div', 'st-composer-row');
    fileInput = el('input');
    fileInput.type = 'file';
    fileInput.accept = 'image/png,image/jpeg,image/webp,image/gif';
    fileInput.multiple = true;
    fileInput.style.display = 'none';
    fileInput.addEventListener('change', () => {
      uploadFiles(fileInput.files);
      fileInput.value = '';
    });
    row.appendChild(fileInput);

    const attach = ctx.button('Image', () => fileInput.click(), '', 'Attach a reference image');
    row.appendChild(attach);
    row.appendChild(el('span', 'grow'));

    const est = el('span', 'st-est');
    est.className = 'st-est';
    row.appendChild(est);

    const sendBtn = ctx.button('Send', send, 'solid');
    sendBtn.classList.add('st-send');
    row.appendChild(sendBtn);
    box.appendChild(row);
    composerEl.appendChild(box);
    main.appendChild(composerEl);
    grid.appendChild(main);

    /* --- settings --- */
    settingsEl = el('aside', 'st-settings');
    settingsEl.setAttribute('aria-label', 'Generation settings');
    grid.appendChild(settingsEl);

    const scrim = el('div', 'st-scrim');
    scrim.addEventListener('click', () => {
      panel.classList.remove('drawer-settings', 'drawer-projects');
    });
    panel.appendChild(scrim);

    /* --- keyboard + drag/drop --- */
    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        send();
      }
    });
    inputEl.addEventListener('input', autosize);

    for (const ev of ['dragenter', 'dragover']) {
      box.addEventListener(ev, (e) => {
        e.preventDefault();
        box.classList.add('st-drag');
      });
    }
    for (const ev of ['dragleave', 'drop']) {
      box.addEventListener(ev, (e) => {
        e.preventDefault();
        box.classList.remove('st-drag');
      });
    }
    box.addEventListener('drop', (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) uploadFiles(files);
    });

    return panel;
  }

  // -------------------------------------------------------------------
  // MOUNT
  // -------------------------------------------------------------------

  function install() {
    // The anchor used to be the Setup sheet, which is off the surface
    // now. The studio still needs a REAL sibling to sit next to, so it
    // walks the destinations that do exist and takes the last one: the
    // panel lands at the end of the view stack and the rail button at
    // the end of the rail, in both cases where the old anchor was.
    const anchorIds = ['plugins', 'plan', 'models', 'chat'];
    let anchorView = null;
    let anchorTab = null;
    for (const id of anchorIds) {
      const v = document.getElementById('view-' + id);
      const t = document.getElementById('tab-' + id);
      if (v && v.parentNode && t) { anchorView = v; anchorTab = t; break; }
    }
    if (!anchorView || !anchorTab) return null;

    const nextPanel = build();
    anchorView.insertAdjacentElement('afterend', nextPanel);

    const tab = el('button', 'nav-btn');
    tab.type = 'button';
    tab.id = 'tab-' + VIEW_ID;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-selected', 'false');
    tab.setAttribute('aria-controls', 'view-' + VIEW_ID);
    // The host owns the keyboard, so ask it which digit this view has
    // rather than counting a list this module does not own. Past the
    // bound range the answer is 0, and the tooltip then claims nothing.
    const digit = ctx.viewShortcut ? ctx.viewShortcut(VIEW_ID) : 0;
    tab.title = digit ? VIEW_LABEL + ' (Ctrl+' + digit + ')' : VIEW_LABEL;
    tab.appendChild(ctx.svgIcon([VIEW_ICON]));
    tab.appendChild(el('span', null, VIEW_LABEL));
    tab.addEventListener('click', () => ctx.setView(VIEW_ID));
    anchorTab.insertAdjacentElement('afterend', tab);

    // The view id goes in right after `setup`, which is where the rail
    // button went. `viewShortcut` derives the digit from this position,
    // so the two must agree or the tooltip names a chord the key handler
    // does not implement.
    if (ctx.VIEWS.indexOf(VIEW_ID) === -1) {
      const at = ctx.VIEWS.indexOf('setup');
      ctx.VIEWS.splice(at < 0 ? ctx.VIEWS.length : at + 1, 0, VIEW_ID);
    }

    if (typeof ctx.registerViewItems === 'function') {
      ctx.registerViewItems([{
        label: VIEW_LABEL,
        hint: 'View',
        run: () => ctx.setView(VIEW_ID),
      }]);
    }
    return api;
  }

  function onView(name) {
    if (name !== VIEW_ID) return;
    // Every entry re-reads. A studio that shows yesterday's balance is
    // worse than one that takes a moment to look.
    refresh();
  }

  const api = { install, onView };
  return api;
}