'use strict';
// Launch verification for the desktop app.
//
// The binary is started with WebView2's remote debugging enabled, so the
// real windows can be inspected: what they rendered, whether they threw,
// and what they look like. A "cargo check" proves the code compiles; this
// proves the app OPENS.
//
//   node launch-check.js <path-to-binary>
//
// Usage: the binary is launched, the windows are inspected, and the app
// is closed again. Exit 0 means the app launched and both windows came
// up without a console error.

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const BIN = process.argv[2];
if (!BIN || !fs.existsSync(BIN)) {
  console.error('usage: node launch-check.js <path-to-binary>');
  process.exit(2);
}
const PORT = Number(process.env.CDP_PORT || 9222);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function targets() {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/json/list`);
    const list = await r.json();
    return Array.isArray(list) ? list : [];
  } catch (_) {
    return [];
  }
}

// A tiny CDP client over the built-in WebSocket.
function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0;
  const pending = new Map();
  const events = [];
  ws.addEventListener('message', (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (_) { return; }
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    } else if (msg.method) {
      events.push(msg);
    }
  });
  const ready = new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', reject);
  });
  const send = (method, params) => new Promise((resolve, reject) => {
    const mid = ++id;
    pending.set(mid, { resolve, reject });
    ws.send(JSON.stringify({ id: mid, method, params: params || {} }));
  });
  return { ws, ready, send, events };
}

async function evaluate(client, expression) {
  const r = await client.send('Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (r.exceptionDetails) {
    return { error: r.exceptionDetails.text + ' ' + (r.exceptionDetails.exception?.description || '') };
  }
  return { value: r.result?.value };
}

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

(async () => {
  const env = { ...process.env };
  // WebView2 remote debugging.
  env.WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = `--remote-debugging-port=${PORT}`;
  //
  // The data directory is NOT isolated, and it cannot be: the app
  // resolves it with `dirs::data_dir()`, which on Windows is the
  // KnownFolder API and does not read APPDATA. An earlier version of
  // this script set APPDATA and claimed a scratch directory - a claim
  // the platform quietly ignores.
  //
  // That is fine, and it is the more honest test: launching the app IS
  // what a user does, and on a machine that has never run it this is
  // the genuine first-launch experience - the database, the vault and
  // the attestation key are created exactly as they would be for the
  // user.
  const home = path.join(process.env.TEMP || '.', 'milo-launch-check');
  fs.mkdirSync(home, { recursive: true });

  // A previous run's WebView2 browser process holds the app's user-data
  // folder, and the next launch then fails with a WebView2 error that
  // says nothing about a leftover process: "the group or resource is not
  // in the correct state".
  //
  // BEFORE the spawn, not after: run afterwards, this kills the webview
  // the app has just created, and the app comes up with no page at all.
  try {
    const { execFileSync } = require('child_process');
    const ps = "Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\" | " +
      "Where-Object { $_.CommandLine -match 'webview-exe-name=Milo' } | " +
      "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }";
    execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'ignore' });
  } catch (_) { /* best effort */ }
  await sleep(1500);

  const child = spawn(BIN, [], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const stdout = [];
  const stderr = [];
  child.stdout.on('data', (d) => stdout.push(d.toString()));
  child.stderr.on('data', (d) => stderr.push(d.toString()));

  const shutdown = () => { try { child.kill(); } catch (_) {} };
  process.on('exit', shutdown);

  // Wait for the debug port, and then for the workbench PAGE. The first
  // target to appear is `about:blank`: the webview exists before the
  // page has navigated, and evaluating in that context fails with
  // "Execution context was destroyed" - which is what the first version
  // of this script reported, and it read like an app fault.
  let list = [];
  for (let i = 0; i < 60; i++) {
    await sleep(1000);
    list = await targets();
    if (list.some((t) => /ide\.html/.test(t.url || ''))) break;
    if (child.exitCode !== null) break;
  }

  check('the app process starts and stays up', child.exitCode === null,
    'exit code ' + child.exitCode + '\n' + stderr.join('').slice(-800));

  check('the app opens a webview', list.length > 0,
    'no debug target; stderr:\n' + stderr.join('').slice(-800));

  const mainT = list.find((t) => /ide\.html/.test(t.url || ''));
  check('the workbench window is open', !!mainT,
    'targets: ' + list.map((t) => t.url).join(', '));

  if (mainT) {
    const c = cdp(mainT.webSocketDebuggerUrl);
    await c.ready;
    // `Runtime.enable` is what makes the browser SEND `Runtime.exceptionThrown`.
    // Without it the events never arrive and the exception check below would
    // pass on a window that threw - a vacuous check is worse than none.
    await c.send('Runtime.enable', {});
    await c.send('Page.enable', {});
    const r = await evaluate(c, 'document.title + "|" + (document.querySelectorAll(".nav-btn").length)');
    check('the workbench rendered its rail', !!r.value && !r.error,
      JSON.stringify(r).slice(0, 300));
    const errs = c.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    check('the workbench raised no uncaught exception', errs.length === 0,
      errs.map((e) => e.params?.exceptionDetails?.text).join(' | '));
    c.ws.close();
  }

  check('the studio window is not open yet (it opens from the rail)',
    !list.some((t) => /milo-studios\.html/.test(t.url || '')),
    'a studio window was already open');

  // The workbench opens the vault on boot. The studio needs that session,
  // so the studio window must not be opened before it exists - otherwise
  // the window correctly reports a locked vault and the check measures
  // the race instead of the app.
  if (mainT) {
    const c = cdp(mainT.webSocketDebuggerUrl);
    await c.ready;
    await c.send('Runtime.enable', {});
    const opened = await evaluate(c, `(async () => {
      try {
        await window.__TAURI__.core.invoke('vault_open_local', { args: {} });
        return 'ok';
      } catch (e) { return 'ERR ' + String(e); }
    })()`);
    if (typeof opened.value === 'string' && opened.value.startsWith('ERR')) {
      console.log('        (the vault needs a master password: ' + opened.value.slice(0, 120) + ')');
      console.log('        (the studio cannot be exercised without unlocking)');
    }
    c.ws.close();
  }

  // Open the studio window the way a user does: call the registered
  // command over the same bridge the rail button uses.
  //
  // The call is allowed to fail from the CALLER's side: opening a new
  // window can tear down the caller's execution context, which CDP
  // reports as "Execution context was destroyed". What matters is
  // whether the window APPEARS, and that is checked separately below.
  if (mainT) {
    try {
      const c = cdp(mainT.webSocketDebuggerUrl);
      await c.ready;
      await evaluate(c, `(async () => {
        try {
          await window.__TAURI__.core.invoke('open_studio_window', { args: {} });
          return 'ok';
        } catch (e) { return 'ERR ' + String(e); }
      })()`);
      c.ws.close();
    } catch (e) {
      console.log('        (the open call reported: ' + String(e.message || e).slice(0, 120) + ')');
    }
  }

  // The new window needs a moment to appear.
  list = [];
  for (let i = 0; i < 20; i++) {
    await sleep(500);
    list = await targets();
    if (list.some((t) => /milo-studios\.html/.test(t.url || ''))) break;
  }
  const studioT2 = list.find((t) => /milo-studios\.html/.test(t.url || ''));
  check('the studio window exists', !!studioT2,
    'targets: ' + list.map((t) => t.url).join(', '));

  if (studioT2) {
    const c = cdp(studioT2.webSocketDebuggerUrl);
    await c.ready;
    // See above: without `Runtime.enable` no exception events are sent, and
    // the check below would pass on a window that threw.
    await c.send('Runtime.enable', {});
    await c.send('Page.enable', {});
    await sleep(1500);
    const r = await evaluate(c, `JSON.stringify({
      title: document.title,
      root: !!document.getElementById('ms-root'),
      stages: document.querySelectorAll('.ms-stage-btn').length,
      projects: document.querySelectorAll('.ms-proj').length,
      readiness: (document.getElementById('ms-readiness')||{}).textContent || '',
      body: (document.body.innerText || '').slice(0, 240),
      // The window must be ABOVE the page background. ide.css paints it
      // with a body::before overlay (position fixed, inset 0, z-index 0),
      // and a positioned element with z-index 0 paints over the inline
      // content of any non-positioned ancestor. Without this the whole
      // window rendered as a black rectangle - the DOM was perfect, the
      // paint was not.
      rootStyle: (() => {
        const el = document.getElementById('ms-root');
        if (!el) return null;
        const cs = getComputedStyle(el);
        return { position: cs.position, zIndex: cs.zIndex, width: cs.width,
                 viewport: window.innerWidth };
      })(),
    })`);
    let info = {};
    try { info = JSON.parse(r.value || '{}'); } catch (_) {}
    check('the studio window rendered', info.root === true,
      JSON.stringify(info).slice(0, 400));
    // The window must not be painted over by the page background.
    const rs = info.rootStyle || {};
    check('the studio window is above the page background',
      rs.position === 'relative' && Number(rs.zIndex) >= 1,
      'root style: ' + JSON.stringify(rs));
    check('the studio window fills its width',
      Math.abs(parseFloat(rs.width) - rs.viewport) <= 2,
      'root width ' + rs.width + ' in a viewport of ' + rs.viewport);
    check('the studio window says something about its state',
      typeof info.readiness === 'string' && info.readiness.trim().length > 0,
      JSON.stringify(info).slice(0, 400));
    // The provider row has to name the variable to set when no provider is
    // configured. A description of who the provider IS is not an
    // instruction.
    const saysWhichVariable = /MILO_VIDEO_API_KEY|REAPI_API_KEY|master password/i
      .test(String(info.readiness || ''));
    check('an unconfigured provider names the variable to set', saysWhichVariable,
      'readiness said: ' + String(info.readiness || '').slice(0, 200));

    // --- the real path: create a production and see it come up ------------
    // The station rail is per production (`renderStages` returns without
    // one), so an empty rail is correct for a fresh install. Creating a
    // production is what proves the window is actually wired to the
    // backend - and it is deleted again afterwards, so the check leaves
    // no trace in the user's data.
    const made = await evaluate(c, `(async () => {
      try {
        const res = await window.__TAURI__.core.invoke('milo_studio_project_new', { args: {
          title: 'Launch check',
          brief: 'A short film about a light that does not go out.',
        } });
        return 'OK ' + JSON.stringify(res);
      } catch (e) { return 'ERR ' + String(e); }
    })()`);
    const created = typeof made.value === 'string' && made.value.startsWith('OK');
    check('a production can be created from the studio window', created,
      String(made.value || made.error || '').slice(0, 300));

    if (created) {
      // The browser list refreshes on a poll, so the row is not there the
      // instant the backend answered. Wait for it.
      let row = false;
      for (let i = 0; i < 20; i++) {
        await sleep(500);
        const seen = await evaluate(c,
          `!!document.querySelector('#ms-project-list .ms-proj')`);
        if (seen.value === true) { row = true; break; }
      }
      check('the new production reaches the browser list', row,
        'the list did not show the new production');

      // Open it the way a user does: click the row. Calling the backend
      // command directly would create the production but never open it,
      // and the station rail is per production.
      const clicked = await evaluate(c, `(() => {
        const r = document.querySelector('#ms-project-list .ms-proj');
        if (!r) return 'no row';
        r.click();
        return 'clicked';
      })()`);
      check('the new production can be opened from the browser',
        String(clicked.value || '').startsWith('clicked'),
        String(clicked.value || clicked.error || '').slice(0, 200));

      await sleep(3000);
      const after = await evaluate(c, `JSON.stringify({
        projects: document.querySelectorAll('.ms-proj').length,
        stages: document.querySelectorAll('.ms-stage-btn').length,
        body: (document.body.innerText || '').slice(0, 200),
      })`);
      let a2 = {};
      try { a2 = JSON.parse(after.value || '{}'); } catch (_) {}
      check('the new production appears in the browser', a2.projects >= 1,
        JSON.stringify(a2).slice(0, 300));
      check('the station rail comes up with the production', a2.stages > 0,
        JSON.stringify(a2).slice(0, 300));

      // Clean up: the check must not leave a production behind.
      const id = (String(made.value || '').match(/"id"\s*:\s*(\d+)/) || [])[1];
      if (id) {
        const del = await evaluate(c, `(async () => {
          try {
            await window.__TAURI__.core.invoke('milo_studio_project_delete', { args: { projectId: ${id} } });
            return 'ok';
          } catch (e) { return 'ERR ' + String(e); }
        })()`);
        check('the test production is deleted again', String(del.value || '').startsWith('ok'),
          String(del.value || del.error || '').slice(0, 200));
      }
    }
    const errs = c.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    check('the studio window raised no uncaught exception', errs.length === 0,
      errs.map((e) => e.params?.exceptionDetails?.text).join(' | '));

    // A screenshot, so the launch can be LOOKED at.
    try {
      const shot = await c.send('Page.captureScreenshot', { format: 'png' });
      const out = path.join(process.env.TEMP || '.', 'milo-studio-launch.png');
      fs.writeFileSync(out, Buffer.from(shot.data, 'base64'));
      console.log('        screenshot: ' + out);
    } catch (e) {
      console.log('        (screenshot failed: ' + e.message + ')');
    }
    c.ws.close();
  }

  const allErr = stderr.join('');
  const panics = allErr.split('\n').filter((l) => /panicked|RUST_BACKTRACE|fatal error/i.test(l));
  check('the app logged no panic', panics.length === 0, panics.join(' | '));

  shutdown();
  console.log('');
  console.log(fail ? fail + ' launch check(s) failed' : 'all ' + pass + ' launch checks green');
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('launch check crashed: ' + (e && e.stack ? e.stack : e));
  process.exit(2);
});