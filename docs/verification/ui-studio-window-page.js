// Serve the REAL Studios window in a real browser.
//
// The Node harness proves the boot path against a DOM it implements itself.
// That is not a browser: it cannot say whether the window LAYOUTS, whether the
// CSS resolves, whether the module even loads in a real engine.
//
// So: the real `milo-studios.html`, with ONE thing changed - a Tauri stub
// injected in front of the module script - and the real `milo-studios.js` and
// `milo-studios.css` beside it.
//
// The fixture is generated from the Rust wire structs by the same code the
// Node harness uses, so the page shows what the backend would show.
//
// Everything is regenerated on every run, so a copy that drifts from the
// source is impossible: the copies are made fresh each time, and the page is
// derived from the real one by a substitution, not written by hand.
//
// Usage: node docs/verification/ui-studio-window-page.js [--serve PORT]

const fs = require('fs');
const path = require('path');
const http = require('http');

const HERE = __dirname;
const REPO = path.resolve(HERE, '..', '..');
const UI = path.join(REPO, 'apps', 'desktop', 'ui');
const OUT = path.join(REPO, 'target-milo-studio', 'studio-page');

const { wireStructs, build } = require(path.join(HERE, 'ui-studio-window-harness.js'));

/** The fixture, from the Rust wire structs - the same one the Node harness uses. */
function fixture() {
  const structs = wireStructs(
    fs.readFileSync(path.join(REPO, 'apps', 'desktop', 'src-tauri', 'src', 'studio.rs'), 'utf8')
  );
  return {
    milo_studio_overview: build(structs, 'OverviewWire'),
    milo_studio_projects_archived: [],
    milo_studio_project_get: build(structs, 'ProjectWire'),
  };
}

function buildPage() {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });

  const html = fs.readFileSync(path.join(UI, 'milo-studios.html'), 'utf8');
  const stub = [
    '<script>',
    '// The Tauri stub, injected ONLY for this harness page.',
    '// The real window gets these from the shell.',
    'window.__TAURI__ = {',
    '  core: {',
    '    invoke: (cmd) => Promise.resolve(window.__STUDIO_FIXTURE__[cmd] ?? null),',
    '  },',
    '  event: { listen: () => Promise.resolve(() => {}) },',
    '};',
    '</script>',
  ].join('\n');

  const marker = '<script type="module" src="milo-studios.js"></script>';
  if (!html.includes(marker)) {
    console.error('the window page does not load the module the way this harness expects');
    process.exit(2);
  }
  const page = html.replace(
    marker,
    '<script>window.__STUDIO_FIXTURE__ = ' + JSON.stringify(fixture()) + ';</script>\n' +
    stub + '\n' + marker
  );
  fs.writeFileSync(path.join(OUT, 'milo-studios.html'), page);

  // Every asset the page asks for, copied from the app. Read FROM the page
  // rather than from a list here: a fixed list is a list that goes stale,
  // and a page missing its stylesheet renders UNSTYLED - which looks like a
  // broken window and is not one.
  const assets = new Set();
  for (const m of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const name = m[1];
    if (!name || /^(https?:|data:|#)/.test(name)) continue;
    assets.add(name);
  }
  // The module is always needed, even if the page stops naming it.
  assets.add('milo-studios.js');
  for (const name of assets) {
    const src = path.join(UI, name);
    if (!fs.existsSync(src)) {
      console.error('the window page references ' + name + ', which does not exist');
      process.exit(2);
    }
    fs.copyFileSync(src, path.join(OUT, name));
  }
  return OUT;
}

function serve(port) {
  const dir = buildPage();
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
  const server = http.createServer((req, res) => {
    const name = (req.url || '/').split('?')[0];
    const file = path.join(dir, name === '/' ? 'milo-studios.html' : name.replace(/^\//, ''));
    if (!file.startsWith(dir) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'content-type': types[path.extname(file)] || 'application/octet-stream' });
    res.end(fs.readFileSync(file));
  });
  server.listen(port, '127.0.0.1', () => {
    console.log('serving ' + dir + ' at http://127.0.0.1:' + port + '/milo-studios.html');
  });
}

const portArg = process.argv.indexOf('--serve');
if (portArg > 0) {
  serve(Number(process.argv[portArg + 1]) || 8731);
} else {
  console.log(buildPage());
}