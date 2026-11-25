// Does any mounted tab promise a chord the key handler does not bind?
//
// Mounted, VIEWS holds fourteen entries. The tab titles are built by the
// engineering module, the key handler lives in ide.js, and they used to
// count VIEWS independently - which produced "Strg+12" for a view whose
// digit was never handled. A tooltip is a promise about behaviour, so
// this checks the promise against the behaviour.
//
// Both sides are spliced out of the real files and executed, not
// reimplemented: a check that re-implements the rule proves only that the
// check agrees with itself.
const fs = require('fs');
const path = require('path');

const ui = process.argv[2] || path.resolve(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const js = fs.readFileSync(path.join(ui, 'ide.js'), 'utf8');
const eng = fs.readFileSync(path.join(ui, 'ide-engineering.js'), 'utf8');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name + (detail ? ' - ' + detail : '')); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}

// --- splice the host side out of ide.js -------------------------------
const VIEW_KEY_MAX = js.match(/const VIEW_KEY_MAX = (\d+);/);
const fnViewShortcut = js.match(/function viewShortcut\(id\) \{[\s\S]*?\n\}/);
ok('host declares VIEW_KEY_MAX', !!VIEW_KEY_MAX);
ok('host defines viewShortcut', !!fnViewShortcut);

// Which digits the handler accepts. The pattern has to come off the
// literal with its slashes stripped - keeping them builds a RegExp that
// matches the text "/^[1-9]$/" and therefore accepts nothing, which
// reads as a clean file and an empty set at the same time.
const lit = js.match(/mod && !e\.shiftKey && (\/\^\[[^\/]+\/\w*)\.test\(e\.key\)/);
ok('key handler has a digit pattern', !!lit, lit ? '' : 'looked for /^[1-9]$/ style');
const keyPattern = lit ? lit[1] : null;

// --- splice the module side out of ide-engineering.js ------------------
const titleLine = eng.match(/b\.title = ([^;]+);/);
ok('module builds its title in one place', !!titleLine);
const usesHost = eng.includes('ctx.viewShortcut');

// --- run them together -------------------------------------------------
const host = `
const VIEWS = ${JSON.stringify([
  'chat', 'files', 'models', 'bench', 'tools', 'plugins', 'plan', 'setup',
  'tasks', 'changes', 'verify', 'evidence', 'security', 'terminal',
])};
${VIEW_KEY_MAX ? VIEW_KEY_MAX[0] : ''}
${fnViewShortcut ? fnViewShortcut[0] : ''}
`;

const vm = require('vm');
const sandbox = {};
vm.createContext(sandbox);
vm.runInContext(host + '\n;globalThis.viewShortcut = viewShortcut;', sandbox);
const viewShortcut = sandbox.viewShortcut;

// Which digits the handler accepts. The pattern has to come off the
// literal with its slashes stripped - keeping them builds a RegExp that
// matches the text "/^[1-9]$/" and therefore accepts nothing, which
// looks exactly like a clean file and an empty set at the same time.
const accepted = new Set();
if (keyPattern) {
  const lastSlash = keyPattern.lastIndexOf('/');
  const re = new RegExp(keyPattern.slice(1, lastSlash), keyPattern.slice(lastSlash + 1));
  for (let d = 0; d <= 9; d++) if (re.test(String(d))) accepted.add(d);
}
ok('the handler accepts at least one digit', accepted.size > 0, 'got ' + JSON.stringify([...accepted]));

// Every view: the tooltip must name a digit the handler accepts.
const all = ['chat', 'files', 'models', 'bench', 'tools', 'plugins', 'plan', 'setup',
  'tasks', 'changes', 'verify', 'evidence', 'security', 'terminal'];

const claims = [];
for (const id of all) {
  const digit = viewShortcut(id);
  if (digit) claims.push({ id, digit });
  ok('viewShortcut never exceeds a single digit (' + id + ')', digit >= 0 && digit <= 9, 'got ' + digit);
  if (digit) {
    ok('tooltip digit is bound by the handler (' + id + ' = Strg+' + digit + ')', accepted.has(digit),
      'handler accepts ' + JSON.stringify([...accepted]));
  }
}

ok('the first eight views keep their documented digits',
  viewShortcut('chat') === 1 && viewShortcut('files') === 2 && viewShortcut('models') === 3 &&
  viewShortcut('bench') === 4 && viewShortcut('tools') === 5 && viewShortcut('plugins') === 6 &&
  viewShortcut('plan') === 7 && viewShortcut('setup') === 8);
ok('the ninth view still gets digit 9', viewShortcut('tasks') === 9);
ok('the tenth view claims nothing', viewShortcut('changes') === 0);
ok('the module asks the host instead of counting VIEWS', usesHost);
ok('the module no longer builds Strg+ from an index', !/\(Strg\+' \+ \(ctx\.VIEWS\.indexOf/.test(eng));

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('all assertions passed (' + pass + ')');
  console.log('bound digits: ' + JSON.stringify([...accepted]));
  console.log('views with a shortcut: ' + claims.length + ' of ' + all.length);
}