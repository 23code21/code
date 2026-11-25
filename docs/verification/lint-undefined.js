// Find call-position identifiers that are declared nowhere.
//
// This is the failure mode that has now bitten this project three times
// (`pane-tree`, `tree-path`, `isStubCommand`): an identifier is used but
// never defined. `node --check` cannot see it - `foo(1)` parses fine -
// and it only throws at runtime, on the path that reaches it. Here that
// path was the command palette, i.e. primary navigation.
//
// Deliberately not a scope analyser. It collects every declared name in
// the file plus a browser/JS allowlist, then reports call-position
// identifiers (not preceded by `.`, so `el.appendChild` is excluded)
// that appear nowhere in that set. Over-reporting is acceptable and
// visible; under-reporting is the failure that matters.
//
// Comments and string bodies are blanked to a same-length run of spaces
// before anything is scanned. Without that, German prose in a comment
// produced 17 false positives on the first run - "combined_rules (nicht
// aktiv)" is not a function call. Blanking rather than deleting keeps
// every reported line number pointing at the real source line.
const fs = require('fs');

const file = process.argv[2];
if (!file) {
  // An uncaught `readFileSync(undefined)` throws a raw ERR_INVALID_ARG_TYPE
  // stack trace. In CI that is indistinguishable from "the gate is
  // broken", which is exactly the state this gate exists to keep the
  // reader from mistaking for a verdict. Exit 2 (usage), distinct from
  // exit 1 (a real finding).
  console.error('usage: node lint-undefined.js <file.js>');
  process.exit(2);
}
if (!fs.existsSync(file)) {
  console.error(`lint-undefined: file not found: ${file}`);
  process.exit(2);
}
let raw;
try {
  raw = fs.readFileSync(file, 'utf8');
} catch (e) {
  console.error(`lint-undefined: cannot read ${file}: ${e.message}`);
  process.exit(2);
}

function blank(text) {
  const out = text.split('');
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    const d = text[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && text[i] !== '\n') { out[i] = ' '; i++; }
    } else if (c === '/' && d === '*') {
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] !== '\n') out[i] = ' ';
        i++;
      }
      if (i < n) { out[i] = ' '; out[i + 1] = ' '; i += 2; }
    } else if (c === '"' || c === "'" || c === '`') {
      const quote = c;
      i++;
      while (i < n && text[i] !== quote) {
        if (text[i] === '\\') { out[i] = ' '; i++; }
        if (i < n) { if (text[i] !== '\n') out[i] = ' '; i++; }
      }
      if (i < n) i++;
    } else {
      i++;
    }
  }
  return out.join('');
}

const src = blank(raw);

// Names declared in this file.
const declared = new Set();
const add = (n) => { if (n) declared.add(n); };
for (const m of src.matchAll(/(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g)) add(m[1]);
for (const m of src.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g)) add(m[1]);
for (const m of src.matchAll(/\b(?:const|let|var)\s*\{([^}]+)\}\s*=/g)) {
  for (const part of m[1].split(',')) add(part.split(':').pop().split('=')[0].trim());
}
for (const m of src.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)/g)) add(m[1]);
for (const m of src.matchAll(/\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g)) add(m[1]);
for (const m of src.matchAll(/\bimport\s*\{([^}]+)\}/g)) {
  for (const part of m[1].split(',')) add(part.trim());
}
// Function parameters, at any indentation, including arrow params.
for (const m of src.matchAll(/function[^(]*\(([^)]*)\)/g)) {
  for (const part of m[1].split(',')) add(part.split('=')[0].trim());
}
for (const m of src.matchAll(/\(([^()]*)\)\s*=>/g)) {
  for (const part of m[1].split(',')) add(part.split('=')[0].trim());
}
for (const m of src.matchAll(/^\s{2}([A-Za-z_$][\w$]*),\s*$/gm)) add(m[1]);

// Anything else that appears at all is treated as declared, which makes
// this conservative rather than clever.
for (const m of src.matchAll(/\b([A-Za-z_$][\w$]*)\s*[:=]/g)) add(m[1]);

// Typed arrays, binary transfer and the File API. Added for the Video
// Studio's upload path, which reads a picked image with `FileReader` and
// base64-encodes it before it crosses the IPC boundary.
//
// They were missing, and the consequence is the one this file exists to
// prevent: a real, correct use of a browser global was reported as an
// undefined identifier. A gate that cries wolf on `FileReader` is a gate
// whose next finding is not read - and the failure this file was written for
// (`pane-tree`, `tree-path`, `isStubCommand`) is exactly the kind of finding
// that then gets dismissed rather than fixed.
const GLOBALS = new Set([
  'Array', 'ArrayBuffer', 'BigInt64Array', 'BigUint64Array', 'Blob', 'Boolean',
  'DataView', 'Date', 'Error', 'File', 'FileList', 'FileReader', 'Float32Array',
  'Float64Array', 'FormData', 'Headers', 'Infinity', 'Int16Array', 'Int32Array',
  'Int8Array', 'Intl', 'JSON', 'Map', 'Math', 'NaN', 'Number', 'Object',
  'Promise', 'Proxy', 'Reflect', 'RegExp', 'Request', 'Response', 'Set',
  'String', 'Symbol', 'TextDecoder', 'TextEncoder', 'URL', 'URLSearchParams',
  'Uint16Array', 'Uint32Array', 'Uint8Array', 'Uint8ClampedArray', 'WeakMap',
  'WeakSet', 'atob', 'btoa', 'decodeURI', 'decodeURIComponent', 'encodeURI',
  'encodeURIComponent',
  'eval', 'fetch', 'isFinite', 'isNaN', 'parseFloat', 'parseInt', 'queueMicrotask',
  'requestAnimationFrame', 'cancelAnimationFrame', 'setInterval', 'clearInterval',
  'setTimeout', 'clearTimeout', 'structuredClone', 'TextDecoder', 'TextEncoder',
  'undefined', 'window', 'document', 'localStorage', 'navigator', 'location',
  'history', 'globalThis', 'BigInt', 'Number_', 'arguments', 'this', 'super',
  // Browser modal globals. `prompt`/`confirm`/`alert` are real DOM APIs, not
  // free identifiers. Listing them keeps the gate from crying wolf on a
  // correct call, which is the failure mode the header of this file warns
  // about explicitly.
  'prompt', 'confirm', 'alert',
  'await', 'async', 'of', 'in', 'new', 'typeof', 'void', 'delete', 'return',
  'true', 'false', 'null', 'if', 'else', 'for', 'while', 'do', 'switch', 'case',
  'break', 'continue', 'try', 'catch', 'finally', 'throw', 'function', 'const',
  'let', 'var', 'class', 'extends', 'static', 'get', 'set', 'yield', 'import',
  'export', 'default', 'from', 'as', 'instanceof', 'instanceof',
]);

// Call-position identifiers: `name(` not preceded by `.` or `?.`.
const bad = [];
const seen = new Set();
const re = /(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(/g;
let m;
while ((m = re.exec(src))) {
  const name = m[1];
  if (declared.has(name) || GLOBALS.has(name)) continue;
  if (seen.has(name)) continue;
  seen.add(name);
  const line = src.slice(0, m.index).split('\n').length;
  bad.push({ name, line });
}

if (bad.length) {
  console.log('undefined in call position:');
  for (const b of bad) console.log('  L' + b.line + ': ' + b.name);
  process.exitCode = 1;
} else {
  console.log('every called identifier is declared');
}