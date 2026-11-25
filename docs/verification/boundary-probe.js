// What does the boundary-name scan actually see?
//
// Kept as its own file because the gate it backs has to be trustworthy,
// and that claim needs evidence. It previously re-implemented the scan
// with a different forwarder list than the gate, so the two disagreed:
// the probe counted a `plan::validate_rel_path` forwarder as a second
// implementation while the gate did not. Both now call lib/boundaries.js.
//
// Run: node docs/verification/boundary-probe.js

const fs = require('fs');
const path = require('path');

const { CANONICAL_BOUNDARIES, isForwarder } = require('./lib/boundaries.js');
const { productionSection, fnBody } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

const dir = path.join(ROOT, 'crates', 'core', 'src');
for (const f of fs.readdirSync(dir).sort()) {
  if (!f.endsWith('.rs')) continue;
  const src = productionSection(fs.readFileSync(path.join(dir, f), 'utf8'));
  for (const name of CANONICAL_BOUNDARIES) {
    const body = fnBody(src, name);
    if (body === null) continue;
    const forwards = isForwarder(body);
    console.log(JSON.stringify({
      file: f,
      name,
      line: src.slice(0, src.indexOf(body)).split('\n').length,
      bodyBytes: body.length,
      forwards,
      countedAsImplementation: !forwards,
    }));
  }
}