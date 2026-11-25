const fs=require('fs');
const KEEP=new Set(['patch.js','check.js','shot.js','build-pdf.js','deadspace.js','lint.js','arith.js',
  'coverage.js','claims.js','wellformed.js','children.js','why.js','fontcheck.js','tounicode.js',
  'otf2ttf.py','valttf.py','balance.js','diag.js','bom.js','cleanup.js']);
const d='tools';
let removed=0;
for(const n of fs.readdirSync(d)){
  if(!/\.(js|py)$/.test(n)) continue;
  if(KEEP.has(n)) continue;
  fs.unlinkSync(d+'/'+n); removed++;
}
console.log(removed+' Einmalskripte entfernt, '+KEEP.size+' Werkzeuge behalten:');
console.log(fs.readdirSync(d).sort().join('  '));
