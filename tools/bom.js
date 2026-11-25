const fs=require('fs');
const files=['tools/check.js','pitch.html'];
for(const f of files){
  let b=fs.readFileSync(f);
  let had=false;
  if(b.length>=3 && b[0]===0xEF && b[1]===0xBB && b[2]===0xBF){ b=b.slice(3); had=true; }
  // also flag and strip a stray CR-only mess
  if(had) fs.writeFileSync(f,b);
  console.log(f+': BOM '+(had?'entfernt':'nicht vorhanden')+'  ('+b.length+' bytes)');
}
// sweep every tool for a BOM so nothing else breaks later
const dir='tools';
for(const n of fs.readdirSync(dir)){
  if(!/\.(js|py)$/.test(n)) continue;
  const p=dir+'/'+n; let b=fs.readFileSync(p);
  if(b.length>=3 && b[0]===0xEF && b[1]===0xBB && b[2]===0xBF){ fs.writeFileSync(p,b.slice(3)); console.log('  BOM entfernt: '+p); }
}
