const fs=require('fs'),zlib=require('zlib');
const buf=fs.readFileSync('pitch.pdf');
const s=buf.toString('latin1');
const fonts=new Map(); let type3=0, ff2=0, ff3=0, objs=0;
for(const f of s.matchAll(/\/BaseFont\s*\/([^\s/>\]]+)/g)) fonts.set(f[1],(fonts.get(f[1])||0)+1);
for(const f of s.matchAll(/\/Subtype\s*\/Type3/g)) type3++;
for(const f of s.matchAll(/\/FontFile2/g)) ff2++;
for(const f of s.matchAll(/\/FontFile3/g)) ff3++;
// inflate object streams too
const re=/stream/g; let m;
while((m=re.exec(s))){
  if(s.startsWith('endstream',m.index)) continue;
  const ds=s.lastIndexOf('<<',m.index); if(ds<0||m.index-ds>800) continue;
  const dict=s.slice(ds,m.index);
  if(!/\/ObjStm/.test(dict)) continue;
  const lm=/\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(dict); if(!lm) continue;
  let p=m.index+6; while(s[p]==='\r'||s[p]==='\n')p++;
  let out; try{ out=zlib.inflateSync(buf.slice(p,p+parseInt(lm[1]))); }catch(e){ continue; }
  const t=out.toString('latin1'); objs++;
  for(const f of t.matchAll(/\/BaseFont\s*\/([^\s/>\]]+)/g)) fonts.set(f[1],(fonts.get(f[1])||0)+1);
}
console.log('Font-Programme (/BaseFont):');
[...fonts.keys()].sort().forEach(k=>console.log('   '+k));
console.log('');
console.log('Type3-Fonts (Glyphen als Pfade, NICHT durchsuchbar): '+type3);
console.log('/FontFile2 (TrueType eingebettet)                     : '+ff2);
console.log('/FontFile3 (CFF eingebettet)                         : '+ff3);
console.log('Objekt-Streams dekomprimiert                         : '+objs);
console.log('');
const sf=[...fonts.keys()].filter(k=>/SFPro/i.test(k));
console.log(sf.length>0 ? 'SF PRO EINGEBETTET: '+sf.length+' Programme' : 'SF PRO FEHLT');
