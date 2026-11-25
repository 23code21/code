const fs=require('fs');
let h=fs.readFileSync('pitch.html','utf8');
const toks=[...h.matchAll(/<section class="slide">|<\/section>/g)];
let depth=0, badAt=-1;
toks.forEach((t,i)=>{
  if(t[0].startsWith('<section')) depth++;
  else { depth--; if(depth<0 && badAt<0) badAt=t.index; }
});
console.log('tokens: '+toks.length+'  final depth: '+depth);
if(badAt>=0){
  console.log('stray </section> at char '+badAt);
  console.log('context: ...'+JSON.stringify(h.slice(badAt-140,badAt+60))+'...');
}else if(depth>0){ console.log('missing </section>'); }
