const fs=require('fs');
const h=fs.readFileSync('pitch.html','utf8');
const secs=h.split('<section class="slide">').slice(1);
console.log('sections: '+secs.length);
secs.forEach((s,i)=>{
  const head=(s.match(/<h[123][^>]*>([\s\S]{0,70})/)||[])[1]||'(no h)';
  console.log(String(i+1).padStart(2)+': '+head.replace(/<[^>]+>/g,'').replace(/\s+/g,' ').trim().slice(0,58));
});
console.log('\ncloses: '+((h.match(/<\/section>/g)||[]).length));
