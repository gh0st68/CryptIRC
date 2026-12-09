import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// R3-C: PM protection's "deliver the first message" delivers the WHOLE first message (all of
// its pieces), checked against the real frontend in an isolated browser through handleEvent.
// No login, no IRC. Usage: node scripts/test-r3-C.mjs   (CRYPTIRC_TEST_STATIC=dir: other copy)
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=process.env.CRYPTIRC_TEST_STATIC||path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-r3c-'));
const out=temp;
const server=http.createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname.endsWith('/auth/status')){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({registration:'closed',captcha_enabled:false}));return;}
  const file=path.resolve(staticRoot,u.pathname.replace(/^\/cryptirc\//,'')||'index.html');
  if(!file.startsWith(staticRoot+'/')){res.writeHead(403).end();return;}
  let data=await fs.readFile(file);
  if(file.endsWith('app.js')){
   const controls=await fs.readFile(path.join(staticRoot,'page-controls.js'),'utf8');
   const reactions=await fs.readFile(path.join(staticRoot,'reactions.js'),'utf8');
   data=Buffer.from(controls+'\n'+reactions+'\n'+data.toString().replaceAll('__CRYPTIRC_VERSION__','test').replaceAll('__CRYPTIRC_BUILD__','test'));
  }
  res.setHeader('Content-Type',({'.html':'text/html','.js':'application/javascript','.svg':'image/svg+xml','.json':'application/json','.ttf':'font/ttf','.otf':'font/otf'})[path.extname(file)]||'application/octet-stream');res.end(data);
 }catch{res.writeHead(404).end();}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const port=server.address().port;
const chrome=spawn(process.env.CHROMIUM||'/usr/bin/chromium',['--headless=new','--no-sandbox','--disable-gpu','--remote-debugging-port=0','--user-data-dir='+temp+'/profile','--no-first-run','about:blank'],{stdio:'ignore'});
chrome.on('error',e=>console.error('Chromium:',e.message));
try{
 let cdpPort;
 for(let n=0;n<100;n++){
  try{cdpPort=Number((await fs.readFile(temp+'/profile/DevToolsActivePort','utf8')).split('\n')[0]);break;}catch{await new Promise(r=>setTimeout(r,100));}
 }
 if(!cdpPort)throw new Error('Chromium did not start; set CHROMIUM to its executable path.');
 const targets=await (await fetch('http://127.0.0.1:'+cdpPort+'/json')).json();
const socket=new WebSocket(targets.find(x=>x.type==='page').webSocketDebuggerUrl);
await new Promise(r=>socket.onopen=r);
let id=0;const pending=new Map(),errors=[];
socket.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(m.error):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown') errors.push(m.params.exceptionDetails);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const n=++id;pending.set(n,{resolve,reject});socket.send(JSON.stringify({id:n,method,params}));});
const ev=async(expression)=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));return r.result.value;};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
await send('Runtime.enable');await send('Page.enable');await send('Network.enable');
await send('Network.setBypassServiceWorker',{bypass:true});
await send('Network.setBlockedURLs',{urls:['https://*','wss://*']});
const fixture=`(()=>{
 document.getElementById('auth-screen').style.display='none';
 ['boot-splash','vault-overlay'].forEach(id=>{const e=document.getElementById(id);if(e)e.remove();});
 document.getElementById('app').style.display='flex';
 currentUser='demo';
 networks.length=0;networks.push({config:{id:'preview',label:'TwistedNET',host:'irc.example.test',port:6697,nickname:'ghost',auto_join:['#dev','#lounge','#music']},nick:'ghost',connected:true,registered:true,channels:[{name:'#dev',names:['@ghost','@Alex','+sushi','Maya','nipsey','pr3dicament','river','Sam'],topic:'Development, ideas, and good company.'},{name:'#lounge',names:['Alex','river'],topic:'Take a seat.'},{name:'#music',names:['Maya'],topic:'What are you listening to?'}]});
 applyThemeCSS({...loadAppearance(),theme:'arctic'});
 setActive('preview','#dev');
 const rows=[['Alex','Morning everyone 👋'],['ghost','Hey! Working on a few finishing touches today.'],['sushi','The little details make a difference.'],['Maya','Especially on a phone. A little breathing room goes a long way.'],['nipsey','Agreed. Keep the IRC feel though.'],['ghost','Absolutely. Same channels, same conversations.'],['river','Nice. Looking forward to it!']];
 for(let i=0;i<24;i++){const [from,text]=rows[i%rows.length];addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000)-1440+i*60,from,text,kind:'privmsg',id:100+i});}
 unread.set('preview/#lounge',4);renderSidebar();
 document.getElementById('msg-input').disabled=false;
 document.getElementById('msg-input').placeholder='Message #dev as ghost…';
 document.getElementById('lag-mobile').dataset.empty='0';document.getElementById('lag-mobile-val').textContent='34ms';
 document.getElementById('lag-mobile-dot').classList.add('good');
 scrollForce();return true;
})()`;
const destination='http://127.0.0.1:'+port+'/cryptirc/?fixture=1';
await send('Page.navigate',{url:destination});
for(let i=0;i<80;i++){
 await sleep(100);
 if(await ev(`location.href===${JSON.stringify(destination)} && typeof setActive==='function' && document.readyState==='complete' && document.getElementById('auth-screen').style.display==='flex'`))break;
 if(i===79)throw new Error('fixture did not reach the sign-in screen');
}
await ev(fixture);await sleep(300);
const checks=[];const ok=(name,value,info)=>{checks.push({name,pass:!!value});console.log((value?'ok ':'NOT OK ')+name+(value||info===undefined?'':' '+JSON.stringify(info)));};
// PM protection on (24 h cooldown, deliver the first message, auto-reply on).
await ev(`localStorage.setItem('cryptirc_block_pms','true');localStorage.removeItem('cryptirc_pm_deliver_first');
 localStorage.removeItem('cryptirc_pm_notify');localStorage.setItem('cryptirc_pm_cooldown','24');savePmBlocked([]);
 window.__now=Date.now();Date.now=()=>window.__now;
 // A v3 wire (the piece descriptor is what e2ePieceOf reads); the browser "opens" it as an
 // authenticated Signal message unless the test says otherwise (decryption is not under test).
 window.__wire=(id,i,n,c)=>'[e2edm2]'+btoa(JSON.stringify({h:{d:'QUJD',p:0,n:c},s:[id,i,n],c:'QUJDRA=='}));
 window.__opened=new Map();
 const real=e2eDecryptIncoming;
 e2eDecryptIncoming=async(from,target,text,opts)=>__opened.has(text)?__opened.get(text):real(from,target,text,opts);
 true;`);
const deliver=async(from,text,{kind='Privmsg',after=500,open}={})=>{
 await ev(`(async()=>{window.__now+=${after};
  ${open?`__opened.set(${JSON.stringify(text)},${JSON.stringify(open)});`:''}
  handleEvent({type:'irc_message',kind:${JSON.stringify(kind)},conn_id:'preview',from:${JSON.stringify(from)},target:${JSON.stringify(from)},
   text:${JSON.stringify(text)},ts:Math.floor(window.__now/1000),msg_id:Math.floor(Math.random()*1e9)});
  await _e2eEnqueue('preview',${JSON.stringify(from)},()=>{});await new Promise(r=>setTimeout(r,20));})()`);
};
const shown=(from,match)=>ev(`getBuf('preview',${JSON.stringify(from)}).filter(m=>m.from===${JSON.stringify(from)}&&(String(m.text).includes(${JSON.stringify(match)})||m._dmHistoryWire===${JSON.stringify(match)})).length`);
const blocked=(from)=>ev(`loadPmBlocked().filter(e=>e.from===${JSON.stringify(from)}).length`);
const replies=()=>ev(`_rateQueue.filter(p=>/NOTICE zed |NOTICE yan |NOTICE xia /.test(p.raw||'')).length`).catch(()=>-1);

// 1. A long plain first message the sender's client split into three lines.
await deliver('zed','long first message part one,',{after:0});
await deliver('zed','part two,',{after:900});
await deliver('zed','part three.',{after:1500});
ok('plain: all three lines of the first message are shown',
 await shown('zed','part one')===1&&await shown('zed','part two')===1&&await shown('zed','part three')===1);
ok('plain: none of them is in the blocked list',await blocked('zed')===0);
// A later line (a pause of a few seconds = a new message): blocked, as before.
await deliver('zed','a second message',{after:6000});
ok('plain: a later message is blocked (cooldown)',await shown('zed','a second message')===0&&await blocked('zed')===1);
await deliver('zed','and another',{after:500});
ok('plain: the window does not reopen',await shown('zed','and another')===0&&await blocked('zed')===2);
// The window is bounded: at most 8 follow-up lines, within 15 s.
for(let n=0;n<12;n++) await deliver('yan','flood line '+n,{after:n?1000:0});
const yan=await ev(`getBuf('preview','yan').filter(m=>m.from==='yan').length`);
ok('plain: a flood gets at most the first line + 8 follow-ups (the rest blocked)',yan===9&&await blocked('yan')===3,{yan});
ok('the auto-reply is sent once per sender',await ev(`getBuf('preview','zed').filter(m=>m.kind==='notice'&&/private messages turned off/.test(m.text)).length`)===1);

// 2. A long encrypted (v3 Signal) first message: all pieces of the same authenticated message.
const mid='AAAAAAAAAAAA', other='BBBBBBBBBBBB';
const w=(i,n=3,m=mid,c=i)=>ev(`__wire(${JSON.stringify(m)},${i},${n},${c})`);
const opened=t=>({plaintext:t,encrypted:true,reactionReady:true});
const p0=await w(0),p1=await w(1),p2=await w(2);
await deliver('xia',p0,{after:0,open:opened('piece one ')});
await deliver('xia',p1,{after:2000,open:opened('piece two ')});
// a piece of ANOTHER message, an unauthenticated piece and a repeated piece in between: blocked
const foreign=await w(0,2,other,7), unauth=await w(2,3,mid,8), again=await w(1,3,mid,9);
await deliver('xia',foreign,{after:500,open:opened('foreign piece')});
await deliver('xia',unauth,{after:500,open:{plaintext:'unauthenticated',encrypted:true,reactionReady:false}});
await deliver('xia',again,{after:500,open:opened('repeated piece')});
await deliver('xia',p2,{after:9000,open:opened('piece three')});
ok('v3: all pieces of the first message are shown (paced seconds apart)',
 await shown('xia',p0)===1&&await shown('xia',p1)===1&&await shown('xia',p2)===1);
ok('v3: another message\'s piece, an unauthenticated piece and a repeated index are blocked',
 await shown('xia',foreign)===0&&await shown('xia',unauth)===0&&await shown('xia',again)===0&&await blocked('xia')===3,{b:await blocked('xia')});
await deliver('xia','plain afterwards',{after:500});
ok('v3: after the last piece, the cooldown blocks everything',await shown('xia','plain afterwards')===0&&await blocked('xia')===4);

// 3. Shared-key (v3) pieces count only when this browser opened and verified them.
const psk=await ev(`(()=>{const wire='sd8~'+btoa(JSON.stringify({v:3,n:btoa('n'.repeat(12)),c:btoa('c'.repeat(32)),t:1,s:[${JSON.stringify(mid)},0,2]}));
 const ready=_pmLinePiece({reactionReady:true,pskStatus:'ready'},wire,true), locked=_pmLinePiece({reactionReady:false,pskStatus:'locked'},wire,true);
 return {ready:ready&&ready.id===${JSON.stringify(mid)}&&ready.i===0&&ready.n===2, locked:!!locked?.unauthenticated, plain:_pmLinePiece({},'hello',false)===null};})()`).catch(e=>({error:String(e)}));
ok('shared-key pieces: verified ones carry their message id; unverified ones never release a line',psk.ready&&psk.locked&&psk.plain,psk);
ok('no runtime exceptions',errors.length===0,errors.map(e=>e.exception?.description||e.text).slice(0,3));
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass).map(x=>x.name)};
console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;

}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
