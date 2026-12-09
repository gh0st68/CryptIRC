import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Regression checks: private chats closed on one device must reach the server at once and
// reliably, so a phone that is closed right away (its browser killed, its local storage not
// yet written to disk), or whose save went unanswered (vault locked, dead socket), does not
// bring them back on the next start. Multi-device behavior that must keep working: a chat
// reopened on purpose elsewhere comes back, and a new message reopens a closed chat.
// Real frontend in headless Chromium, no server: the WebSocket is a stub that records frames.
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-closedpms-'));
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
const checks=[];
const ok=(name,pass,detail)=>{checks.push({name,pass:!!pass});console.log((pass?'ok ':'NOT OK ')+name+(pass||detail===undefined?'':' — '+JSON.stringify(detail)));};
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
 await send('Network.setBlockedURLs',{urls:['https://*','wss://*','ws://*']});
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 // One signed-in, unlocked phone with three open private chats. The socket is a stub: every
 // frame the page sends is recorded in window.__frames.
 const fixture=`(()=>{
  document.getElementById('auth-screen').style.display='none';
  ['boot-splash','vault-overlay'].forEach(id=>{const e=document.getElementById(id);if(e)e.remove();});
  document.getElementById('app').style.display='flex';
  currentUser='demo'; sessionToken='t';
  networks.length=0;networks.push({config:{id:'n1',label:'TestNet',server:'irc.example.test',port:6697,nick:'me',auto_join:[]},nick:'me',connected:true,registered:true,channels:[]});
  window.__frames=[];
  ws={readyState:1,send(s){window.__frames.push({at:Date.now(),m:JSON.parse(s)});},close(){}};
  _wsAuthed=true;
  queryBufs.n1=new Map([['alice','alice'],['bob','bob'],['carol','carol']]);
  saveQueryBufs(); clearTimeout(_prefsSaveTimer); _prefsPendingSince=0; _prefsLowSince=0;
  window.__frames.length=0;
  setActive(MSGS_CONN,MSGS_TARGET);
  return true;
 })()`;
 let loadNumber=0;
 const load=async()=>{
  const destination='http://127.0.0.1:'+port+'/cryptirc/?fixture='+ ++loadNumber;
  await send('Page.navigate',{url:destination});
  for(let i=0;i<100;i++){
   await sleep(100);
   if(await ev(`location.href===${JSON.stringify(destination)} && typeof setActive==='function' && document.readyState==='complete' && document.getElementById('auth-screen').style.display==='flex'`).catch(()=>false))break;
   if(i===99)throw new Error('fixture did not reach the sign-in screen');
  }
  await ev(`localStorage.clear()`);
  await ev(fixture);
 };
 const saves=()=>ev(`window.__frames.filter(f=>f.m.type==='save_preferences').map(f=>({at:f.at,p:JSON.parse(f.m.prefs),base:f.m.base}))`);
 // What the server would broadcast back for a save it stored unchanged (its own echo).
 const echo=`(()=>{const f=window.__frames.filter(f=>f.m.type==='save_preferences').at(-1);const p=JSON.parse(f.m.prefs);p._prefsRevision=(f.m.base||0)+1;handleEvent({type:'preferences',prefs:JSON.stringify(p)});return true;})()`;

 // 1. Closing a chat is sent to the server at once, not after the 2 s debounce: a phone
 //    that is closed right away must not lose it.
 await load();
 await ev(`window.__t0=Date.now(); document.querySelector('.msgs-row-close').click(); true`);
 await sleep(600);
 let s=await saves();
 const closedKey=await ev(`Object.keys(closedQueries)[0]||null`);
 ok('closing a chat (✕ in Messages) sends the closed set within 0.6 s', s.length>0&&s.some(x=>x.p.closedQueries&&x.p.closedQueries[closedKey]!=null&&!(x.p.queries.n1||[]).some(e=>e[0]===closedKey.split('|')[1])), s.map(x=>Object.keys(x.p.closedQueries||{})));

 // 2. "Close all" sends one save carrying every closed chat, at once.
 await load();
 await ev(`closeAllMessages(); true`);
 await sleep(600);
 s=await saves();
 ok('"Close all" sends all three closed chats within 0.6 s', s.length>0&&['alice','bob','carol'].every(n=>s.at(-1).p.closedQueries['n1|'+n]!=null)&&!(s.at(-1).p.queries.n1||[]).length, s.length);
 ok('"Close all" does not send one save per chat', s.length<=2, s.length);

 // 3. A save nobody answered (the vault was locked, or the socket was already dead) is
 //    sent again; once the server's echo confirms it, it stops.
 await load();
 await ev(`closeQuery('n1','alice'); true`);
 await sleep(2600);   // whenever it went out (at once, or after the old 2 s debounce)
 const first=(await saves()).length;
 await sleep(6000);
 s=await saves();
 ok('an unanswered save is sent again', first>0&&s.length>first&&s.at(-1).p.closedQueries['n1|alice']!=null, {first,now:s.length});
 await ev(echo);
 const confirmed=(await saves()).length;
 await sleep(9000);
 ok('a confirmed save is not sent again', (await saves()).length===confirmed, {confirmed,now:(await saves()).length});

 // 3b. Closed while the socket was down (reconnecting after the phone woke up): nothing
 //     could be sent. Once it is connected again (and the vault is unlocked), it goes out.
 await load();
 await ev(`ws.readyState=3; _wsAuthed=false; closeQuery('n1','carol'); true`);
 await sleep(5000);
 await ev(`ws.readyState=1; _wsAuthed=true; window.__frames.length=0; true`);
 // What the page does on auth_ok / vault unlock (the full handlers also need a real network).
 await ev(`typeof _prefsRetryAfterConnect==='function'&&_prefsRetryAfterConnect(); true`);
 await sleep(5000);
 s=await saves();
 ok('a close made while disconnected is sent after reconnecting', s.length>0&&s.at(-1).p.closedQueries['n1|carol']!=null, s.length);

 // 4. The reopened phone gets the server's copy, which lacks a close this phone made
 //    (its save never arrived): the chat stays closed here AND the phone sends its newer
 //    closed set right away (other devices otherwise keep showing it).
 await load();
 await ev(`closeQuery('n1','bob'); true`);
 await sleep(300);
 await ev(`window.__frames.length=0; _lastFlushTs=0; true`);   // a fresh page: nothing in flight
 await ev(`handleEvent({type:'preferences',prefs:JSON.stringify({_prefsRevision:7,closedQueries:{},_closedQueriesTs:1000,queries:{n1:[['alice','alice'],['bob','bob'],['carol','carol']]},_queriesTs:1000})}); true`);
 await sleep(600);
 s=await saves();
 ok('a stale server copy does not reopen the chat closed here', !(await ev(`queryBufs.n1.has('bob')`)));
 ok('the newer local closed set is sent to the server at once', s.length>0&&s.at(-1).p.closedQueries['n1|bob']!=null&&s.at(-1).base===7, s.length);

 // 5. Multi-device: a chat reopened on purpose on another device (newer closed set without
 //    it) comes back here; a chat closed elsewhere disappears here.
 await load();
 await ev(`closeQuery('n1','carol'); true`);
 await sleep(300);
 await ev(`(()=>{const ts=Number(localStorage.getItem('cryptirc_closed_queries_ts'))+5000;
   handleEvent({type:'preferences',prefs:JSON.stringify({_prefsRevision:9,closedQueries:{'n1|alice':Math.floor(Date.now()/1000)},_closedQueriesTs:ts,
     queries:{n1:[['bob','bob'],['carol','carol']]},_queriesTs:ts})});return true;})()`);
 await sleep(300);
 ok('a chat reopened on purpose on another device comes back', await ev(`queryBufs.n1.has('carol')&&closedQueries['n1|carol']==null`));
 ok('a chat closed on another device is closed here', await ev(`!queryBufs.n1.has('alice')`));

 // 6. A new private message reopens a closed chat (an old replayed one does not).
 await load();
 await ev(`closeQuery('n1','alice'); true`);
 await ev(`addMessage('n1','alice',{ts:Math.floor(Date.now()/1000)-3600,from:'alice',text:'old replay',kind:'privmsg',id:5}); true`);
 ok('an old replayed line does not reopen a closed chat', !(await ev(`queryBufs.n1.has('alice')`)));
 await ev(`addMessage('n1','alice',{ts:Math.floor(Date.now()/1000)+2,from:'alice',text:'new message',kind:'privmsg',id:6}); true`);
 ok('a new message reopens the closed chat', await ev(`queryBufs.n1.has('alice')`));

 ok('no runtime exceptions',errors.length===0, errors.map(e=>e.exception?.description||e.text).slice(0,3));
 socket.close();
 const failed=checks.filter(x=>!x.pass);
 console.log(failed.length?`${failed.length} of ${checks.length} check(s) failed`:`All ${checks.length} checks passed.`);
 if(failed.length) process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
