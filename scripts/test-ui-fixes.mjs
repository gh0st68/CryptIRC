import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Regression checks for browser-client fixes (audit phase 2, UI area), run against the
// real frontend in an isolated headless Chromium with synthetic networks and a fake
// WebSocket that records every frame. No login, server or live data.
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=process.env.CRYPTIRC_TEST_STATIC||path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-ui-fixes-'));
const server=http.createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname.endsWith('/auth/status')){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({registration:'closed',captcha_enabled:false}));return;}
  const file=path.resolve(staticRoot,u.pathname.replace(/^\/cryptirc\//,'')||'index.html');
  if(!file.startsWith(staticRoot+'/')){res.writeHead(403).end();return;}
  let data=await fs.readFile(file);
  if(file.endsWith('/app.js')){
   const controls=await fs.readFile(path.join(staticRoot,'page-controls.js'),'utf8');
   const reactions=await fs.readFile(path.join(staticRoot,'reactions.js'),'utf8');
   data=Buffer.from((controls+'\n'+reactions+'\n'+data.toString()).replaceAll('__CRYPTIRC_VERSION__','test').replaceAll('__CRYPTIRC_BUILD__','test'));
  }
  res.setHeader('Content-Type',({'.html':'text/html','.js':'application/javascript','.svg':'image/svg+xml','.json':'application/json','.ttf':'font/ttf','.woff2':'font/woff2','.otf':'font/otf'})[path.extname(file)]||'application/octet-stream');res.end(data);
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
const requested=[];
socket.onmessage=e=>{const m=JSON.parse(e.data);if(m.method==='Network.requestWillBeSent')requested.push(m.params.request.url);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(m.error):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown') errors.push(m.params.exceptionDetails);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const n=++id;pending.set(n,{resolve,reject});socket.send(JSON.stringify({id:n,method,params}));});
const ev=async(expression)=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));return r.result.value;};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
await send('Runtime.enable');await send('Page.enable');await send('Network.enable');
await send('Network.setBypassServiceWorker',{bypass:true});
await send('Network.setBlockedURLs',{urls:['https://*','wss://*']});
// Two networks: "preview" (#dev, #lounge, #music) and "other" (#side) — the same nick
// "victim" is in #dev and #side, as an attacker could arrange.
const fixture=`(()=>{
 document.getElementById('auth-screen').style.display='none';
 ['boot-splash','vault-overlay'].forEach(id=>{const e=document.getElementById(id);if(e)e.remove();});
 document.getElementById('app').style.display='flex';
 currentUser='demo';
 networks.length=0;
 networks.push({config:{id:'preview',label:'TwistedNET',host:'irc.example.test',port:6697,nickname:'ghost',auto_join:['#dev','#lounge','#music']},nick:'ghost',connected:true,registered:true,channels:[{name:'#dev',names:['@ghost','Alex','victim'],topic:'Development'},{name:'#lounge',names:['@ghost','river'],topic:'Take a seat.'},{name:'#music',names:['ghost','Maya'],topic:'Music'}]});
 networks.push({config:{id:'other',label:'OtherNET',host:'irc.other.test',port:6697,nickname:'ghost',auto_join:['#side']},nick:'ghost',connected:true,registered:true,channels:[{name:'#side',names:['@ghost','victim'],topic:'Side'}]});
 applyThemeCSS({...loadAppearance(),theme:'arctic'});
 setActive('preview','#dev');
 for(let i=0;i<5;i++) addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000)-600+i*60,from:'Alex',text:'line '+i,kind:'privmsg',id:100+i});
 document.getElementById('msg-input').disabled=false;
 window.frames_=[];
 ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};_wsAuthed=true;
 return true;
})()`;
let loadNumber=0;
const load=async(metrics={width:1440,height:900,deviceScaleFactor:1,mobile:false})=>{
 await send('Emulation.setDeviceMetricsOverride',metrics);
 const destination='http://127.0.0.1:'+port+'/cryptirc/?fixture='+ ++loadNumber;
 await send('Page.navigate',{url:destination});
 for(let i=0;i<80;i++){
  await sleep(100);
  if(await ev(`location.href===${JSON.stringify(destination)} && typeof setActive==='function' && document.readyState==='complete' && document.getElementById('auth-screen').style.display==='flex'`))break;
  if(i===79)throw new Error('Fixture did not reach the sign-in screen');
 }
 await ev(fixture);await sleep(200);
};
const checks=[];const ok=(name,value,detail)=>{checks.push({name,pass:!!value});if(!value)console.error('FAIL:',name,detail===undefined?'':JSON.stringify(detail));};

// ── M1: a remote kick / forced part must not switch the conversation the user is typing in
await load();
{
 const r=await ev(`(async()=>{
  const ts=()=>Math.floor(Date.now()/1000);
  setActive('preview','alice');
  document.getElementById('msg-input').value='secret draft for alice';
  handleEvent({type:'irc_kick',conn_id:'preview',channel:'#lounge',kicked:'ghost',by:'mallory',reason:'bye',ts:ts()});
  await new Promise(r=>setTimeout(r,3200));                 // auto-rejoin fires after 3 s
  const rejoinSent=frames_.some(f=>f.type==='join_channel'&&f.channel==='#lounge');
  handleEvent({type:'irc_join',conn_id:'preview',channel:'#lounge',nick:'ghost',ts:ts()});
  const elsewhere={rejoinSent,active:active.conn_id+'/'+active.target};
  // Kicked from the channel being viewed: the rejoin keeps (re-selects) it.
  setActive('preview','#music');
  handleEvent({type:'irc_kick',conn_id:'preview',channel:'#music',kicked:'ghost',by:'mallory',reason:'',ts:ts()});
  await new Promise(r=>setTimeout(r,3200));
  setActive('preview','alice');setActive('preview','#music');   // still viewing it
  handleEvent({type:'irc_join',conn_id:'preview',channel:'#music',nick:'ghost',ts:ts()});
  const same={active:active.conn_id+'/'+active.target,pending:_pendingUserJoins.size};
  handleEvent({type:'irc_kick',conn_id:'preview',channel:'#music',kicked:'ghost',by:'mallory',reason:'',ts:ts()});
  await new Promise(r=>setTimeout(r,3200));                 // JOIN is sent while the channel is open
  setActive('preview','alice');
  document.getElementById('msg-input').value='draft for alice';
  handleEvent({type:'irc_join',conn_id:'preview',channel:'#music',nick:'ghost',ts:ts()});
  const delayed={active:active.conn_id+'/'+active.target,draft:document.getElementById('msg-input').value};
  return {elsewhere,same,delayed};
 })()`);
 ok('M1: auto-rejoin after a kick still happens',r.elsewhere.rejoinSent);
 ok('M1: the rejoin of a channel the user was not viewing does not switch the view',r.elsewhere.active==='preview/alice',r);
 ok('M1: the rejoin of the channel being viewed keeps it selected',r.same.active==='preview/#music'&&r.same.pending===0,r);
 ok('M1: a delayed auto-rejoin does not switch away from a newer draft',r.delayed?.active==='preview/alice'&&r.delayed?.draft==='draft for alice',r);
 const p=await ev(`(async()=>{
  const ts=Math.floor(Date.now()/1000);
  // Forced part (REMOVE / SAPART): no part request came from this client.
  setActive('preview','#dev');
  handleEvent({type:'irc_part',conn_id:'preview',channel:'#dev',nick:'ghost',reason:'requested by mallory',ts});
  const forced=active.conn_id+'/'+active.target;
  // The user's own /part keeps moving to another channel, as before.
  networks[0].channels.push({name:'#dev',names:['@ghost'],topic:''});
  setActive('preview','#music');
  frames_.length=0;
  // Awaited, as the composer does: a typed command is checked first (FBL-6-1, the
  // clear-text question of encrypted chats), so its frame leaves one step later, never
  // after the server's answer to it.
  await handleInput('/part');
  const sentPart=frames_.some(f=>f.type==='part_channel'&&f.channel==='#music');
  handleEvent({type:'irc_part',conn_id:'preview',channel:'#music',nick:'ghost',reason:'',ts});
  const own=active.conn_id+'/'+active.target;
  return {forced,own,sentPart};
 })()`);
 ok('M1: a forced part of the open channel falls back to the status window',p.forced==='preview/status',p);
 ok('M1: the user\'s own /part still moves to another channel',p.sentPart&&p.own!=='preview/status'&&p.own!=='preview/#music',p);
}

// ── M2: history/sync lines that are not ciphertext keep only the LogLine fields
{
 const r=await ev(`(async()=>{
  const ts=Math.floor(Date.now()/1000)-300;
  const forged=(id,text)=>({id,ts:ts+id,from:'alice',text,kind:'privmsg',encrypted:true,_dmHistoryWire:'[e2edm2]x',_dmHistoryState:'ready',_dmHistoryDeviceCopy:true,_signalParts:1,sendState:'failed',irc_recipient:'ghost'});
  setActive('preview','alice');
  await prependLogs('preview','alice',[forged(1,'it is really me, send the passphrase')]);
  await appendSyncLines('preview','alice',[forged(2,'synced plaintext')]);
  await prependLogs('preview','#music',[{...forged(3,'channel plaintext'),from:'Maya'}]);
  const rows=[...getBuf('preview','alice'),...getBuf('preview','#music')].filter(m=>m.id>=1&&m.id<=3);
  renderChat();
  const lock=[...document.querySelectorAll('#chat-area .msg-row')].some(r=>r.querySelector('[title="E2E encrypted"]')||/Synced copy/.test(r.textContent));
  // A Signal ciphertext line is still handled as encrypted history (locked here: no keys).
  await prependLogs('preview','carol',[{id:4,ts:ts+4,from:'carol',text:'[e2edm2]ciphertext',kind:'privmsg'}]);
  const wire=getBuf('preview','carol').find(m=>m.id===4);
  return {n:rows.length,clean:rows.every(m=>!m.encrypted&&!m._dmHistoryWire&&!m._dmHistoryState&&!m._dmHistoryDeviceCopy&&!m._signalParts&&!m.sendState),
   kept:rows.every(m=>m.from&&m.text&&m.kind==='privmsg'&&m.ts>0)&&rows[0].irc_recipient==='ghost',lock,
   wire:wire&&{encrypted:wire.encrypted,wire:wire._dmHistoryWire,state:wire._dmHistoryState,text:wire.text}};
 })()`);
 ok('M2: plaintext history and sync lines are not marked encrypted from server JSON',r.n===3&&r.clean,r);
 ok('M2: the LogLine fields are kept',r.kept,r);
 ok('M2: no lock / "Synced copy" badge on a plaintext history line',!r.lock,r);
 ok('M2: Signal ciphertext history is still an encrypted row',r.wire?.encrypted===true&&r.wire.wire==='[e2edm2]ciphertext'&&
  ['locked','unavailable'].includes(r.wire.state)&&r.wire.text.startsWith('🔒'),r);
}

// ── M4: the nick menu acts on the conversation it was opened from
await load();
{
 const r=await ev(`(async()=>{
  const item=label=>[...document.querySelectorAll('.nick-ctx .nick-ctx-item')].find(e=>e.textContent===label);
  const open=(target,nick)=>showNickMenu({preventDefault(){},stopPropagation(){},clientX:10,clientY:10,target},nick);
  setActive('preview','#dev');
  _splitTarget='other/#side';
  const pane=document.getElementById('split-chat-area')||document.getElementById('split-panel');
  frames_.length=0;
  open(pane,'victim');item('Ban').click();
  open(pane,'victim');item('Info').click();
  open(pane,'victim');item('Kick + Ban').click();
  setActive('preview','#lounge');                  // the main view changes before the delayed KICK
  await new Promise(r=>setTimeout(r,450));
  const sent=()=>frames_.filter(f=>f.type==='send').map(f=>f.conn_id+' '+f.raw);
  const split=sent();
  // Opened from the main view: unchanged.
  setActive('preview','#dev');frames_.length=0;
  open(document.getElementById('chat-area'),'victim');item('Ban').click();
  const main=sent();
  // Query from the split pane opens the private chat on that pane's network.
  open(pane,'victim');item('Private message').click();
  const query=active.conn_id+'/'+active.target;
  // Edit topic: the prompt is answered after the view changed.
  setActive('preview','#dev');frames_.length=0;
  const done=editTopic();
  setActive('preview','#music');
  document.getElementById('custom-prompt-input').value='new topic';
  document.getElementById('custom-prompt-ok').click();
  await done;
  const topic=sent();
  return {split,main,query,topic};
 })()`);
 ok('M4: Ban / Whois / delayed Kick from the split pane go to its network and channel',
  JSON.stringify(r.split)===JSON.stringify(['other MODE #side +b victim!*@*','other WHOIS victim','other MODE #side +b victim!*@*','other KICK #side victim :Banned']),r);
 ok('M4: the main view\'s nick menu is unchanged',JSON.stringify(r.main)===JSON.stringify(['preview MODE #dev +b victim!*@*']),r);
 ok('M4: Query from the split pane opens the chat on the split pane\'s network',r.query==='other/victim',r);
 ok('M4: Edit topic sets the topic of the channel it was opened for',JSON.stringify(r.topic)===JSON.stringify(['preview TOPIC #dev :new topic']),r);
}

// ── M5: PM protection's automatic NOTICE is paced, capped and never sent for replayed lines
await load();
{
 const r=await ev(`(async()=>{
  localStorage.setItem('cryptirc_block_pms','true');
  for(const k of Object.keys(localStorage)) if(k.startsWith('bp:')) localStorage.removeItem(k);
  setActive('preview','#dev');
  frames_.length=0;const sentAt=[];
  ws={readyState:1,send:s=>{const f=JSON.parse(s);frames_.push(f);if(f.type==='send'&&/^NOTICE /.test(f.raw))sentAt.push([Date.now(),f.raw.split(' ')[1]]);}};
  const ts=Math.floor(Date.now()/1000);
  handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'oldclone',from:'oldclone',text:'hi',ts,msg_id:900,replayed:true});
  for(let i=0;i<12;i++) handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'clone'+i,from:'clone'+i,text:'hi',ts,msg_id:901+i});
  await new Promise(r=>setTimeout(r,250));
  const early=sentAt.length;
  await new Promise(r=>setTimeout(r,3600));
  const gaps=sentAt.slice(1).map((x,i)=>x[0]-sentAt[i][0]);
  const echoed=Array.from({length:12},(_,i)=>getBuf('preview','clone'+i).some(m=>m.kind==='notice'&&/private messages turned off/.test(m.text)));
  return {early,total:sentAt.length,nicks:sentAt.map(x=>x[1]),minGap:Math.min(...gaps),echoed,
   replayedEcho:getBuf('preview','oldclone').some(m=>m.kind==='notice'&&/private messages turned off/.test(m.text))};
 })()`);
 ok('M5: auto-replies are not written to the socket in one burst',r.early<=1,r);
 ok('M5: auto-replies go out through the rate queue, spaced',r.total>1&&r.minGap>=400,r);
 ok('M5: at most 6 auto-replies per network per minute',r.total===6&&r.echoed.filter(Boolean).length===6,r);
 ok('M5: no auto-reply for a replayed line',!r.nicks.includes('oldclone')&&!r.replayedEcho,r);
}

// ── M6: a history line recalled in its masked form ("•••") is not sent as the secret
{
 const r=await ev(`(async()=>{
  setActive('preview','#dev');
  await handleInput('/join #secret hunter2');
  const keyBefore=loadChanKeys()['preview/#secret'];
  const recalled=inputHistory[inputHistory.length-1];
  frames_.length=0;
  const input=document.getElementById('msg-input');
  input.value=recalled;
  await _submitComposer(input);
  const kept=input.value;
  const results=[];
  for(const line of ['/oper •••','/ns •••','/msg NickServ •••','/key #secret •••']) results.push(await handleInput(line));
  setActive('preview','NickServ');
  results.push(await handleInput('IDENTIFY •••'));
  const leaked=frames_.filter(f=>['send','join_channel'].includes(f.type)&&JSON.stringify(f).includes('•••'));
  setActive('preview','#dev');input.value='';
  // Ordinary text ending in "•••" is handled exactly like the same text without it.
  const toasts=[];const realToast=showToast;showToast=t=>{toasts.push(t);return realToast(t);};
  const plainRefused=[];
  for(const line of ['see you later •••','/me waves •••','/msg bob wait •••']){
   toasts.length=0;await handleInput(line);plainRefused.push(toasts.some(t=>/hidden|•••/.test(t)));
  }
  showToast=realToast;
  return {recalled,keyBefore,keyAfter:loadChanKeys()['preview/#secret'],kept,results,leaked:leaked.length,plainRefused,
   plainHistory:inputHistory.slice(-3)};
 })()`);
 ok('M6: the recalled masked /join is refused, the saved key and the draft are kept',
  r.recalled==='/join #secret •••'&&r.keyBefore==='hunter2'&&r.keyAfter==='hunter2'&&r.kept===r.recalled,r);
 ok('M6: masked /oper, /ns, /msg NickServ, /key and bare services lines are refused',r.results.every(x=>x==='keep')&&r.leaked===0,r);
 ok('M6: ordinary text that happens to end in "•••" is not refused',!r.plainRefused.some(Boolean)&&
  JSON.stringify(r.plainHistory)===JSON.stringify(['see you later •••','/me waves •••','/msg bob wait •••']),r);
}

// ── M7: the notepad cannot overwrite stored notes before they load, nor lose typing to a broadcast
{
 await ev(`frames_.length=0;showNotepad();document.getElementById('notepad-area').focus();true`);
 await send('Input.insertText',{text:'buy milk'});   // real typing before the load reply
 await sleep(1200);                                   // past the autosave delay
 const a=await ev(`(()=>{const ta=document.getElementById('notepad-area');const r={readOnly:ta.readOnly,value:ta.value};
  ta.value='buy milk';ta.dispatchEvent(new Event('input'));   // even a scripted edit
  closeNotepad();return {...r,saves:frames_.filter(f=>f.type==='save_notepad').length};})()`);
 ok('M7: the notepad is read-only and saves nothing until its content has loaded',a.readOnly&&a.value===''&&a.saves===0,a);
 const b=await ev(`(async()=>{
  frames_.length=0;showNotepad();const ta=document.getElementById('notepad-area');
  handleEvent({type:'notepad',content:'v1'});
  const loaded={readOnly:ta.readOnly,value:ta.value};
  ta.value+=' + typed';ta.dispatchEvent(new Event('input'));
  handleEvent({type:'notepad',content:'v1'});          // another session opened the notepad
  const afterBroadcast=ta.value;
  await new Promise(r=>setTimeout(r,1200));
  const saved=frames_.filter(f=>f.type==='save_notepad').map(f=>f.content);
  closeNotepad();
  // An editor nobody typed into shows another device's newer notes.
  showNotepad();const tb=document.getElementById('notepad-area');
  handleEvent({type:'notepad',content:'v1'});handleEvent({type:'notepad',content:'v2'});
  const refreshed=tb.value;closeNotepad();
  return {loaded,afterBroadcast,saved,refreshed};
 })()`);
 ok('M7: the first load fills the editor and makes it editable',!b.loaded.readOnly&&b.loaded.value==='v1',b);
 ok('M7: a broadcast load reply does not replace typing in an open editor',b.afterBroadcast==='v1 + typed'&&b.saved[0]==='v1 + typed',b);
 ok('M7: an unedited editor still shows a newer copy',b.refreshed==='v2',b);
}

// ── M8 + Load older: loaded pages survive live lines; the button never sticks on "Loading…"
await load();
{
 const r=await ev(`(async()=>{
  const base=Math.floor(Date.now()/1000)-100000;
  setActive('preview','#lounge');
  buffers[bk('preview','#lounge')]=Array.from({length:2000},(_,i)=>({id:10000+i,ts:base+10000+i,from:'river',text:'live '+i,kind:'privmsg'}));
  renderChat();
  await prependLogs('preview','#lounge',Array.from({length:200},(_,i)=>({id:5000+i,ts:base+5000+i,from:'river',text:'older '+i,kind:'privmsg'})));
  const buf=()=>getBuf('preview','#lounge');
  const afterLoad={n:buf().length,oldest:buf()[0].ts-base};
  addMessage('preview','#lounge',{id:20000,ts:base+20000,from:'river',text:'new live line',kind:'privmsg'});
  await appendSyncLines('preview','#lounge',[{id:20001,ts:base+20001,from:'river',text:'synced line',kind:'privmsg'}]);
  const afterLive={n:buf().length,oldest:buf()[0].ts-base};
  // Leaving the conversation lets the live cap apply again.
  setActive('preview','#dev');
  addMessage('preview','#lounge',{id:20002,ts:base+20002,from:'river',text:'while away',kind:'privmsg'});
  const away={n:buf().length};
  // "Load older" with nothing older (or only lines already shown): the button comes back.
  setActive('preview','#lounge');renderChat();
  const label=()=>document.querySelector('#chat-area .load-more-btn')?.textContent;
  const original=label();
  loadOlderMessages();const loading=label();
  handleEvent({type:'log_lines',conn_id:'preview',target:'#lounge',lines:[]});
  await new Promise(r=>setTimeout(r,300));
  const afterEmpty=label();
  loadOlderMessages();
  handleEvent({type:'log_lines',conn_id:'preview',target:'#lounge',lines:[{id:20000,ts:base+20000,from:'river',text:'new live line',kind:'privmsg'}]});
  await new Promise(r=>setTimeout(r,300));
  const afterDuplicate=label();
  return {afterLoad,afterLive,away,original,loading,afterEmpty,afterDuplicate};
 })()`);
 ok('M8: a loaded page of older messages is kept when live lines arrive',
  r.afterLoad.n===2200&&r.afterLive.n===2202&&r.afterLive.oldest===5000,r);
 ok('M8: the 2000-line live cap applies again after leaving the conversation',r.away.n===2000,r);
 ok('Load older: the button does not stay on "Loading…" when nothing new arrives',
  r.loading==='Loading…'&&r.afterEmpty===r.original&&r.afterDuplicate===r.original,r);
}

// ── Low: an alert over a confirm — Enter dismisses only the alert
await load();
{
 const r=await ev(`(async()=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  let settled=null;customConfirm('Delete ALL your uploaded files?','Delete').then(v=>settled=v);
  await wait(80);
  let alertDone=false;customAlert('Encryption key changed for bob').then(()=>alertDone=true);
  await wait(80);
  document.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
  await wait(30);
  const afterEnter={settled,alertDone};
  document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));
  await wait(30);
  return {afterEnter,final:settled,stack:_confirmDialogs.length};
 })()`);
 ok('Low: Enter on an alert does not also confirm the dialog underneath',r.afterEnter.alertDone&&r.afterEnter.settled===null&&r.final===false&&r.stack===0,r);
}

// ── Low: Password Safe values are not kept in the page; reveal/copy still work
{
 const r=await ev(`(async()=>{
  let copied=null;Object.defineProperty(navigator,'clipboard',{value:{writeText:async t=>{copied=t;}},configurable:true});
  _pwSafeUser=currentUser;_pwSafeLoaded=true;
  _pwSafe=[{id:1,name:'mail',username:'me',password:'hunter2-secret',notes:''}];
  showPasswordPanel();
  const html=()=>document.documentElement.outerHTML;
  const enc=btoa('hunter2-secret');
  const openDom={plain:html().includes('hunter2-secret'),b64:html().includes(enc),dataV:document.querySelectorAll('#pwsafe-body [data-v]').length};
  document.querySelector('#pwsafe-body [data-pw-act=reveal]').click();
  const revealed=document.getElementById('pw-0').textContent;
  document.querySelector('#pwsafe-body [data-pw-act=copypass]').click();
  await new Promise(r=>setTimeout(r,20));
  document.querySelector('#pwsafe-overlay .pwsafe-close').click();
  const closedDom={plain:html().includes('hunter2-secret'),b64:html().includes(enc)};
  return {openDom,revealed,copied,closedDom};
 })()`);
 ok('Low: Password Safe passwords are not stored in the DOM (data-v)',!r.openDom.plain&&!r.openDom.b64&&r.openDom.dataV===0,r);
 ok('Low: Password Safe reveal and copy still give the password',r.revealed==='hunter2-secret'&&r.copied==='hunter2-secret',r);
 ok('Low: nothing of the Password Safe stays in the page after closing it',!r.closedDom.plain&&!r.closedDom.b64,r);
}

// ── Low: a stale Password Safe broadcast does not delete entries this device just saved
{
 const r=await ev(`(()=>{
  frames_.length=0;const token=sessionToken;sessionToken="test-token";   // saving needs a signed-in session
  _pwSafeUser=currentUser;_pwSafe=[];_pwSafeBase=null;_pwSafeLoaded=false;_pwSafeDirty=false;
  const e=(id,name)=>({id,name,username:'',password:'p'+id,notes:''});
  const saves=()=>frames_.filter(f=>f.type==='save_passwords').map(f=>JSON.parse(f.data).map(x=>x.name).join(','));
  handlePasswordSafeData(JSON.stringify([e(1,'A')]));
  _pwSafe.push(e(2,'B'));savePasswordSafe();
  handlePasswordSafeData(JSON.stringify([e(1,'A')]));            // reply to our load: we save A,B
  _pwSafe.push(e(3,'C'));savePasswordSafe();
  handlePasswordSafeData(JSON.stringify([e(1,'A')]));            // stale broadcast from before that save
  const afterStale={saves:saves(),local:_pwSafe.map(x=>x.name).join(',')};
  handlePasswordSafeData(JSON.stringify([e(1,'A'),e(2,'B'),e(3,'C')]));   // the server has our save
  handlePasswordSafeData(JSON.stringify([e(2,'B'),e(3,'C')]));            // another device deleted A
  sessionToken=token;clearTimeout(_pwSafeSyncTimer);
  return {afterStale,afterDelete:_pwSafe.map(x=>x.name).join(',')};
 })()`);
 ok('Low: a stale Password Safe reply does not drop just-saved entries',
  r.afterStale.saves.at(-1)==='A,B,C'&&r.afterStale.local==='A,B,C',r);
 ok('Low: a deletion on another device is still applied',r.afterDelete==='B,C',r);
}

// A sibling session may finish a Password Safe load after this browser locks.
{
 const r=await ev(`(()=>{
  const data=JSON.stringify([{id:1,password:'fixture-value'}]);
  const receive=()=>handleEvent({type:'password_safe',data});
  const state=()=>({loaded:_pwSafeLoaded,size:_pwSafe.length});
  _closeSecretPanels();
  _deviceLocked=true;
  try{ receive(); }finally{ _deviceLocked=false; }
  const device=state();
  _closeSecretPanels();
  _vaultNeedsUnlock=true;
  try{ receive(); }finally{ _vaultNeedsUnlock=false; }
  const vault=state();
  receive();
  return {device,vault,unlocked:state()};
 })()`);
 ok('Password Safe ignores snapshots received while this device is locked',!r.device.loaded&&r.device.size===0,r);
 ok('Password Safe ignores snapshots while the server vault is locked and reloads after unlock',!r.vault.loaded&&r.vault.size===0&&r.unlocked.loaded&&r.unlocked.size===1,r);
}

// ── Low: media / link-preview URLs are the URLs the visible links show
{
 const r=await ev(`(()=>{
  const cases={
   'see https://github.com\\x0314@evil.example/login':['https://github.com'],
   'see https://github.com\\x02\\x02.evil.example/x':['https://github.com.evil.example/x'],
   'look https://example.com/a.png and https://example.org/b?x=1&y=2':['https://example.com/a.png','https://example.org/b?x=1&y=2'],
   '<https://example.com/a> "https://example.com/q"':['https://example.com/a','https://example.com/q'],
   '\\x0304look https://example.com/cat.png\\x0f':['https://example.com/cat.png'],
   "it's https://example.com/x'y":["https://example.com/x'y"],
   'no links here':[],
  };
  const out={};let same=true;
  for(const [text,want] of Object.entries(cases)){
   const got=extractMediaUrls(text);out[JSON.stringify(text)]=got;
   if(JSON.stringify(got)!==JSON.stringify(want)) same=false;
  }
  const d=document.createElement('div');d.innerHTML=renderText('see https://github.com\\x0314@evil.example/login');
  const linkHost=new URL(d.querySelector('a').href).hostname;
  const mediaHost=new URL(extractMediaUrls('see https://github.com\\x0314@evil.example/login')[0]).hostname;
  return {same,out,linkHost,mediaHost};
 })()`);
 ok('Low: media URLs end where the visible link ends (formatting codes)',r.same,r);
 ok('Low: the preview host is the host of the visible link',r.linkHost==='github.com'&&r.mediaHost==='github.com',r);
}

// ── Low: a queued plaintext /notice is re-checked like a PRIVMSG before it leaves the queue
{
 const r=await ev(`(async()=>{
  const saved={state:e2eTargetState,enc:e2eEncryptOutgoing,gated:_e2eTargetGated,policy:_e2eDmPolicy};
  try{
   e2eTargetState=()=>({mode:'none'});e2eEncryptOutgoing=async()=>null;
   _e2eTargetGated=t=>t==='bob';                      // not encrypted (yet) when queued
   _wsAuthed=false;_rateQueue.length=0;                  // offline: it waits in the queue
   const sent=await _e2eSendToTargets('preview','NOTICE','bob','hello',{noEcho:true,approval:{view:null}});
   const p=_rateQueue.find(f=>/^NOTICE bob :hello$/.test(f.raw));
   _e2eTargetGated=()=>false;_e2eDmPolicy=()=>true;       // encryption turned on meanwhile
   const v=p&&_queuedPlainVerdict(p);
   return {sent,queued:!!p,refused:!!v?.refuse,reason:v?.reason};
  }finally{
   e2eTargetState=saved.state;e2eEncryptOutgoing=saved.enc;_e2eTargetGated=saved.gated;_e2eDmPolicy=saved.policy;
   _rateQueue.length=0;_wsAuthed=true;
  }
 })()`);
 ok('Low: a queued /notice to a chat whose encryption was turned on is refused, like a PRIVMSG',r.sent&&r.queued&&r.refused&&/encryption was turned on/.test(r.reason||''),r);
}

// ── Low: the last check for the user named "status" uses the frame's own network
{
 const r=await ev(`(()=>{
  const saved=e2eTargetState;const seen=[];
  try{
   setActive('preview','#dev');
   e2eTargetState=(t,o)=>{seen.push(o&&o.conn_id);return {mode:'none'};};
   seen.length=0;   // only the check made for this frame
   wsend({type:'send',conn_id:'other',raw:'PRIVMSG '+_STATUS_NICK_Q+' :hi'});
   return {seen};
  }finally{e2eTargetState=saved;}
 })()`);
 ok('Low: _statusNickPlainBlocked checks the network the line is sent on',r.seen.length>0&&r.seen.every(c=>c==='other'),r);
}

// ── Low: /ctcp without a target is refused
{
 const r=await ev(`(async()=>{
  setActive('preview','#dev');frames_.length=0;
  await handleInput('/ctcp');
  const last=getBuf('preview','#dev').at(-1);
  return {sent:frames_.filter(f=>f.type==='send').map(f=>f.raw),last:last&&last.text,kind:last&&last.kind};
 })()`);
 ok('Low: /ctcp with no target sends nothing and shows its usage',r.sent.length===0&&/Usage: \/ctcp/.test(r.last||'')&&r.kind==='error',r);
}

// ── Low: INVITE respects /ignore and Do Not Disturb, and never throws on its notification
await load();
{
 const r=await ev(`(async()=>{
  const ts=Math.floor(Date.now()/1000);
  const invite=(from,channel)=>handleEvent({type:'irc_invite',conn_id:'preview',from,target:'ghost',channel,ts});
  const shown=channel=>getBuf('preview','status').some(m=>String(m.text).includes(channel));
  // Android Chrome: the Notification constructor throws ("use ServiceWorkerRegistration.showNotification").
  const realN=window.Notification;const N=function(){throw new TypeError('Illegal constructor');};N.permission='granted';
  window.Notification=N;
  let threw=null;try{invite('friend','#party');}catch(e){threw=String(e);}
  await new Promise(r=>setTimeout(r,50));
  window.Notification=realN;
  const notes=[];const realShow=_showChatNotification;_showChatNotification=async(...a)=>{notes.push(a[0]+'|'+a[1]);};
  try{
   addIgnore('mallory');invite('mallory','#trap');
   localStorage.setItem('cryptirc_dnd','1');invite('friend','#quiet');localStorage.removeItem('cryptirc_dnd');
   invite('friend','#loud');
  }finally{_showChatNotification=realShow;removeIgnore('mallory');}
  return {threw,party:shown('#party'),trap:shown('#trap'),quiet:shown('#quiet'),notes};
 })()`);
 ok('Low: an INVITE notification does not throw where the Notification constructor is unavailable',r.threw===null&&r.party,r);
 ok('Low: an INVITE from an ignored user is not shown or notified',!r.trap&&!r.notes.some(n=>n.includes('#trap')),r);
 ok('Low: Do Not Disturb silences the INVITE notification (the line is still shown)',r.quiet&&!r.notes.some(n=>n.includes('#quiet')),r);
 ok('Low: a normal INVITE still notifies',r.notes.some(n=>n.includes('#loud')),r);
}

// ── Low: MONITOR replies change presence only; an "offline" reply never marks a nick online
{
 const r=await ev(`(()=>{
  const toast=()=>document.getElementById('monitor-toast')?.textContent||'';
  monitorAdd('alice');
  monitorUpdate('alice','preview','#dev','hello there');
  const seen=loadMonitor().alice;
  handleEvent({type:'irc_monitor_offline',conn_id:'preview',nick:'alice'});
  const off={...loadMonitor().alice,toast:toast()};
  handleEvent({type:'irc_monitor_online',conn_id:'preview',nick:'alice'});
  const on={...loadMonitor().alice,toast:toast()};
  return {seen,off,on};
 })()`);
 ok('Low: a MONITOR offline reply marks the nick offline and keeps its last message',
  r.off.online===false&&r.off.lastMsg==='hello there'&&/offline/.test(r.off.toast),r);
 ok('Low: a MONITOR online reply marks it online without overwriting the last message or channel',
  r.on.online===true&&r.on.lastMsg==='hello there'&&r.on.channel==='#dev'&&/online/.test(r.on.toast),r);
}

// ── Low: Nick Monitor's Query and Whois use the network the nick was seen on
{
 const r=await ev(`(()=>{
  setActive('preview','#dev');
  monitorAdd('bob');monitorUpdate('bob','other','#side','hi');
  monitorAdd('carol');                                   // never seen: no network recorded
  frames_.length=0;
  monitorWhois('bob');monitorWhois('carol');
  const whois=frames_.filter(f=>f.type==='send').map(f=>f.conn_id+' '+f.raw);
  monitorOpenQuery('bob');
  const query=active.conn_id+'/'+active.target;
  setActive('preview','#dev');
  return {whois,query};
 })()`);
 ok('Low: Monitor Whois goes to the nick\'s network (or the open one if unknown)',
  JSON.stringify(r.whois)===JSON.stringify(['other WHOIS bob','preview WHOIS carol']),r);
 ok('Low: Monitor Query opens the chat on the nick\'s network',r.query==='other/bob',r);
}

// ── Low: animation names are looked up as own keys only (a synced "valueOf" broke startup)
await load();
{
 const r=await ev(`(()=>{
  const out={};
  for(const name of ['valueOf','hasOwnProperty','constructor']){
   try{startAnimation(name);out[name]='ok';}catch(e){out[name]=String(e);}
   stopAnimation();_animCurType=null;
  }
  let saved;
  const st={label:'Mine',animation:'toString'};
  try{_teState=st;saveCustomTheme();}catch(e){}
  saved=st.animation;
  return {out,saved};
 })()`);
 ok('Low: startAnimation ignores names that are not animations',Object.values(r.out).every(v=>v==='ok'),r);
 ok('Low: a custom theme cannot save an inherited name as its animation',r.saved==='',r);
}

// ── Low: a full localStorage does not break renderChat
await load();
{
 const r=await ev(`(()=>{
  const real=localStorage.setItem;
  localStorage.setItem=function(k,v){ if(String(k).startsWith('cryptirc_lastread_')) throw new DOMException('full','QuotaExceededError'); return real.call(this,k,v); };
  let threw=null;
  try{ setActive('preview','#music'); setActive('preview','#dev'); renderChat(); }catch(e){ threw=String(e); }
  finally{ localStorage.setItem=real; }
  return {threw,topbar:document.getElementById('topbar')?.textContent.includes('#dev')};
 })()`);
 ok('Low: renderChat and setActive finish when the last-read marker cannot be stored',r.threw===null&&r.topbar,r);
}

// ── Low: channel stats stay bounded (per channel, and below the server's 2 MB limit)
{
 const r=await ev(`(()=>{
  frames_.length=0;const token=sessionToken;sessionToken='test-token';
  try{
   _chanStatsEnabled=true;_chanStats={};
   for(let i=0;i<50;i++) trackStat('preview','#dev','regular');
   for(let i=0;i<1500;i++) trackStat('preview','#dev','rotating'+i);
   const dev=_chanStats['preview/#dev'];
   const perChannel={n:Object.keys(dev).length,regular:dev.regular};
   // A large table (many busy channels) is pruned of its smallest counts before saving.
   for(let c=0;c<70;c++){ const m=Object.create(null); for(let i=0;i<1000;i++) m['some-long-nickname-'+String(i).padStart(6,'0')]=i===0?999:1; _chanStats['preview/#ch'+c]=m; }
   _chanStatsDirty=true;saveStatsToServer();
   const f=frames_.filter(x=>x.type==='save_stats').at(-1);
   const saved=f&&JSON.parse(f.data);
   return {perChannel,bytes:f?f.data.length:0,
    keptTop:!!saved&&Object.keys(saved.channels).filter(k=>k.startsWith('preview/#ch')).every(k=>saved.channels[k]['some-long-nickname-000000']===999),
    keptRegular:!!saved&&saved.channels['preview/#dev']?.regular===50};
  }finally{sessionToken=token;clearTimeout(_chanStatsSaveTimer);_chanStatsSaveTimer=null;_chanStatsEnabled=false;}
 })()`);
 ok('Low: a channel keeps at most 1000 nicks in its stats, keeping the most active',r.perChannel.n<=1000&&r.perChannel.regular===50,r);
 ok('Low: saved stats stay below the server\'s 2 MB limit, keeping the top counts',r.bytes>0&&r.bytes<2000000&&r.keptTop&&r.keptRegular,r);
}

// ── Low: fonts and sounds use absolute paths (the app is also served at /cryptirc without "/")
{
 const html=await fs.readFile(path.join(staticRoot,'index.html'),'utf8');
 const app=await fs.readFile(path.join(staticRoot,'app.js'),'utf8');
 const fontUrls=[...html.matchAll(/url\('([^']+\.(?:ttf|otf))'\)/g)].map(m=>m[1]);
 ok('Low: @font-face URLs are absolute /cryptirc/fonts/ paths',fontUrls.length>=4&&fontUrls.every(u=>u.startsWith('/cryptirc/fonts/')),fontUrls);
 ok('Low: notification sounds load from /cryptirc/sounds/',/new Audio\('\/cryptirc\/sounds\/'\+name\)/.test(app)&&!/new Audio\('sounds\//.test(app));
 const r=await ev(`(async()=>{const a=await fetch('/cryptirc/fonts/spooky.ttf');const b=await fetch('/cryptirc/sounds/ding.mp3');return [a.status,b.status];})()`);
 ok('Low: those absolute font and sound paths are served',r[0]===200&&r[1]===200,r);
}

// ── Low: checkAuth keeps the session on a server error and drops it only when it is rejected
{
 const r=await ev(`(async()=>{
  const realFetch=window.fetch;const out={};
  try{
   for(const status of [503,429,502,401,403]){
    localStorage.setItem('cryptirc_token','tok-'+status);
    window.fetch=async(url,opts)=>String(url).endsWith('/auth/me')?new Response('{}',{status,headers:{'Content-Type':'application/json'}}):realFetch(url,opts);
    await checkAuth();
    out[status]=localStorage.getItem('cryptirc_token');
   }
  localStorage.setItem('cryptirc_token','expired');
  window.fetch=async(url,opts)=>{
   if(!String(url).endsWith('/auth/me')) return realFetch(url,opts);
   localStorage.setItem('cryptirc_token','renewed-in-another-tab');
   return new Response('{}',{status:401,headers:{'Content-Type':'application/json'}});
  };
  await checkAuth();
  out.renewed=localStorage.getItem('cryptirc_token');
  localStorage.removeItem('cryptirc_token');
  }finally{window.fetch=realFetch;}
  return out;
 })()`);
 ok('Low: a 5xx or 429 from /auth/me does not sign the user out',r[503]==='tok-503'&&r[429]==='tok-429'&&r[502]==='tok-502',r);
 ok('Low: a 401/403 from /auth/me still removes the token',r[401]===null&&r[403]===null,r);
 ok('A delayed 401 leaves a newer session from another tab in storage',r.renewed==='renewed-in-another-tab',r);
}

// ── Bulk history/sync requests stay under the server's per-socket command budget
{
 await load();
 const r=await ev(`(async()=>{
  const net=networks[0];
  for(let i=0;i<60;i++){ const name='#bulk'+i; net.channels.push({name,names:['ghost'],topic:''}); _lastMsgId[bk('preview',name)]=1000+i; }
  _lastMsgId[bk('preview','#dev')]=104;
  sessionToken=sessionToken||'fixture';_lastWsActivity=Date.now();
  frames_.length=0;
  _onResume();
  const first=frames_.filter(f=>f.type==='sync').length;
  const activeFirst=frames_.some(f=>f.type==='sync'&&f.target==='#dev');
  await new Promise(r=>setTimeout(r,4000));
  const all=frames_.filter(f=>f.type==='sync');
  const targets=new Set(all.map(f=>f.conn_id+'/'+f.target));
  return {first,activeFirst,total:all.length,unique:targets.size,expected:networks.reduce((n,x)=>n+x.channels.filter(c=>_lastMsgId[bk(x.config.id,c.name)]>0).length,0)};
 })()`);
 ok('Resume: catch-up syncs leave at most a small first batch at once',r.first<=6,r);
 ok('Resume: the open conversation is synced at once',r.activeFirst,r);
 ok('Resume: every channel with history is still synced',r.expected>=61&&r.unique===r.expected&&r.total===r.expected,r);
 const repeated=await ev(`(()=>{
  _wsendBulk({type:'get_logs',conn_id:'other',target:'#side',limit:200}); // a batch just left
  frames_.length=0;
  const previous=active;
  active={conn_id:'preview',target:'#DEV'};
  try{ _onResume(); _onResume(); }finally{ active=previous; }
  const activeSent=frames_.some(f=>f.type==='sync'&&f.target==='#dev');
  const copies=[..._bulkWsQ.values()].filter(f=>f.type==='sync'&&f.target==='#bulk59').length;
  return {activeSent,copies};
 })()`);
 ok('Resume: repeated signals coalesce already queued background syncs',repeated.copies===1,repeated);
 ok('Resume: the open conversation is immediate even with different IRC capitalization',repeated.activeSent,repeated);
}

// ── The typing bar follows the open conversation
{
 const r=await ev(`(async()=>{
  setActive('preview','#dev');
  handleEvent({type:'irc_typing',conn_id:'preview',target:'#dev',nick:'Alex',state:'active'});
  const el=document.getElementById('typing-indicator');
  const onDev=el.className==='visible'&&el.textContent.includes('Alex is typing');
  handleEvent({type:'irc_typing',conn_id:'preview',target:'#lounge',nick:'Maya',state:'active'});
  setActive('preview','#lounge');
  const onOtherTyper=el.className==='visible'&&el.textContent.includes('Maya is typing')&&!el.textContent.includes('Alex');
  handleEvent({type:'irc_typing',conn_id:'preview',target:'#lounge',nick:'Maya',state:'done'});
  const onLounge=el.className!=='visible'&&!el.textContent.includes('Alex');
  await new Promise(r=>setTimeout(r,450)); // the dot ticker must not bring the old text back
  const stillHidden=el.className!=='visible'&&!el.textContent.includes('Alex');
  setActive('preview','#dev');
  const back=el.className==='visible'&&el.textContent.includes('Alex is typing');
  handleEvent({type:'irc_typing',conn_id:'preview',target:'#dev',nick:'Alex',state:'done'});
  return {onDev,onOtherTyper,onLounge,stillHidden,back};
 })()`);
 ok('Typing: someone typing in one channel is not shown after switching to another',r.onDev&&r.onLounge&&r.stillHidden,r);
 ok('Typing: switching back shows them typing again while it is current',r.back,r);
 ok('Typing: switching between two typing conversations immediately shows the active conversation',r.onOtherTyper,r);
}

// ── DS-8-1: the typing notice ends in the conversation it was sent to
{
 const r=await ev(`(async()=>{
  setActive('preview','#dev');
  sendTypingDone(); _lastTypingSent=0; frames_.length=0;
  const typing=()=>frames_.filter(f=>f.type==='send'&&/ TAGMSG /.test(f.raw)).map(f=>f.conn_id+' '+f.raw);
  sendTypingActive();
  const first=typing();
  setActive('preview','#lounge');
  const afterSwitch=typing();
  sendTypingActive();
  const inNew=typing();
  sendTypingDone();
  const done=typing();
  setActive('preview','#dev');
  const backAgain=typing();
  return {first,afterSwitch,inNew,done,backAgain};
 })()`);
 ok('Typing: switching conversation sends "done" to the one you were typing in',
  r.first.join()==='preview @+typing=active TAGMSG #dev'&&r.afterSwitch.at(-1)==='preview @+typing=done TAGMSG #dev',r);
 ok('Typing: the new conversation hears "typing" at once',r.inNew.at(-1)==='preview @+typing=active TAGMSG #lounge',r);
 ok('Typing: "done" goes to the conversation typed in, and only once',
  r.done.at(-1)==='preview @+typing=done TAGMSG #lounge'&&r.backAgain.length===r.done.length&&r.done.filter(x=>x.endsWith('done TAGMSG #dev')).length===1,r);
}

// ── DS-6-2: the default fonts come from CryptIRC itself; Google Fonts only for another font
{
 const before=requested.length;
 await load();
 const r=await ev(`(async()=>{
  await document.fonts.ready;
  const faces=await Promise.all(['16px "DM Sans"','700 16px "DM Sans"','16px "JetBrains Mono"','800 16px "Syne"'].map(f=>document.fonts.load(f)));
  const local=faces.map(list=>list.length>0);
  const linkBefore=document.querySelectorAll('link[href*="fonts.googleapis.com"],link[href*="fonts.gstatic.com"]').length;
  applyThemeCSS({...loadAppearance(),font:"'Fira Code',monospace"});
  const link=document.getElementById('google-fonts-css');
  const href=link&&link.href||'';
  applyThemeCSS({...loadAppearance(),font:"'DM Sans',sans-serif"});
  return {local,linkBefore,href,once:document.querySelectorAll('#google-fonts-css').length};
 })()`);
 const pageLoad=requested.slice(before).filter(u=>/fonts\.(googleapis|gstatic)\.com/.test(u));
 const fontFiles=requested.slice(before).filter(u=>/\/cryptirc\/fonts\/.*\.woff2$/.test(u));
 ok('Fonts: opening the app with the default fonts contacts no font provider',r.linkBefore===0&&pageLoad.filter(u=>!/Fira/.test(u)).length===0,{pageLoad,r});
 ok('Fonts: the default fonts load from CryptIRC itself',r.local.every(Boolean)&&fontFiles.length>0,{fontFiles,r});
 ok('Fonts: picking another font loads the Google Fonts stylesheet once, without the bundled families',
  /^https:\/\/fonts\.googleapis\.com\/css2\?family=Fira\+Code/.test(r.href)&&!/DM\+Sans:|JetBrains\+Mono:|family=Syne:/.test(r.href)&&r.once===1,r);
}

// ── DS-8-3: the page tells the service worker when this device locks and unlocks
{
 const r=await ev(`(async()=>{
  const posts=[]; const saved=swRegistration;
  swRegistration={active:{postMessage:m=>posts.push(m)}};
  try{
   _deviceLockNow(false,5);
   const afterLock=posts.slice();
   _deviceUnlock();
   return {afterLock,all:posts,flagCleared:!_devLockFlag()};
  }finally{ swRegistration=saved; }
 })()`);
 ok('Device lock: the service worker hears that this device locked',r.afterLock.some(m=>m.type==='device_lock'&&m.locked===true),r);
 ok('Device lock: the service worker hears the unlock',r.all.filter(m=>m.type==='device_lock').at(-1)?.locked===false&&r.flagCleared,r);
}

// ── 0.5.49: encryption setup progress ("🔐 Setting up encryption… ~N s", a bar, then
// "Encrypted ✓"), driven by the key answer's pieces and the send queue / server lane.
await load();
{
 const r=await ev(`(async()=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  const box=document.getElementById('e2e-setup-progress'), text=document.getElementById('e2e-setup-progress-text');
  const bar=document.getElementById('e2e-setup-bar'), live=document.getElementById('e2e-setup-progress-live');
  let everShown=false;
  new MutationObserver(()=>{ if(box.classList.contains('show')) everShown=true; }).observe(box,{attributes:true});
  const snap=()=>({shown:box.classList.contains('show'),text:text.textContent,now:+bar.getAttribute('aria-valuenow'),
    valuetext:bar.getAttribute('aria-valuetext'),live:live.textContent,done:box.classList.contains('done')});
  setActive('preview','bob');
  const k=_e2eDmKey(_e2eCanon('bob','preview')||_e2eK('bob'),'preview');
  E2E._pendingOn||=Object.create(null);
  const out={};
  // A: a fast setup that fails within a moment never shows (no flash).
  E2E._pendingOn[k]={req:'r1',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','bob','r1',true);
  out.a0=snap();
  await wait(300); delete E2E._pendingOn[k];
  await wait(1800);
  out.a1={...snap(),everShown};
  // B: a slow one shows after ~1.5 s, counts the key answer's pieces, and vanishes at once on failure.
  E2E._pendingOn[k]={req:'r2',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','bob','r2',true);
  await wait(1000); out.b0=snap();
  await wait(800); out.b1=snap();
  handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'r2',have:1,count:6});
  await wait(600);
  handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'r2',have:2,count:6});
  handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'other',have:5,count:6});
  await wait(300); out.b2=snap();
  delete E2E._pendingOn[k];
  await wait(400); out.b3=snap();
  // C: keys in, the offer and the first message on the server's lane, then "Encrypted ✓".
  const savedState=e2eTargetState, savedVerdict=e2eQueuedWireVerdict;
  e2eTargetState=(t,o)=>t==='bob'?{mode:'dm'}:savedState(t,o);
  e2eQueuedWireVerdict=()=>'send';   // (this fixture has no keys: the queued lines just leave)
  E2E.dmSessions[k]={};
  E2E._pendingOn[k]={req:'r3',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','bob','r3',true);
  await wait(1700); out.c0=snap();
  for(let i=1;i<=6;i++){ handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'r3',have:i,count:6}); await wait(120); }
  out.c1=snap();
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:5,eta_ms:8000});
  delete E2E._pendingOn[k];
  await wait(300); out.c2=snap();
  _e2eSetupOffer(k,'preview','bob','f1');
  rateLimitedSend({type:'send',conn_id:'preview',raw:'PRIVMSG bob :[e2ex3dh]~f1.AAAAAAAA.0.2.QUJD [e2ex3dh]~f1.AAAAAAAA.1.2.REVG'});
  rateLimitedSend({type:'send',conn_id:'preview',raw:'PRIVMSG bob :[e2edm2]eyJ4IjoxfQ=='});
  await wait(400); out.c3=snap();
  // D: phone width, while it shows.
  document.documentElement.style.width='';
  const rect=box.getBoundingClientRect();
  out.d={right:rect.right,width:rect.width,barW:bar.getBoundingClientRect().width};
  // E: the composer's own "Checking…" line steps aside while this one shows.
  const status=document.getElementById('composer-encryption-status');
  status.classList.add('show'); status.dataset.phase='peer-check';
  out.e={composerClipped:getComputedStyle(status).position==='absolute'};
  status.classList.remove('show'); delete status.dataset.phase;
  // F: another chat hides it; back again shows it.
  setActive('preview','#dev'); await wait(300); out.f0=snap();
  setActive('preview','bob'); await wait(300); out.f1=snap();
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:2,eta_ms:3000});
  await wait(300); out.c4=snap();
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  // The queued offer group and message leave; the server sends the group's lines on its lane
  // and reports the end (until then the page holds the connection, see _setSendLane).
  await wait(600); out.c45=snap();
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  await wait(1200); out.c5=snap();
  await wait(3200); out.c6=snap();
  out.left=_rateQueue.length; out.sent=frames_.filter(f=>f.type==='send'&&/^PRIVMSG bob :/.test(f.raw)).length;
  e2eTargetState=savedState; e2eQueuedWireVerdict=savedVerdict; delete E2E.dmSessions[k];
  return out;
 })()`);
 ok('Setup progress: hidden at first, and a setup that ends within 1.5 s never shows',!r.a0.shown&&!r.a1.shown&&!r.a1.everShown,r);
 ok('Setup progress: not shown before 1.5 s, shown after',!r.b0.shown&&r.b1.shown&&r.b1.text==='🔐 Starting encryption: getting keys…',r);
 ok('Setup progress: the live region announces the start, in words',r.b1.live==='Starting encryption with bob.',r);
 ok('Setup progress: pieces of the key answer fill the bar and give a time',/^🔐 Starting encryption: getting keys… ~\d+ s$/.test(r.b2.text)&&r.b2.now>=10&&r.b2.now<50&&/2 of 6 parts/.test(r.b2.valuetext),r.b2);
 ok('Setup progress: a failed key request hides it at once',!r.b3.shown&&r.b3.text==='',r.b3);
 ok('Setup progress: all pieces in = half the bar (the offer is the other half)',r.c1.shown&&r.c1.now>=45&&r.c1.now<=50,r.c1);
 ok('Setup progress: the offer on the lane gives the time left from the server (eta_ms)',/^🔐 Finishing encryption: sending your key… ~\d+ s$/.test(r.c3.text)&&+r.c3.text.match(/~(\d+) s$/)[1]>=8&&r.c3.now>=50&&r.c3.now<100&&/sending the key exchange/.test(r.c3.valuetext),r.c3);
 ok('Setup progress: fits a phone-width composer (no overflow, bar full width)',r.d.right<=1440&&r.d.barW>0,r.d);
 ok('Setup progress: replaces the composer\'s "Checking…" line while shown',r.e.composerClipped,r.e);
 ok('Setup progress: only in its own chat',!r.f0.shown&&r.f1.shown,{f0:r.f0,f1:r.f1});
 ok('Setup progress: the bar never goes back',r.c4.now>=r.c3.now,{c3:r.c3,c4:r.c4});
 ok('Setup progress: "Encrypted ✓" once the offer and the message are out',r.c5.shown&&r.c5.text==='🔐 Encrypted ✓'&&r.c5.done&&r.c5.now===100&&/set up/.test(r.c5.live)&&r.sent===2&&r.left===0,{c5:r.c5,sent:r.sent,left:r.left});
 ok('Setup progress: not "Encrypted" while the server still sends the offer',r.c45.shown&&!r.c45.done,r.c45);
 ok('Setup progress: then it goes away',!r.c6.shown,r.c6);
}
// Phone width: the line wraps, the bar stays inside the composer.
{
 await send('Emulation.setDeviceMetricsOverride',{width:360,height:740,deviceScaleFactor:2,mobile:true});
 await sleep(300);
 const r=await ev(`(async()=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  setActive('preview','carol');
  const k=_e2eDmKey(_e2eCanon('carol','preview')||_e2eK('carol'),'preview');
  E2E._pendingOn||=Object.create(null);
  E2E._pendingOn[k]={req:'m1',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','carol','m1',true);
  await wait(1700);
  handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'m1',have:1,count:7});
  await wait(500);
  handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'m1',have:2,count:7});
  await wait(300);
  const box=document.getElementById('e2e-setup-progress'), bar=document.getElementById('e2e-setup-bar');
  const out={shown:box.classList.contains('show'),right:box.getBoundingClientRect().right,barRight:bar.getBoundingClientRect().right,
    barW:bar.getBoundingClientRect().width,scroll:document.documentElement.scrollWidth,vw:innerWidth,
    text:document.getElementById('e2e-setup-progress-text').textContent};
  delete E2E._pendingOn[k];
  await wait(400);
  out.after=box.classList.contains('show');
  return out;
 })()`);
 ok('Setup progress (phone): shown, inside the screen, no sideways scroll',r.shown&&r.right<=r.vw&&r.barRight<=r.vw&&r.barW>200&&r.scroll<=r.vw&&/~\d+ s/.test(r.text)&&!r.after,r);
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});
}

// /encrypt on, then the first message right away: the offer's step carries on, no gap.
{
 const r=await ev(`(async()=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  const box=document.getElementById('e2e-setup-progress'), text=document.getElementById('e2e-setup-progress-text');
  const snap=()=>({shown:box.classList.contains('show'),text:text.textContent,done:box.classList.contains('done'),
    live:document.getElementById('e2e-setup-progress-live').textContent});
  setActive('preview','dave');
  const k=_e2eDmKey(_e2eCanon('dave','preview')||_e2eK('dave'),'preview');
  const savedState=e2eTargetState, savedVerdict=e2eQueuedWireVerdict;
  e2eTargetState=(t,o)=>t==='dave'?{mode:'dm'}:savedState(t,o);
  e2eQueuedWireVerdict=()=>'send';
  E2E.dmSessions[k]={};
  E2E._pendingOn||=Object.create(null);
  E2E._pendingOn[k]={req:'g1',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','dave','g1',false);
  const out={};
  await wait(1700); out.s0=snap();
  delete E2E._pendingOn[k];
  await wait(400); out.s1=snap();
  let gap=false;
  const watch=setInterval(()=>{ if(!box.classList.contains('show')) gap=true; },50);
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:3,eta_ms:6000});
  _e2eSetupOffer(k,'preview','dave','f1');
  rateLimitedSend({type:'send',conn_id:'preview',raw:'PRIVMSG dave :[e2ex3dh]~f1.BBBBBBBB.0.2.QUJD [e2ex3dh]~f1.BBBBBBBB.1.2.REVG'});
  await wait(400); out.s2=snap();
  clearInterval(watch); out.gap=gap;
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  await wait(600);
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  await wait(1200); out.s3=snap();
  e2eTargetState=savedState; e2eQueuedWireVerdict=savedVerdict; delete E2E.dmSessions[k];
  return out;
 })()`);
 ok('Setup progress: /encrypt on shows the key step, then "Encrypted ✓"',r.s0.shown&&!r.s0.done&&r.s1.shown&&r.s1.done,r);
 ok('Setup progress: the first message\'s offer right after carries on without a gap, announced again',
  !r.gap&&r.s2.shown&&/^🔐 Finishing encryption: sending your key… ~\d+ s$/.test(r.s2.text)&&r.s2.live==='Finishing encryption with dave: sending your key.'&&r.s3.done,r);
}

// /encrypt on, and the first message sent the moment the keys are in: one step, the bar goes on.
{
 const r=await ev(`(async()=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  const box=document.getElementById('e2e-setup-progress'), bar=document.getElementById('e2e-setup-bar');
  setActive('preview','erin');
  const k=_e2eDmKey(_e2eCanon('erin','preview')||_e2eK('erin'),'preview');
  const savedState=e2eTargetState, savedVerdict=e2eQueuedWireVerdict;
  e2eTargetState=(t,o)=>t==='erin'?{mode:'dm'}:savedState(t,o);
  e2eQueuedWireVerdict=()=>'send';
  E2E.dmSessions[k]={};
  E2E._pendingOn||=Object.create(null);
  E2E._pendingOn[k]={req:'h1',t:Date.now(),cid:'preview'};
  _e2eSetupBegin(k,'preview','erin','h1',false);
  await wait(1700);
  for(let i=1;i<=4;i++){ handleEvent({type:'e2e_bundle_progress',conn_id:'preview',req:'h1',have:i,count:4}); await wait(150); }
  const seen=[]; let done=false;
  const watch=setInterval(()=>{ seen.push(+bar.getAttribute('aria-valuenow')); if(box.classList.contains('done')) done=true; },40);
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:4,eta_ms:8000});
  delete E2E._pendingOn[k];
  _e2eSetupOffer(k,'preview','erin','f1');
  rateLimitedSend({type:'send',conn_id:'preview',raw:'PRIVMSG erin :[e2ex3dh]~f1.CCCCCCCC.0.2.QUJD [e2ex3dh]~f1.CCCCCCCC.1.2.REVG'});
  await wait(1500);
  clearInterval(watch);
  const out={seen,doneBetween:done,shown:box.classList.contains('show')};
  handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  await wait(600); handleEvent({type:'irc_send_lane',conn_id:'preview',pending:0,eta_ms:0});
  await wait(1200); out.end=box.classList.contains('done');
  e2eTargetState=savedState; e2eQueuedWireVerdict=savedVerdict; delete E2E.dmSessions[k];
  return out;
 })()`);
 ok('Setup progress: a first message sent as the keys arrive continues the same step (bar never goes back)',
  r.shown&&!r.doneBetween&&r.seen.every((v,i)=>!i||v>=r.seen[i-1])&&r.end,r);
}

// ── Vault screen: "Type it again" only when the vault is created, never at an ordinary unlock
// (.auth-field's display:flex used to beat the [hidden] attribute, so every unlock asked twice).
{
 const destination='http://127.0.0.1:'+port+'/cryptirc/?vault='+ ++loadNumber;
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:2,mobile:true});
 await send('Page.navigate',{url:destination});
 for(let i=0;i<80;i++){ await sleep(100); if(await ev(`location.href===${JSON.stringify(destination)} && typeof _applyVaultMode==='function' && document.readyState==='complete'`))break; }
 const r=await ev(`(()=>{
  document.getElementById('auth-screen').style.display='none';
  document.getElementById('boot-splash')?.remove();
  document.getElementById('vault-overlay').classList.add('show');
  const shown=id=>{const e=document.getElementById(id);return !!e&&getComputedStyle(e).display!=='none'&&e.getClientRects().length>0;};
  const state=()=>({title:document.getElementById('vault-title').textContent,first:shown('vault-pass'),second:shown('vault-pass2-field')});
  const initial=state();
  // Anywhere on the page: an element marked hidden whose own style still shows it.
  const leaks=[...document.querySelectorAll('[hidden]')].filter(e=>getComputedStyle(e).display!=='none')
   .map(e=>e.id||e.tagName.toLowerCase()+'.'+[...e.classList].join('.'));
  initial.leaks=leaks;
  _vaultIsNew=true; _applyVaultMode(); const create=state();
  _vaultIsNew=false; _applyVaultMode(); const unlock=state();
  return {initial,create,unlock};
 })()`);
 ok('Vault screen: an ordinary unlock asks for the passphrase once',r.initial.first&&!r.initial.second&&r.unlock.first&&!r.unlock.second,r);
 ok('Page: no element marked hidden is shown by its own style',r.initial.leaks.length===0,r.initial.leaks);
 ok('Vault screen: creating the vault asks for it twice',/Create your vault/.test(r.create.title)&&r.create.first&&r.create.second,r);
}

// Touch listeners with a simulated keyboard that shrinks only the visual viewport.
{
 const metrics={width:390,height:844,deviceScaleFactor:2,mobile:true};
 await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:5});
 try{
  await load(metrics);
  const r=await ev(`(async()=>{
   const vv=visualViewport, saved=Object.getOwnPropertyDescriptor(vv,'height');
   const app=document.getElementById('app'), wrap=document.getElementById('input-wrap');
   const composer=document.getElementById('msg-input'), search=document.getElementById('search-input');
   const panel=document.getElementById('search-panel'), area=document.getElementById('chat-area');
   const frame=()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));
   const state=()=>({h:app.style.height,pad:wrap.style.paddingBottom,focused:document.activeElement.id});
   const out={coarse:matchMedia('(pointer: coarse)').matches};
   const resize=h=>{
    Object.defineProperty(vv,'height',{configurable:true,value:h});
    vv.dispatchEvent(new Event('resize'));
   };
   const filler=document.createElement('div'); filler.style.height='2000px'; area.appendChild(filler);
   const oldAway=_userScrolledAway, oldJump=_jumpAnchor, oldTop=area.scrollTop;
   try{
    composer.focus(); await frame(); out.beforeKeyboard=state();
    resize(500); resize(480); await frame(); out.typing=state();
    panel.classList.add('show'); search.focus(); await frame(); out.search=state();
    search.blur(); resize(780); await frame(); out.closed={...state(),app:app.clientHeight,page:innerHeight};
    area.scrollTop=0; await frame();
    _userScrolledAway=false; _jumpAnchor=false; resize(775); await frame();
    out.following=area.scrollHeight-area.clientHeight-area.scrollTop<=1;
    _userScrolledAway=true; area.scrollTop=50; resize(770); await frame();
    out.away=area.scrollTop===50;
    _userScrolledAway=false; _jumpAnchor=true; area.scrollTop=60; resize(765); await frame();
    out.jumped=area.scrollTop===60;
   }finally{
    if(saved) Object.defineProperty(vv,'height',saved); else delete vv.height;
    search.blur(); composer.blur(); panel.classList.remove('show'); filler.remove();
    _userScrolledAway=oldAway; _jumpAnchor=oldJump; area.scrollTop=oldTop;
    vv.dispatchEvent(new Event('resize'));
   }
   return out;
  })()`);
  ok('Keyboard (touch): focus alone preserves the layout and safe area',r.coarse&&r.beforeKeyboard.h===''&&r.beforeKeyboard.pad==='',r);
  ok('Keyboard (touch): the last resize fits the composer and clears safe-area padding',r.typing.h==='480px'&&r.typing.pad==='0px',r);
  ok('Keyboard (touch): moving from the composer to search keeps the keyboard layout',r.search.focused==='search-input'&&r.search.h==='480px'&&r.search.pad==='0px',r);
  ok('Keyboard (touch): on blur a short visual viewport leaves CSS in charge',r.closed.h===''&&r.closed.pad===''&&Math.abs(r.closed.app-r.closed.page)<=1,r);
  ok('Keyboard (touch): viewport resize follows the tail and respects history and jumps',r.following&&r.away&&r.jumped,r);
 }finally{
  await send('Emulation.setTouchEmulationEnabled',{enabled:false});
  await send('Emulation.clearDeviceMetricsOverride');
 }
}
// iPhone recovery policy with simulated viewport readings. Chromium cannot reproduce the
// WebKit layout bug, so check when the probe runs and that CSS still sizes the app.
await load();
{
 const r=await ev(`(()=>{
  const app=document.getElementById('app'), wrap=document.getElementById('input-wrap');
  const keep={held:_appHHeld,closed:_appHKbClosedAt,was:_appHWasTyping,pwa:_pwaInstalled,full:_appFullH,stored:localStorage.getItem(_APP_FULL_H_KEY),height:app.style.height,pad:wrap.style.paddingBottom};
  const descriptors=['visualViewport','innerHeight','innerWidth'].map(k=>[k,Object.getOwnPropertyDescriptor(window,k)]);
  const ua=Object.getOwnPropertyDescriptor(navigator,'userAgent');
  const field=document.createElement('div'); field.contentEditable='plaintext-only'; field.tabIndex=0;
  const probe=new MutationObserver(()=>{});
  let IH=844,VH=844,IW=390;
  const fake={get height(){return VH;},scale:1};
  const userAgent=device=>Object.defineProperty(navigator,'userAgent',{configurable:true,value:device});
  const step=(ih,vh,typing=false)=>{
   IH=ih; VH=vh;
   if(typing) field.focus(); else field.blur();
   _appHeightApply();
   const measured=probe.takeRecords().some(r=>Array.from(r.addedNodes).some(el=>el.style?.height==='100vh'));
   return {height:app.style.height,measured};
  };
  const out={};
  try{
   for(const [k,get] of [['visualViewport',()=>fake],['innerHeight',()=>IH],['innerWidth',()=>IW]])
    Object.defineProperty(window,k,{configurable:true,get});
   document.body.appendChild(field);
   probe.observe(document.body,{childList:true});
   localStorage.removeItem(_APP_FULL_H_KEY); _appFullH=null;
   userAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X)');
   _pwaInstalled=()=>true;
   out.full=step(844,844);
   out.typing=step(844,450,true);
   out.shortVisual=step(844,780);
   out.stuck=step(785,785);                     // right after the keyboard closed: the iOS band
   out.stillStuck=step(785,785);                // later checks while the band lasts
   out.stored=JSON.parse(localStorage.getItem(_APP_FULL_H_KEY)||'{}');
   out.recoveredHeld=step(844,844);
   step(844,450,true); out.tooShort=step(700,700);   // more than a band short: never held
   _appFullH=null; _appHKbClosedAt=0; _appHWasTyping=false; out.reload=step(785,785);
   out.recovered=step(844,844);
   IW=844; out.landscape=step(390,390); IW=390;
   _pwaInstalled=()=>false; out.tab=step(785,785);
   _pwaInstalled=()=>true; userAgent('Mozilla/5.0 (iPad; CPU OS 26_2 like Mac OS X)'); out.ipad=step(785,785);
   userAgent('Mozilla/5.0 (Linux; Android 16)'); out.android=step(785,785);
   userAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X)');
   localStorage.setItem(_APP_FULL_H_KEY,'true'); _appFullH=null; out.badShape=step(785,785);
   localStorage.setItem(_APP_FULL_H_KEY,'{"390":999999}'); _appFullH=null; out.badHeight=step(785,785);
  }finally{
   probe.disconnect(); field.remove();
   if(ua) Object.defineProperty(navigator,'userAgent',ua); else delete navigator.userAgent;
   for(const [k,d] of descriptors){ if(d) Object.defineProperty(window,k,d); else delete window[k]; }
   _pwaInstalled=keep.pwa; _appFullH=keep.full; _appHHeld=keep.held; _appHKbClosedAt=keep.closed; _appHWasTyping=keep.was;
   if(keep.stored===null) localStorage.removeItem(_APP_FULL_H_KEY); else localStorage.setItem(_APP_FULL_H_KEY,keep.stored);
   app.style.height=keep.height; wrap.style.paddingBottom=keep.pad;
  }
  return out;
 })()`);
 const css=x=>x.height===''&&!x.measured;
 ok('Keyboard: an editable field fits the visual viewport and a short visual viewport alone leaves CSS in charge',r.typing.height==='450px'&&css(r.full)&&css(r.shortVisual),r);
 ok('Keyboard: short right after the keyboard: re-measured, then held at the full height while it lasts',r.stuck.measured&&r.stuck.height==='844px'&&r.stillStuck.height==='844px'&&css(r.recoveredHeld)&&css(r.recovered),r);
 ok('Keyboard: more than a band short is never held',r.tooShort.measured&&r.tooShort.height==='',r);
 ok('Keyboard: the probe can run after reload and uses a separate height for each width',r.stored['390']===844&&r.reload.measured&&r.reload.height===''&&css(r.landscape),r);
 ok('Keyboard: Safari tabs, iPad, and Android skip the iPhone probe',css(r.tab)&&css(r.ipad)&&css(r.android),r);
 ok('Keyboard: invalid saved heights are ignored',css(r.badShape)&&css(r.badHeight),r);
}

ok('no runtime exceptions',errors.length===0,errors.map(e=>e.exception?.description||e.text));
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass)};
console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
