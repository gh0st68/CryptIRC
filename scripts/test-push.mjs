import fs from 'node:fs/promises';
import vm from 'node:vm';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Regression checks against the real frontend in an isolated browser, with
// synthetic conversations and a simulated history transport. No login or live data.
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=process.env.CRYPTIRC_TEST_STATIC||path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-notices-'));
const out=temp;
const server=http.createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname.endsWith('/auth/status')){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({registration:'closed',captcha_enabled:false}));return;}
  const file=path.resolve(staticRoot,u.pathname.replace(/^\/cryptirc\//,'')||'index.html');
  if(!file.startsWith(staticRoot+'/')){res.writeHead(403).end();return;}
  let data=await fs.readFile(file);
  if(file===path.join(staticRoot,'app.js')){
    // Match the server bundle; CRYPTIRC_TEST_STATIC may point to a prebuilt one.
    const controls=process.env.CRYPTIRC_TEST_STATIC?'':await fs.readFile(path.join(staticRoot,'page-controls.js'),'utf8');
    const reactions=process.env.CRYPTIRC_TEST_STATIC?'':await fs.readFile(path.join(staticRoot,'reactions.js'),'utf8');
    data=Buffer.from([controls,reactions,data.toString()].join('\n').replaceAll('__CRYPTIRC_VERSION__','test').replaceAll('__CRYPTIRC_BUILD__','test'));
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
const load=async(width,height,mobile,url='/cryptirc/')=>{
 await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile});
 await send('Emulation.setTouchEmulationEnabled',{enabled:mobile,maxTouchPoints:1});
 await send('Emulation.setEmulatedMedia',{features:[{name:'hover',value:mobile?'none':'hover'},{name:'pointer',value:mobile?'coarse':'fine'},{name:'prefers-reduced-motion',value:'reduce'}]});
 await send('Page.navigate',{url:'http://127.0.0.1:'+port+url});
 for(let i=0;i<80;i++){await sleep(100);if(await ev(`typeof setActive==='function' && document.readyState==='complete'`))break;}
 await ev(fixture);await sleep(350);
};
const shot=async(name)=>{const r=await send('Page.captureScreenshot',{format:'png'});await fs.writeFile(path.join(out,name+'.png'),Buffer.from(r.data,'base64'));};
const geometry=()=>ev(`(()=>{const rect=id=>{const r=document.getElementById(id).getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height,right:r.right,bottom:r.bottom};};return {viewport:[innerWidth,innerHeight],pageWidth:document.documentElement.scrollWidth,input:rect('input-inner'),text:rect('msg-input'),send:rect('send-btn'),topbar:rect('topbar'),chat:rect('chat-area'),sidebar:rect('sidebar'),nick:rect('nick-panel')};})()`);

const checks=[];const ok=(name,value)=>{checks.push({name,pass:!!value});if(!value)console.error('FAIL:',name);};

// Browser-side delivery uses a fake notification surface, never the real OS.
const prepare=async()=>{await load(1440,900,false);await ev(`(()=>{
 window.__notifications=[];window.__presence=[];
 Object.defineProperty(window,'Notification',{configurable:true,value:class Notification{static permission='granted';constructor(){throw new TypeError('Use ServiceWorkerRegistration.showNotification()');}}});
 swRegistration={showNotification:async(title,options)=>__notifications.push({title,options})};pushSubscription={endpoint:'https://push.example.test/synthetic'};_notifPrefs={enabled:true};
 window.__focus=true;window.__hidden=false;document.hasFocus=()=>__focus;
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>__hidden});
 ws={readyState:1,send:raw=>__presence.push(JSON.parse(raw))};_isIdle=false;
 _wsAuthed=true;   // (an open connection of a signed-in app: taps wait for sign-in otherwise)
 playNotifSound=()=>{};
 const cfg=loadAppearance();cfg.desktopNotif=true;localStorage.setItem('cryptirc_appearance',JSON.stringify(cfg));
 localStorage.removeItem('cryptirc_dnd');localStorage.setItem('cryptirc_muted','{}');
 })()`);};
// (A current time: an old line, as catch-up or bouncer playback, alerts nothing.)
const NOW_TS=Math.floor(Date.now()/1000);
const pm=(from='Alex',target='Alex',id=500)=>`addMessage('preview',${JSON.stringify(target)},{id:${id},ts:${NOW_TS},from:${JSON.stringify(from)},text:'hello from a private conversation',kind:'privmsg'});`;
await prepare();await ev(pm());await sleep(60);
ok('foreground unread PM uses mobile-compatible persistent notification API',await ev(`__notifications.length===1&&__notifications[0].title==='DM from Alex'&&__notifications[0].options.data.target==='Alex'&&__notifications[0].options.data.ts===${NOW_TS}`));
ok('local PM and Web Push use one conversation notification tag',await ev(`__notifications[0].options.tag==='cryptirc:preview:Alex'`));
await prepare();await ev(`setActive('preview','Alex');`);await ev(pm());await sleep(60);
ok('reading the focused PM does not alert',await ev(`__notifications.length===0`));
await prepare();await ev(`__hidden=true;__focus=false;document.dispatchEvent(new Event('visibilitychange'));`);
ok('backgrounding reports idle immediately without waiting for a timer',await ev(`_isIdle&&__presence.some(x=>x.type==='idle')`));
await ev(`document.dispatchEvent(new Event('mousemove'));`);
ok('queued input cannot reactivate a hidden page',await ev(`_isIdle&&!__presence.some(x=>x.type==='active')`));
await ev(pm());await sleep(60);
ok('background PM leaves delivery to Web Push without a duplicate local alert',await ev(`__notifications.length===0`));
await ev(`__hidden=false;__focus=true;window.dispatchEvent(new Event('focus'));`);
ok('returning to the app restores active presence',await ev(`!_isIdle&&__presence.some(x=>x.type==='active')`));
await prepare();await ev(`__focus=false;window.dispatchEvent(new Event('blur'));`);
ok('unfocused desktop window becomes push-eligible immediately',await ev(`_isIdle&&__presence.some(x=>x.type==='idle')`));

await prepare();await ev(`setActive('preview','Alex');__hidden=true;__focus=false;pushSubscription=null;window.dispatchEvent(new Event('blur'));`);await ev(pm());await sleep(60);
ok('background open PM has a local fallback without a push subscription',await ev(`__notifications.length===1`));
await prepare();await ev(`setActive('preview','Alex');__hidden=true;__focus=false;window.electronAPI={isElectron:true,showNotification:(title,body,meta)=>__notifications.push({title,body,meta})};window.dispatchEvent(new Event('blur'));`);await ev(pm());await sleep(60);
ok('minimized Electron app still alerts for its open PM',await ev(`__notifications.length===1&&__notifications[0].meta.target==='Alex'`));
await prepare();await ev(`setActive('preview','Alex');_isIdle=true;`);await ev(pm());await sleep(60);
ok('idle focused app does not silently lose PM alerts',await ev(`__notifications.length===1`));
await prepare();await ev(`localStorage.setItem('cryptirc_muted',JSON.stringify({'preview/Alex':true}));`);await ev(pm());await sleep(60);
ok('muted PM does not alert',await ev(`__notifications.length===0`));
await prepare();await ev(`localStorage.setItem('cryptirc_dnd','1');`);await ev(pm());await sleep(60);
ok('Do Not Disturb still suppresses PM alerts',await ev(`__notifications.length===0`));
await prepare();await ev(pm('ghost','Alex'));await sleep(60);
ok('own PM echo does not alert',await ev(`__notifications.length===0`));
await prepare();await ev(pm());await sleep(60);
await ev(`navigator.serviceWorker.dispatchEvent(new MessageEvent('message',{data:{type:'notification_click',...__notifications[0].options.data}}));`);await sleep(150);
ok('persistent PM notification opens and highlights the right conversation',await ev(`active.target==='Alex'&&!!document.querySelector('#chat-area .msg-row.flash[data-ts="${NOW_TS}"]')`));

// The alerts audit: an old line (catch-up after being away, bouncer playback) alerts nothing; an
// end-to-end encrypted message never shows its text in a notification.
await prepare();await ev(`addMessage('preview','Alex',{id:601,ts:${NOW_TS}-3600,from:'Alex',text:'an hour old',kind:'privmsg'});`);await sleep(60);
ok('an hour-old private line (catch-up / playback) alerts nothing',await ev(`__notifications.length===0`));
await prepare();await ev(`addMessage('preview','Alex',{id:602,ts:${NOW_TS},from:'Alex',text:'secret words',kind:'privmsg',encrypted:true});`);await sleep(60);
ok('an encrypted message shows no text in its notification',await ev(`__notifications.length===1&&__notifications[0].options.body==='Encrypted message'`));
await prepare();await ev(`delete window.Notification;`);await ev(pm());await sleep(60);
ok('browsers without Notification API do not throw',true);

await prepare();await ev(`Object.defineProperty(window,'Notification',{configurable:true,value:class Notification{static permission='granted';constructor(title,options){__notifications.push({title,options});}close(){}}});swRegistration.showNotification=async()=>{throw new Error('No active service worker');};`);await ev(pm());await sleep(60);
ok('desktop notification falls back if service worker is not ready',await ev(`__notifications.length===1`));

// Click the shipped diagnostics using synthetic desktop and browser surfaces.
await prepare();
await ev(`(()=>{
  window.__diag={web:[],native:[],sw:[],sound:[],reads:0,requests:0,permission:'denied'};
  Object.defineProperty(window,'Notification',{configurable:true,value:class Notification{
    static get permission(){__diag.reads++;return __diag.permission;}
    static async requestPermission(){__diag.requests++;return __diag.permission='granted';}
    constructor(title,options){__diag.web.push({title,options});}
    close(){}
  }});
  swRegistration={showNotification:async(...args)=>__diag.sw.push(args)};
  window.electronAPI={isElectron:true,showNotification:(...args)=>__diag.native.push(args)};
  playNotifSound=kind=>__diag.sound.push(kind);
  previewNotifSound=()=>{};
  window.__diagClick=async name=>{
    document.querySelector('[data-cryptirc-click="notifDiagTest'+name+'"]').click();
    await Promise.resolve();
    return document.getElementById('notif-diag-log').textContent;
  };
})()`);
ok('desktop diagnostic status names native transport and marks Web Push browser-only',await ev(`(async()=>{
  await showNotifModal();
  return document.getElementById('notif-diag-status').textContent.includes('Native notification bridge: available') &&
    document.getElementById('notif-permission-banner').textContent.includes('Web Push') &&
    !document.getElementById('notif-permission-banner').textContent.includes('blocked') &&
    __diag.reads===0;
})()`));
ok('desktop Basic and Silent request native popups without promising delivery',await ev(`(async()=>{
  const basic=await __diagClick('Basic'), silent=await __diagClick('Silent');
  return __diag.native.length===2 && __diag.native.every(args=>args.length===2&&args[1]==='Test notification from CryptIRC') &&
    basic.includes('Native notification requested') && basic.includes('check whether a popup appeared') &&
    silent.includes('Native notifications are always silent') && __diag.web.length===0 && __diag.requests===0;
})()`));
ok('desktop diagnostics identify browser-only options without sending another popup',await ev(`(async()=>{
  const count=__diag.native.length;
  const logs=[];for(const name of ['Tagged','Sticky','Sw'])logs.push(await __diagClick(name));
  return logs.every(text=>text.includes('browser-only')&&text.includes('Simple pop-up')) &&
    __diag.native.length===count && __diag.sw.length===0 && __diag.requests===0;
})()`));
ok('desktop audio and local-popup settings do not depend on browser permission',await ev(`(async()=>{
  await __diagClick('SoundPm');await __diagClick('SoundMention');
  const toggle=document.getElementById('a-desktop-notif');
  toggle.classList.add('on');toggle.click();await Promise.resolve();
  const off=loadAppearance().desktopNotif===false;
  toggle.click();await Promise.resolve();
  return off&&loadAppearance().desktopNotif===true&&__diag.sound.join(',')==='pm,mention'&&__diag.requests===0&&__diag.reads===0;
})()`));
ok('missing desktop bridge is explicit and does not fall back to browser permission',await ev(`(async()=>{
  const count=__diag.native.length;
  window.electronAPI={isElectron:true};
  const text=await __diagClick('Basic');
  return text.includes('Native notification bridge is unavailable')&&__diag.requests===0&&__diag.web.length===0&&__diag.native.length===count;
})()`));
ok('browser keeps permission gate and prompt; tagged and sticky tests retain their options',await ev(`(async()=>{
  delete window.electronAPI;__diag.permission='denied';__diag.web.length=0;__diag.native.length=0;__diag.requests=0;
  const denied=await __diagClick('Basic');
  if(!denied.includes('BLOCKED by browser/OS')||__diag.requests||__diag.web.length)return false;
  __diag.permission='default';
  const tag=await __diagClick('Tagged');await __diagClick('Sticky');await __diagClick('Silent');
  return tag.includes('Permission result: granted')&&__diag.requests===1&&__diag.web.length===3&&
    __diag.web[0].options.tag.startsWith('diag-tag-')&&__diag.web[1].options.requireInteraction===true&&__diag.web[2].options.silent===true;
})()`));
ok('browser service-worker diagnostic still uses the service worker',await ev(`(async()=>{
  await __diagClick('Sw');
  return __diag.sw.length===1&&__diag.sw[0][0]==='CryptIRC — SW Test'&&__diag.native.length===0;
})()`));

// Exercise the actual service worker handlers with synthetic clients and payloads.
const handlers=new Map(),shown=[],messages=[],focused=[],opened=[];
let windows=[];
// A small Cache API: what is put is there to match (the device-lock and activity records).
const cacheStore=new Map();
const cache={put:async(k,r)=>{cacheStore.set(String(k),await r.text());},match:async k=>cacheStore.has(String(k))?new Response(cacheStore.get(String(k))):null,
  delete:async k=>cacheStore.delete(String(k)),keys:async()=>[...cacheStore.keys()].map(u=>({url:'https://example.test'+u}))};
const worker={location:{origin:'https://example.test'},addEventListener:(name,fn)=>handlers.set(name,fn),
 clients:{matchAll:async()=>windows,openWindow:async url=>opened.push(url),claim:async()=>{}},
 registration:{showNotification:async(title,options)=>shown.push({title,options}),getNotifications:async()=>shownNow}};
// Notifications still on the screen (for the auto-lock clean-up).
let shownNow=[];
vm.runInNewContext(await fs.readFile(path.join(staticRoot,'sw.js'),'utf8'),{self:worker,URL,Response,Request,caches:{open:async()=>cache,keys:async()=>[],delete:async()=>true},console,setTimeout,clearTimeout});
const windowClient=(url,visible,isFocused)=>({url,visibilityState:visible?'visible':'hidden',focused:isFocused,postMessage:data=>messages.push(data),focus:async()=>focused.push(url)});
const push=async(clients)=>{windows=clients;shown.length=0;let work;handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'synthetic test',conn_id:'preview',target:'Alex',from:'Alex',ts:100})},waitUntil:p=>work=p});await work;};
const swMsg=async data=>{let w;handlers.get('message')({data,waitUntil:p=>w=p});await w;};
// An update taking over while the lock state is not known yet (or locked / auto-lock on) takes
// readable previews off without waiting for the page.
{ const closedA=[]; shownNow=[{tag:'cryptirc:preview:Old',body:'an old readable preview',close(){closedA.push('old');}},{tag:'cryptirc-note:x',body:'Alex is online',close(){closedA.push('note');}}];
  let w; handlers.get('activate')({waitUntil:p=>w=p}); await w; shownNow=[];
  ok('an update taking over (lock state unknown) takes readable chat previews off, only those',JSON.stringify(closedA)==='["old"]'); }
// Lock-screen text: nothing known about this device's lock yet = no message text; auto-lock off
// (reported by the page) = the text; past the auto-lock time = no text again.
await push([]);ok('lock state not known yet: the push shows no message text',shown.length===1&&/Unlock/.test(shown[0].options.body));
await swMsg({type:'device_activity',at:Date.now(),mins:0});
await push([]);ok('auto-lock off: the push shows the message',shown.length===1&&shown[0].options.body==='synthetic test');
// A push already on its way when auto-lock is turned on leaves no readable text behind.
{ const live=[]; shownNow=live; const orig=worker.registration.showNotification;
  worker.registration.showNotification=async(title,options)=>{shown.push({title,options});live.push({tag:options.tag,body:options.body,close(){live.splice(live.indexOf(this),1);}});};
  windows=[]; shown.length=0; let w1;
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'race text',conn_id:'preview',target:'Alex',from:'Alex',ts:100})},waitUntil:p=>w1=p});
  const w2=swMsg({type:'device_activity',at:Date.now(),mins:5});
  await w1; await w2;
  ok('a push on its way when auto-lock is turned on leaves no readable text behind',shown.length===1&&!live.some(n=>n.body==='race text'));
  await swMsg({type:'device_activity',at:Date.now(),mins:0});
  // the same with a lock (the device lock in the page)
  shown.length=0; let w3;
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'race text 2',conn_id:'preview',target:'Alex',from:'Alex',ts:100})},waitUntil:p=>w3=p});
  const w4=swMsg({type:'device_lock',locked:true});
  await w3; await w4;
  ok('a push on its way when the device locks leaves no readable text behind',shown.length===1&&!live.some(n=>n.body==='race text 2'));
  ok('…and it posted no text at all (the lock counts the moment it arrives)',/Unlock/.test(shown[0].options.body)&&shown[0].options.data.hasText===false);
  await swMsg({type:'device_lock',locked:false});
  worker.registration.showNotification=orig; shownNow=[]; }
// A lock that comes in while a push is being posted: the readable notification is taken off again.
{ const live=[]; shownNow=live; const orig=worker.registration.showNotification;
  let release; const gate=new Promise(r=>release=r);
  worker.registration.showNotification=async(title,options)=>{await gate;shown.push({title,options});live.push({tag:options.tag,body:options.body,data:options.data,close(){live.splice(live.indexOf(this),1);}});};
  windows=[]; shown.length=0; let w1;
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'mid-post text',conn_id:'preview',target:'Alex',from:'Alex',ts:100,encrypted:false})},waitUntil:p=>w1=p});
  await new Promise(r=>setTimeout(r,50));          // the push is now posting
  const w2=swMsg({type:'device_lock',locked:true});
  release(); await w1; await w2;
  ok('a lock that comes in while a push is posting: its readable text is taken off again',!live.some(n=>n.body==='mid-post text'));
  ok('…and the alert stays, without its text (still unread)',live.some(n=>/Unlock/.test(n.body)&&n.data.hasText===false));
  worker.registration.showNotification=orig; shownNow=[];
  await swMsg({type:'device_lock',locked:false}); }
// A lock that comes in while the worker asks the browser which notifications are up (before
// the first one is posted): the first notification carries no text either.
{ const origGet=worker.registration.getNotifications; let release; const gate=new Promise(r=>release=r);
  worker.registration.getNotifications=async()=>{ await gate; return []; };
  windows=[]; shown.length=0; let w1;
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'listing text',conn_id:'preview',target:'Alex',from:'Alex',ts:100,encrypted:false})},waitUntil:p=>w1=p});
  await new Promise(r=>setTimeout(r,50));          // the worker is now asking for the list
  const w2=swMsg({type:'device_lock',locked:true});
  await w2; release(); await w1;
  ok('a lock while the worker lists the notifications: the first notification has no text',shown.length>=1&&!shown.some(n=>n.options.body==='listing text')&&shown[0].options.data.hasText===false);
  worker.registration.getNotifications=origGet;
  await swMsg({type:'device_lock',locked:false}); }
// The vault lock counts as a lock; unlocking it brings text back.
await swMsg({type:'vault_lock',locked:true});
await push([]);ok('vault locked: the push shows no message text',/Unlock/.test(shown[0].options.body)&&shown[0].options.data.hasText===false);
await swMsg({type:'vault_lock',locked:false});
await push([]);ok('vault unlocked again: the push shows the message',shown[0].options.body==='synthetic test'&&shown[0].options.data.hasText===true);
// Whether it shows message text comes from the server's flag, not the wording.
{ const one=async body=>{let w;shown.length=0;windows=[];handlers.get('push')({data:{json:()=>body},waitUntil:p=>w=p});await w;return shown[0];};
  const enc=await one({title:'DM',body:'<a> \u{1F512} Encrypted message',conn_id:'preview',target:'a',from:'a',ts:1,encrypted:true});
  const plain=await one({title:'DM',body:'<a> look: \u{1F512} Encrypted message',conn_id:'preview',target:'a',from:'a',ts:1,encrypted:false});
  ok('an encrypted message is marked as showing no text; a plain one ending in the same words is marked as text',enc.options.data.hasText===false&&plain.options.data.hasText===true); }
// A notification that cannot be shown: a plain alert instead (never nothing).
{ const orig=worker.registration.showNotification; let calls=0;
  worker.registration.showNotification=async(title,options)=>{calls++; if(calls===1) throw new TypeError('refused'); shown.push({title,options});};
  let w; shown.length=0; windows=[]; handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'x',conn_id:'preview',target:'Alex',from:'Alex',ts:1})},waitUntil:p=>w=p}); await w;
  ok('a push the browser refuses to show is replaced by a plain alert with no text',shown.length===1&&shown[0].options.data.hasText===false&&/Unlock/.test(shown[0].options.body));
  worker.registration.showNotification=orig; }
// The server says the vault is locked on request: no text, whatever this device was told.
await push([]);ok('(auto-lock off here) the push shows the message',shown[0].options.body==='synthetic test');
{ let w; shown.length=0; windows=[]; handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'\u{1F512} Unlock CryptIRC to read this message',conn_id:'preview',target:'Alex',from:'Alex',ts:1,encrypted:false,locked:true})},waitUntil:p=>w=p}); await w;
  ok('a push the server marks as vault-locked is marked as showing no text',shown.length===1&&shown[0].options.data.hasText===false&&/Unlock/.test(shown[0].options.body)); }
// A first try that never finishes: a plain alert (with sound) goes up in time.
{ const orig=worker.registration.showNotification; let calls=0;
  worker.registration.showNotification=(title,options)=>{calls++; if(calls===1) return new Promise(()=>{}); shown.push({title,options}); return Promise.resolve();};
  let w; shown.length=0; windows=[]; const t0=Date.now();
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'x',conn_id:'preview',target:'Alex',from:'Alex',ts:1})},waitUntil:p=>w=p});
  await new Promise(r=>setTimeout(r,4600));
  ok('a first try that never finishes: a plain alert with sound is up within about 4 s',shown.length===1&&shown[0].options.silent===false&&/Unlock/.test(shown[0].options.body)&&Date.now()-t0<6000);
  worker.registration.showNotification=orig; }
// Stored lock records are written in the order sent: a slow older "off" never lands after "on".
const newestActivity=()=>{let best=null;for(const [k,v] of cacheStore){const m=/^\/cryptirc\/__device-activity\/(\d+)$/.exec(k);if(m&&(!best||+m[1]>best.v))best={v:+m[1],rec:JSON.parse(v)};}return best?best.rec:null;};
{ const origPut=cache.put;
  cache.put=async(k,r)=>{const t=await r.text(); if(t.includes('"mins":0')) await new Promise(z=>setTimeout(z,300)); cacheStore.set(String(k),t);};
  const a=swMsg({type:'device_activity',at:Date.now(),mins:0}); const b=swMsg({type:'device_activity',at:Date.now(),mins:5});
  await a; await b; cache.put=origPut;
  ok('stored auto-lock records keep the order they were sent (a slow "off" cannot undo a newer "on")',newestActivity().mins===5);
  // a write that never finishes holds no later one up
  cache.put=async(k,r)=>{const t=await r.text(); if(t.includes('"mins":0')) return new Promise(()=>{}); cacheStore.set(String(k),t);};
  const c1=swMsg({type:'device_activity',at:Date.now(),mins:0}); await new Promise(z=>setTimeout(z,20));
  const c2=swMsg({type:'device_activity',at:Date.now(),mins:7}); await c2;
  ok('a stalled lock-record write holds no newer one up',newestActivity().mins===7);
  await c1; cache.put=origPut;
  await swMsg({type:'device_activity',at:Date.now(),mins:0}); }
// The backup alert is text only (nothing to load), and is not put over a newer alert for the chat.
{ const orig=worker.registration.showNotification, origGet=worker.registration.getNotifications; let calls=0;
  worker.registration.showNotification=async(title,options)=>{calls++; if(calls===1) throw new TypeError('refused'); shown.push({title,options});};
  let w; shown.length=0; windows=[]; handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'x',conn_id:'preview',target:'Alex',from:'Alex',ts:1})},waitUntil:p=>w=p}); await w;
  ok('the backup alert carries no icon to load',shown.length===1&&!('icon' in shown[0].options)&&!('badge' in shown[0].options));
  calls=0; shown.length=0; worker.registration.getNotifications=async()=>[{tag:'cryptirc:preview:Alex',data:{ts:50}}];
  handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'x',conn_id:'preview',target:'Alex',from:'Alex',ts:1})},waitUntil:p=>w=p}); await w;
  ok('a failed older push still shows a backup, under a tag of its own (the newer alert stays)',shown.length===1&&shown[0].options.tag!=='cryptirc:preview:Alex'&&/Unlock/.test(shown[0].options.body));
  worker.registration.showNotification=orig; worker.registration.getNotifications=origGet; }
// A late "auto-lock off" from another tab (an older version) is dropped: auto-lock stays on.
{ const T=Date.now()+100000;
  await swMsg({type:'device_activity',at:Date.now(),mins:5,v:T+2});
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T+1});
  await push([]); ok('a late, older "auto-lock off" is dropped (no text; the stored record stays "on")',/Unlock/.test(shown[0].options.body)&&newestActivity().mins===5);
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T+3});
  await push([]); ok('a newer "auto-lock off" brings text back',shown[0].options.body==='synthetic test'); }
// Two tabs at the same moment (same version): the "on" still counts.
{ const T=Date.now()+150000;
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T});
  await swMsg({type:'device_activity',at:Date.now(),mins:5,v:T});
  await push([]); ok('an auto-lock "on" with the same version as an "off" still counts (no text)',/Unlock/.test(shown[0].options.body));
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T+1}); }
// A lock record that cannot be stored: the stored state reads "not known" (no text after a restart).
{ const origPut=cache.put; cache.put=async(k,r)=>{const t=await r.text(); if(String(k).startsWith('/cryptirc/__device-lock/')) throw new Error('quota'); cacheStore.set(String(k),t);};
  await swMsg({type:'device_lock',locked:true,v:Date.now()+200000});
  cache.put=origPut;
  ok('a lock that cannot be stored leaves no readable "auto-lock off" record behind',newestActivity()===null);
  await swMsg({type:'device_lock',locked:false,v:Date.now()+200001});
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:Date.now()+200002}); }
// An "on" with an older number than a stored "off" is still what a restarted worker reads.
{ const T=Date.now()+300000;
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T+10});
  await swMsg({type:'device_activity',at:Date.now(),mins:5,v:T+5});
  ok('an older-numbered auto-lock "on" is stored above the newer "off" (a restarted worker reads "on")',newestActivity().mins===5);
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:T+1000000}); }
// Auto-lock turned on: a readable alert is swapped for the same one without text (still there).
{ const live=[]; const origGet=worker.registration.getNotifications, origShow=worker.registration.showNotification;
  live.push({title:'DM from Alex',tag:'cryptirc:preview:Alex',body:'readable',data:{conn_id:'preview',target:'Alex',ts:9,hasText:true},close(){live.splice(live.indexOf(this),1);}});
  worker.registration.getNotifications=async()=>live.slice();
  worker.registration.showNotification=async(title,options)=>{live.push({title,tag:options.tag,body:options.body,data:options.data,close(){live.splice(live.indexOf(this),1);}});};
  await swMsg({type:'device_activity',at:Date.now(),mins:5,v:Date.now()+2000000});
  ok('auto-lock on swaps a readable alert for one without text (same tag and tap target, still there)',live.length===1&&/Unlock/.test(live[0].body)&&live[0].tag==='cryptirc:preview:Alex'&&live[0].data.ts===9&&live[0].data.hasText===false);
  worker.registration.getNotifications=origGet; worker.registration.showNotification=origShow;
  await swMsg({type:'device_activity',at:Date.now(),mins:0,v:Date.now()+2000001}); }
// An older push that comes late gets its own tag (the newer alert for the chat stays); the line's
// id travels with the tap.
{ const origGet=worker.registration.getNotifications; worker.registration.getNotifications=async()=>[{tag:'cryptirc:preview:Alex',data:{ts:500}}];
  let w; shown.length=0; windows=[]; handlers.get('push')({data:{json:()=>({title:'DM from Alex',body:'x',conn_id:'preview',target:'Alex',from:'Alex',ts:400,msg_id:77})},waitUntil:p=>w=p}); await w;
  ok('a late, older push does not replace the newer alert for that chat',shown.length===1&&shown[0].options.tag!=='cryptirc:preview:Alex');
  ok('the line\'s id is kept with the notification',shown[0].options.data.msg_id===77);
  worker.registration.getNotifications=origGet;
  const from=messages.length, f0=focused.length; windows=[windowClient('https://example.test/cryptirc/',true,false)]; let w2;
  handlers.get('notificationclick')({action:'open',notification:{close(){},data:shown[0].options.data},waitUntil:p=>w2=p}); await w2;
  const tap=messages.slice(from).find(m=>m.type==='notification_click');
  ok('a tap carries the line\'s id',tap&&tap.msg_id===77);
  windows=[]; let w3; handlers.get('notificationclick')({action:'open',notification:{close(){},data:shown[0].options.data},waitUntil:p=>w3=p}); await w3;
  ok('a cold start URL carries the line\'s id',new URL(opened.at(-1)).searchParams.get('mid')==='77');
  messages.splice(from); focused.length=f0; windows=[]; }   // (leave the shared test state as it was)
// A notification list that never answers holds no push up: it is still shown, in time.
{ const orig=worker.registration.getNotifications; worker.registration.getNotifications=()=>new Promise(()=>{});
  await swMsg({type:'device_lock',locked:true}).catch(()=>{});
  const t0=Date.now(); await push([]);
  ok('a stuck notification list holds no push up (shown within a few seconds, no text)',shown.length===1&&Date.now()-t0<6000&&/Unlock/.test(shown[0].options.body)&&shown[0].options.data.hasText===false);
  worker.registration.getNotifications=orig; await swMsg({type:'device_lock',locked:false}); }
await swMsg({type:'device_activity',at:Date.now()-10*60000,mins:5});
await push([]);ok('past the auto-lock time (app closed): no message text',/Unlock/.test(shown[0].options.body));
const closedNow=[];
{ const rm=(n,label)=>{closedNow.push(label);shownNow.splice(shownNow.indexOf(n),1);};
shownNow=[{tag:'cryptirc:preview:Alex',body:'a readable old preview',close(){rm(this,'preview');}},
  {tag:'cryptirc:preview:Bob',body:'\u{1F512} Unlock CryptIRC to read this message',close(){rm(this,'locked');}},
  {tag:'cryptirc:preview:Cy',body:'<cy> \u{1F512} Encrypted message',close(){rm(this,'encrypted');}},
  {tag:'cryptirc:preview:Dee',body:'marked',data:{hasText:false},close(){rm(this,'marked');}},{tag:'other',body:'x',close(){rm(this,'other');}}]; }
await swMsg({type:'device_activity',at:Date.now(),mins:5});
ok('auto-lock turned on: only previews showing message text are taken off (Unlock / Encrypted alerts stay)',JSON.stringify(closedNow)==='["preview"]');
shownNow=[];
await push([]);ok('auto-lock on: never message text (a preview would outlive the auto-lock time)',shown.length===1&&/Unlock/.test(shown[0].options.body));
{ let w; shown.length=0; windows=[]; handlers.get('push')({data:{json:()=>({title:'CryptIRC — Monitor',body:'🟢 Alex is online'})},waitUntil:p=>w=p}); await w;
  ok('auto-lock on: a Monitor push still says who came online (not a message)',shown.length===1&&shown[0].options.body==='🟢 Alex is online'); }
await swMsg({type:'device_activity',at:Date.now(),mins:0});
await push([]);ok('closed app shows PM push',shown.length===1);
await push([windowClient('https://example.test/cryptirc/',false,false)]);ok('hidden app shows PM push',shown.length===1);
await push([windowClient('https://example.test/cryptirc/',true,false)]);ok('visible but unfocused desktop app shows PM push',shown.length===1);
await push([windowClient('https://example.test/other-app/',true,true)]);ok('unrelated same-origin page cannot suppress PM push',shown.length===1);
await push([windowClient('https://example.test/cryptirc/',true,true)]);ok('focused app: the push is still shown, quietly (iOS cancels subscriptions whose pushes show nothing)',shown.length===1&&shown[0].options.silent===true&&shown[0].options.renotify===false&&!('vibrate' in shown[0].options));

windows=[windowClient('https://example.test/other-app/',true,true)];let work;
handlers.get('notificationclick')({action:'open',notification:{close(){},data:{url:'https://example.test/cryptirc/',conn_id:'net/one',target:'Alex/name',ts:100,from:'Alex'}},waitUntil:p=>work=p});await work;
const url=new URL(opened.at(-1));ok('push click opens app with separately encoded PM locator',url.pathname==='/cryptirc/'&&url.searchParams.get('conn')==='net/one'&&url.searchParams.get('target')==='Alex/name'&&!messages.some(m=>m.type==='notification_click'));
ok('an open app is told a notification was shown (it then watches for a tap on it)',messages.some(m=>m.type==='notification_shown'));
windows=[windowClient('https://example.test/cryptirc/',false,false)];
handlers.get('notificationclick')({action:'open',notification:{close(){},data:{url:'https://example.test/cryptirc/',conn_id:'preview',target:'Alex',ts:100,from:'Alex'}},waitUntil:p=>work=p});await work;
ok('push click focuses existing app and sends PM locator',focused.length===1&&messages.at(-1).target==='Alex');
// A window that cannot be brought to the front does not get the tap; the next one does (once).
{ const from=messages.length; const bad={...windowClient('https://example.test/cryptirc/',true,false),focus:async()=>{throw new Error('no focus');},postMessage:d=>messages.push({...d,to:'bad'})};
  const good={...windowClient('https://example.test/cryptirc/',false,false),postMessage:d=>messages.push({...d,to:'good'})};
  windows=[bad,good]; let w; handlers.get('notificationclick')({action:'open',notification:{close(){},data:{url:'https://example.test/cryptirc/',conn_id:'preview',target:'Alex',ts:100,from:'Alex'}},waitUntil:p=>w=p}); await w;
  const taps=messages.slice(from).filter(m=>m.type==='notification_click');
  ok('a tap goes only to the window that came to the front',taps.length===1&&taps[0].to==='good'); }
ok('no browser runtime exceptions',errors.length===0);
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass),errors};
console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
