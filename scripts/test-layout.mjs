import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Regression checks against the real frontend in an isolated browser, with
// synthetic conversations and a simulated history transport. No login or live data.
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-notices-'));
const out=temp;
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
 E2E._krReceived=true; // A plain channel with its encryption inventory loaded.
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
const metrics=[];
for(const [w,h,mobile] of [[320,640,true],[360,780,true],[390,844,true],[430,932,true],[768,1024,true],[844,390,true],[1024,768,false],[1440,900,false]]){
 await load(w,h,mobile);const g=await geometry();metrics.push(g);
 ok(w+'px: no page overflow',g.pageWidth===w);
 ok(w+'px: input and send stay inside viewport',g.input.x>=0&&g.input.right<=w&&g.send.right<=w&&g.input.bottom<=h);
 ok(w+'px: readable composer and usable chat',g.text.w>=105&&g.chat.h>=150);
 ok(w+'px: touch send target',!mobile||g.send.h>=44&&g.send.w>=44);
 await ev(`showPasteModal()`);await sleep(100);
 const modal=await ev(`(()=>{const b=document.getElementById('paste-content')?.parentElement?.parentElement;if(!b)return null;const r=b.getBoundingClientRect();return {x:r.x,right:r.right,bottom:r.bottom,height:r.height};})()`);
 ok(w+'px: paste dialog fits',modal&&modal.x>=0&&modal.right<=w&&modal.bottom<=h+1);
}
await load(1440,900,false);await ev(`applyThemeCSS({...loadAppearance(),theme:'light'})`);await shot('cryptirc-desktop-light');
for(const [w,h,mobile] of [[390,844,true],[1440,900,false]]){
 await load(w,h,mobile);const before=await geometry();
 await ev(`document.getElementById('msg-input').focus()`);await sleep(180);
 const focused=await geometry();
 ok(w+'px: focus ring causes no layout jump',before.input.y===focused.input.y&&before.input.h===focused.input.h);
 const tracked=await ev(`parseFloat(document.documentElement.style.getPropertyValue('--input-bar-h'))`);
 ok(w+'px: overlays track the refreshed composer height',tracked===await ev(`document.getElementById('input-wrap').offsetHeight`));
 await ev(`applyThemeCSS({...loadAppearance(),theme:'arctic',inputH:96})`);
 ok(w+'px: custom input height is respected',(await geometry()).text.h===96);
 await ev(`_applyBarButtons({...loadAppearance(),barPasteD:false,barPasteM:false})`);
 ok(w+'px: hidden toolbar preference is respected',await ev(`getComputedStyle(document.getElementById('btn-paste')).display==='none'`));
 await ev(`showAddNetwork()`);await sleep(100);
 const modal=await ev(`(()=>{const r=document.querySelector('#modal-overlay .modal-box').getBoundingClientRect();return {x:r.x,right:r.right,bottom:r.bottom};})()`);
 ok(w+'px: refreshed network dialog fits',modal.x>=0&&modal.right<=w&&modal.bottom<=h+1);
 await ev(`closeModal();if(innerWidth<=768)openSidebar();toggleSettingsMenu()`);await sleep(100);
 const menu=await ev(`(()=>{const r=document.getElementById('settings-menu').getBoundingClientRect();return {x:r.x,right:r.right,y:r.y,bottom:r.bottom};})()`);
 ok(w+'px: settings remain within the viewport',menu.x>=0&&menu.right<=w&&menu.y>=0&&menu.bottom<=h);
}

// The composer hint ("Message #channel as nick…") shrinks to fit the box on a phone instead
// of being cut off, and keeps its size where it fits.
for(const [w,h,mobile] of [[390,844,true],[320,640,true],[1440,900,false]]){
 await load(w,h,mobile);
 const fit=await ev(`(()=>{const i=document.getElementById('msg-input');
  i.placeholder='Message #konnect-chat as gh0st…';i.dataset.phShort='Message #konnect-chat…';_fitComposerPlaceholder();
  const shown=i.placeholder;
  const cs=getComputedStyle(i),ph=getComputedStyle(i,'::placeholder');
  const c=document.createElement('canvas').getContext('2d');c.font=ph.fontStyle+' '+ph.fontWeight+' '+ph.fontSize+' '+ph.fontFamily;
  const avail=i.clientWidth-parseFloat(cs.paddingLeft)-parseFloat(cs.paddingRight);
  const width=c.measureText(shown).width;
  const short=(i.placeholder='Message #a as b…',i.dataset.phShort='Message #a…',_fitComposerPlaceholder(),getComputedStyle(i,'::placeholder').fontSize);
  return {size:parseFloat(ph.fontSize),base:parseFloat(cs.fontSize),width,avail,short,shown};})()`);
 ok(w+'px: the composer hint fits its box, at least 11 px',fit.width<=fit.avail+0.5&&fit.size>=11);
 ok(w+'px: a hint that fits keeps the normal size',parseFloat(fit.short)===fit.base);
 if(!mobile) ok(w+'px: no shrinking on a wide screen',fit.size===fit.base);
}
// Every window and menu has a ✕ a finger can reach on an iPhone: on screen, not covered, and
// below the status bar (safe-area inset 59 px at the top, 34 px at the bottom).
{
 const SAFE=59;
 let safeArea=true;
 try{await send('Emulation.setSafeAreaInsetsOverride',{insets:{top:SAFE,bottom:34,left:0,right:0}});}catch{safeArea=false;}
 const ROW="document.querySelector('#chat-area .msg-row')";
 const windows=[
  ['Side menu',"openSidebar()"],['Settings',"openSidebar();toggleSettingsMenu()"],['User list',"toggleNickPanel()"],
  ['Topic menu',"showTopicMenu({stopPropagation(){}})"],
  ['Smart paste',"document.getElementById('smart-paste-dialog').classList.add('show')"],
  ['Message menu',`toggleChatMessageActions(${ROW},false)`],['Emoji list',"toggleEmojiPicker()"],
  ['Translation',"document.getElementById('translation-panel').showModal()"],
  ['Appearance',"showAppearanceModal()"],['Theme editor',"openThemeEditor()"],['Channel modes',"openChanModes('preview','#dev')"],
  ['Add network',"showAddNetwork()"],['Notepad',"showNotepad()"],['Paste',"showPasteModal()"],['Password safe',"showPasswordPanel()"],
  ['Ignore list',"showIgnorePanel()"],['PM protection',"showPmProtectionPanel()"],['Full topic',"viewFullTopic()"],
  ['Nick menu',"showNickMenu({clientX:120,clientY:300,preventDefault(){},stopPropagation(){},target:document.body},'Alex')"],
  ['Help',"showHelpPanel()"],['News',"showNewsPanel()"],['Capabilities',"showCapsPanel()"],['Notifications',"showNotifModal()"],
 ];
 for(const [name,open] of windows){
  await load(390,844,true);
  await ev(`window.__x='button.ui-close,button[aria-label^="Close"],.rp-close,.translation-close,.cm-close';window.__had=new Set([...document.querySelectorAll(__x)].filter(b=>b.getBoundingClientRect().width>0));true`);
  try{await ev(`(async()=>{${open};})()`);}catch(e){ok(name+': opens',false);continue;}
  // (Once more after a moment when a sheet is still sliding in.)
  const good=list=>list.some(b=>b.hit&&b.bottom<=844&&b.left>=0&&b.right<=390&&(!safeArea||b.top>=SAFE));
  let x=[];
  for(const wait of [400,900]){ await sleep(wait); x=await ev(`(()=>{
   // (The test page has no server: its sign-in screen can come back late. Not a window here.)
   for(const id of ['auth-screen','boot-splash','vault-overlay']){const e=document.getElementById(id);if(e)e.style.display='none';}
   return [...document.querySelectorAll(__x)].filter(b=>!__had.has(b)).map(b=>{const r=b.getBoundingClientRect();
   if(!r.width||!r.height||getComputedStyle(b).visibility==='hidden')return null;const hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
   return {top:r.top,bottom:r.bottom,left:r.left,right:r.right,hit:!!hit&&(hit===b||b.contains(hit)),over:hit&&!(hit===b||b.contains(hit))?(hit.id||hit.className||hit.tagName):null};}).filter(Boolean);})()`); if(good(x)) break; }
  if(!good(x)) console.error(name,JSON.stringify(x));
  ok(name+': has a ✕ on screen, not covered'+(safeArea?', below the status bar':''),good(x));
 }
 if(safeArea) await send('Emulation.setSafeAreaInsetsOverride',{insets:{top:0,bottom:0,left:0,right:0}});
}
// Phone details: switches keep their pill shape on touch, text fields are 16 px (an iPhone
// zooms the page in on a smaller one and stays zoomed), Translation is centred, and the
// windows built in code start below the status bar.
{
 let safeArea=true;
 try{await send('Emulation.setSafeAreaInsetsOverride',{insets:{top:59,bottom:34,left:0,right:0}});}catch{safeArea=false;}
 const hide=`for(const id of ['auth-screen','boot-splash','vault-overlay']){const e=document.getElementById(id);if(e)e.style.display='none';}`;
 await load(390,844,true);
 await ev(`showNotifModal()`);await sleep(400);
 const sw=await ev(`(()=>{${hide}const t=[...document.querySelectorAll('.appear-toggle')].find(e=>e.getBoundingClientRect().width>0);if(!t)return null;const r=t.getBoundingClientRect();return {w:r.width,h:r.height};})()`);
 ok('phone: a switch is a 44x24 pill on touch (not stretched)',sw&&Math.round(sw.w)===44&&Math.round(sw.h)===24);
 await load(390,844,true);
 await ev(`showPmProtectionPanel()`);await sleep(400);
 const pm=await ev(`(()=>{${hide}const f=[...document.querySelectorAll('input:not([type=checkbox]):not([type=radio]),select,textarea')].filter(e=>e.getBoundingClientRect().width>0&&!e.closest('#input-wrap'));
   const small=f.filter(e=>parseFloat(getComputedStyle(e).fontSize)<16).map(e=>e.id||e.className||e.tagName);
   const ov=[...document.body.children].filter(d=>getComputedStyle(d).position==='fixed'&&d.offsetWidth>0).pop();const box=ov&&ov.firstElementChild.getBoundingClientRect();
   return {fields:f.length,small,top:box&&box.top,left:box&&box.left,right:box&&box.right};})()`);
 ok('phone: PM Protection fields are 16 px on touch (no iPhone zoom)',pm.fields>0&&pm.small.length===0);
 ok('phone: PM Protection fits the screen'+(safeArea?', below the status bar':''),pm.left>=0&&pm.right<=390&&(!safeArea||pm.top>=59));
 await load(390,844,true);
 await ev(`openTranslationPanel()`);await sleep(400);
 const tr=await ev(`(()=>{${hide}const r=document.getElementById('translation-panel').getBoundingClientRect();return {l:r.left,r:innerWidth-r.right,top:r.top};})()`);
 ok('phone: Translation is centred',Math.abs(tr.l-tr.r)<=2&&(!safeArea||tr.top>=59));
 if(safeArea) await send('Emulation.setSafeAreaInsetsOverride',{insets:{top:0,bottom:0,left:0,right:0}});
}
// One emoji picker: the message box's emoji opens the big picker, and a chosen emoji goes
// into the message.
{
 await load(390,844,true);
 await ev(`(()=>{document.getElementById('msg-input').value='hi ';document.getElementById('msg-input').setSelectionRange(3,3);toggleEmojiPicker();return 1})()`);
 let got=null;
 for(let i=0;i<30&&!got;i++){await sleep(150);got=await ev(`(()=>{const p=document.getElementById('reaction-picker');const b=p&&p.querySelector('.rp-emoji');return b?{title:p.querySelector('.rp-title').textContent,e:b.dataset.e}:null;})()`);}
 ok('emoji: the message box opens the big picker, titled Add an emoji',got&&got.title==='Add an emoji');
 if(got){await ev(`document.querySelector('#reaction-picker .rp-emoji').click()`);await sleep(200);}
 const after=await ev(`({v:document.getElementById('msg-input').value,open:!!document.getElementById('reaction-picker')})`);
 ok('emoji: the chosen emoji goes into the message and the picker closes',!!got&&after.v==='hi '+got.e&&!after.open);
}
// Second audit (Codex): question dialogs, Full topic, Escape, Monitor alerts.
{
 const key=k=>`document.dispatchEvent(new KeyboardEvent('keydown',{key:'${k}',bubbles:true,cancelable:true}))`;
 await load(390,844,false);
 const q1=await ev(`(async()=>{let r='open';const p=customConfirm('Delete all uploads?','Delete all');p.then(v=>r=v);await new Promise(x=>setTimeout(x,700));
   const onCancel=document.activeElement?.textContent==='Cancel';${key('Enter')};await new Promise(x=>setTimeout(x,50));return {onCancel,r};})()`);
 ok('question: a delete question starts on Cancel, and Enter there cancels',q1.onCancel&&q1.r===false);
 const q2=await ev(`(async()=>{let r='open';const p=customConfirm('Leave #dev?','Leave now');p.then(v=>r=v);await new Promise(x=>setTimeout(x,700));
   const x=[...document.querySelectorAll('.ui-close.ui-close-corner')].filter(b=>b.getBoundingClientRect().width>0).pop();x?.focus();
   const focused=!!x&&document.activeElement===x;${key('Enter')};await new Promise(x=>setTimeout(x,50));return {r,focused};})()`);
 ok('question: Enter with the ✕ focused cancels (it used to approve)',q2.focused&&q2.r===false);
 const q3=await ev(`(async()=>{let r='open';const p=customConfirm('Close all 3 conversations?','Close all');p.then(v=>r=v);await new Promise(x=>setTimeout(x,700));
   ${key('Enter')};await new Promise(x=>setTimeout(x,50));return r;})()`);
 ok('question: an ordinary question still takes Enter',q3===true);
 const topic=await ev(`(async()=>{viewFullTopic();await new Promise(x=>setTimeout(x,100));const ov=document.getElementById('topic-overlay');
   ov.firstElementChild.lastElementChild.click();await new Promise(x=>setTimeout(x,50));const kept=!!document.getElementById('topic-overlay');
   ${key('Escape')};await new Promise(x=>setTimeout(x,300));return {kept,gone:!document.getElementById('topic-overlay')};})()`);
 ok('Full topic: a tap in the text keeps it open',topic.kept);
 ok('Escape closes the window on top',topic.gone);
 const mon=await ev(`(()=>{const sent=[];const w=wsend;wsend=f=>{sent.push(f.type);return true;};
   localStorage.setItem('cryptirc_monitor_notifs','off');localStorage.setItem('cryptirc_monitor_push','on');
   try{monitorAlert('Alex','online');}finally{wsend=w;}return sent;})()`);
 ok('Monitor: push notifications work with in-app alerts off',mon.includes('monitor_push'));
}
// Narrow phones (320 px; an iPhone with Display Zoom or larger text is about that wide):
// nothing in these windows runs past the screen or out of its own box.
for(const [name,open] of [['PM Protection','showPmProtectionPanel()'],['Appearance','showAppearanceModal()'],['Theme editor','openThemeEditor()'],
  ['Notifications','showNotifModal()'],['Add network','showAddNetwork()'],['Translation','openTranslationPanel()'],['Security','showSecurityPanel()'],
  ['Channel modes',"openChanModes('preview','#dev')"],['Password safe','showPasswordPanel()'],['Ignore list','showIgnorePanel()']]){
 await load(320,690,true);
 await ev(`(()=>{window.__vis=new WeakSet();for(const e of document.querySelectorAll('*'))if(e.getClientRects().length)__vis.add(e);return 1})()`);
 try{await ev(`(async()=>{${open};})()`);}catch{ok(name+' (320px): opens',false);continue;}
 await sleep(500);
 const over=await ev(`(()=>{const W=innerWidth,bad=[];for(const e of document.querySelectorAll('*')){
   if(__vis.has(e)||!e.getClientRects().length||(e instanceof SVGElement&&e.tagName.toLowerCase()!=='svg'))continue;
   if(e.matches('input[type=color]'))continue;   // an invisible tap area, larger than its swatch on purpose
   const r=e.getBoundingClientRect();if(r.width<2||r.height<2)continue;let lim={l:0,r:W},scroll=false;
   for(let a=e.parentElement;a&&a!==document.body;a=a.parentElement){const st=getComputedStyle(a);if(st.overflowX!=='visible'){const ar=a.getBoundingClientRect();lim={l:Math.max(0,ar.left),r:Math.min(W,ar.right)};scroll=st.overflowX==='auto'||st.overflowX==='scroll';break;}}
   if(!scroll&&(r.right>lim.r+1.5||r.left<lim.l-1.5)&&(e.children.length===0||/^(INPUT|SELECT|BUTTON|TEXTAREA|LABEL)$/.test(e.tagName)))bad.push((e.id||e.className||e.tagName)+'');}
   return bad.slice(0,3);})()`);
 ok(name+' (320px): nothing runs past the screen or its box'+(over.length?' '+JSON.stringify(over):''),over.length===0);
}
// Private messages off, Copy nickname, and no alert for an open chat or for server lines.
{
 await load(390,844,true);
 const pmo=await ev(`(async()=>{localStorage.removeItem('cryptirc_pm_off');showPmProtectionPanel();await new Promise(r=>setTimeout(r,300));
   const b=document.getElementById('pm-prot-off');const before={exists:!!b,on:b?.classList.contains('on'),pm:getPmSettings('preview')};
   b?.click();await new Promise(r=>setTimeout(r,50));const after=getPmSettings('preview');
   b?.click();return {before,after,stored:localStorage.getItem('cryptirc_pm_off')};})()`);
 ok('PMs off: the switch is there and off by default',pmo.before.exists&&!pmo.before.on&&!pmo.before.pm.off);
 ok('PMs off: on, every stranger is blocked and this page sends no reply itself (the server does)',pmo.after.off&&pmo.after.enabled&&!pmo.after.deliverFirst&&!pmo.after.notify);
 ok('PMs off: switched back off',pmo.stored==='false');
 await load(390,844,true);
 const nm=await ev(`(async()=>{showNickMenu({clientX:120,clientY:300,preventDefault(){},stopPropagation(){},target:document.body},'Alex');await new Promise(r=>setTimeout(r,200));
   return [...document.querySelectorAll('.nick-ctx-item, .nick-ctx div, .nick-ctx button')].some(e=>e.textContent.trim()==='Copy nickname');})()`);
 ok('nick menu: Copy nickname',nm);
 const al=await ev(`(()=>{let n=0;const p=playNotifSound;playNotifSound=()=>{n++;};const sc=_showChatNotification;_showChatNotification=async()=>{};
   try{
     _notifyChatMessage('preview','bob',{from:'-server-',text:'is using modes +ix',kind:'notice',ts:1},true);   // a WHOIS line in a private chat
     setActive('preview','bob');_isIdle=false;
     _notifyChatMessage('preview','bob',{from:'bob',text:'hi',kind:'privmsg',ts:2},true);                       // the open chat
   }finally{playNotifSound=p;_showChatNotification=sc;}return {n,touch:_touchOnly,focused:_pageFocused()};})()`);
 ok('alerts: no sound for server lines, nor for the chat that is open on a phone',al.n===0&&al.touch&&al.focused);
}
// Notepad: only the confirmation of the latest save, from this tab, counts as saved.
{
 await load(390,844,false);
 const np=await ev(`(async()=>{const sent=[];const w=wsend;wsend=f=>{sent.push(f);return true;};
   try{
     showNotepad();handleEvent({type:'notepad',content:''});
     const ta=document.getElementById('notepad-area');
     ta.value='first';_notepadEdited=true;_flushNotepad();
     ta.value='first and more';_notepadEdited=true;_flushNotepad();
     const reqs=sent.filter(f=>f.type==='save_notepad').map(f=>f.req);
     handleEvent({type:'notepad_saved',req:reqs[0]});const afterOld=_notepadUnconfirmed();
     handleEvent({type:'notepad_saved'});const afterOther=_notepadUnconfirmed();
     handleEvent({type:'notepad_saved',req:reqs[1]});const afterOwn=_notepadUnconfirmed();
     closeNotepad();
     return {reqs,afterOld,afterOther,afterOwn};
   }finally{wsend=w;}})()`);
 ok('Notepad: an earlier save or another tab confirms nothing; the latest save\'s own confirmation does',
   np.reqs.length===2&&np.reqs[0]!==np.reqs[1]&&np.afterOld&&np.afterOther&&!np.afterOwn);
}
// /np line, and the New Message list order.
{
 await load(1440,900,false);
 const np=await ev(`(async()=>{let line=null;const f=window.fetch,sc=_sendChatLine;
   window.fetch=async()=>({ok:true,json:async()=>({user:'x',artist:'The Weeknd',track:'Blinding Lights\\r\\nPRIVMSG #x :hi',album:'After Hours',now_playing:true,source:'listenbrainz'})});
   _sendChatLine=async(c,t,l)=>{line=l;return true;};
   const lines=[];
   try{await doNowPlaying('preview','#dev','');lines.push(line);await doNowPlaying('preview','#dev','bob');lines.push(line);}finally{window.fetch=f;_sendChatLine=sc;}return lines;})()`);
 ok('/np: your own "♫ listening to *Track* by *Artist* · Album" (no second copy of your nick), one line, no injected control characters',
   np[0]==='♫ listening to \x02Blinding Lights PRIVMSG #x :hi\x02 by \x02The Weeknd\x02 · After Hours');
 ok('/np bob: "♫ x is listening to …" keeps the other person\'s name',
   np[1]==='♫ x is listening to \x02Blinding Lights PRIVMSG #x :hi\x02 by \x02The Weeknd\x02 · After Hours');
 const rank=await ev(`(()=>{const now=Math.floor(Date.now()/1000);
   addMessage('preview','#dev',{ts:now-30,from:'ghost',text:'me here',kind:'privmsg',id:990});
   addMessage('preview','#dev',{ts:now-20,from:'Sam',text:'latest',kind:'privmsg',id:991});
   addMessage('preview','river',{ts:now-5000,from:'river',text:'psst',kind:'privmsg',id:992});
   const l=_collectAllNicks();return l.slice(0,3).map(e=>e.nick);})()`);
 ok('New Message: a private-chat partner first, then whoever spoke last where you are active',rank[0]==='river'&&rank[1]==='Sam');
}
// An update reload never runs while Notepad is open (it is closed first, which saves or asks).
{
 await load(390,844,true);
 const r=await ev(`(async()=>{window.__stillHere=1;showNotepad();handleEvent({type:'notepad',content:'x'});
   await _reloadForUpdate(true,{notepad:true,npRev:_notepadRev});await new Promise(r=>setTimeout(r,200));
   const open=!!document.getElementById('notepad-overlay');closeNotepad();return {here:window.__stillHere===1,open};})()`);
 ok('update reload: not while Notepad is open',r.here&&r.open);
}
ok('no runtime exceptions',errors.length===0);
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass),errors};console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
