import fs from 'node:fs/promises';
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
const send=(method,params={},sessionId)=>new Promise((resolve,reject)=>{const n=++id;pending.set(n,{resolve,reject});socket.send(JSON.stringify({id:n,method,params,sessionId}));});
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
 const previousDocument=await ev('performance.timeOrigin');
 await send('Page.navigate',{url:'http://127.0.0.1:'+port+url});
 // The async auth check shows the login screen after DOMContentLoaded.
 for(let i=0;i<80;i++){
  await sleep(100);
  if(await ev(`performance.timeOrigin!==${previousDocument} && document.readyState==='complete' &&
    document.getElementById('auth-screen')?.style.display==='flex'`)){
   await ev(fixture);await sleep(350);return;
  }
 }
 throw new Error('App did not finish its initial auth check');
};
const shot=async(name)=>{const r=await send('Page.captureScreenshot',{format:'png'});await fs.writeFile(path.join(out,name+'.png'),Buffer.from(r.data,'base64'));};
const geometry=()=>ev(`(()=>{const rect=id=>{const r=document.getElementById(id).getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height,right:r.right,bottom:r.bottom};};return {viewport:[innerWidth,innerHeight],pageWidth:document.documentElement.scrollWidth,input:rect('input-inner'),text:rect('msg-input'),send:rect('send-btn'),topbar:rect('topbar'),chat:rect('chat-area'),sidebar:rect('sidebar'),nick:rect('nick-panel')};})()`);

const checks=[];const ok=(name,value)=>{checks.push({name,pass:!!value});if(!value)console.error('FAIL:',name);};

const swipe=async(x,y,dy)=>{await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{x,y}]});for(let i=1;i<=10;i++){await send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:[{x,y:y+dy*i/10}]});await sleep(16);}await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});await sleep(180);};
const manyChannels=async()=>{await ev(`networks[0].channels=Array.from({length:70},(_,i)=>({name:i===0?'#dev':'#channel-'+i,names:Array.from({length:90},(_,j)=>'user'+j),topic:'Test channel'}));_renderSidebarNow();setActive('preview','#dev');`);await sleep(150);};
for(const [w,h,m] of [[320,640,true],[390,844,true],[768,1024,true],[844,390,true],[1440,900,false]]){
 await load(w,h,m);await manyChannels();
 if(w<=768){await ev('openSidebar()');await sleep(350);}
 const g=await ev(`(()=>{const e=document.getElementById('sidebar-scroll'),r=e.getBoundingClientRect(),x=Math.min(r.right-25,r.x+100),y=r.bottom-40;return {x,y,dy:-Math.min(180,r.height/2),scrolls:e.scrollHeight>e.clientHeight,hit:!!document.elementFromPoint(x,y)?.closest('#sidebar-scroll')};})()`);
 ok(w+'px: long channel list has a scrollable viewport',g.scrolls);
 ok(w+'px: channel list receives touches above backdrop',g.hit);
 if(m){await swipe(g.x,g.y,g.dy);}else{await send('Input.dispatchMouseEvent',{type:'mouseWheel',x:g.x,y:g.y,deltaY:200,deltaX:0});await sleep(150);}
 ok(w+'px: actual input scrolls the channel list',await ev(`document.getElementById('sidebar-scroll').scrollTop>30`));
 ok(w+'px: scrolling neither changes channels nor starts drag',await ev(`active.target==='#dev'&&!_sidebarDragLock`));
 if(w<=768){
  await ev(`closeSidebar();toggleNickPanel()`);await sleep(350);
  const n=await ev(`(()=>{const r=document.getElementById('nick-list').getBoundingClientRect(),x=r.x+r.width/2,y=r.bottom-40;return {x,y,dy:-Math.min(160,r.height/2),hit:!!document.elementFromPoint(x,y)?.closest('#nick-list')};})()`);
  ok(w+'px: user list receives touches above backdrop',n.hit);await swipe(n.x,n.y,n.dy);
  ok(w+'px: actual swipe scrolls the user list',await ev(`document.getElementById('nick-list').scrollTop>30`));
 }
}

const tap=async(selector,touch=true)=>{const p=await ev(`(()=>{const r=document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);if(touch){await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p]});await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});}else{await send('Input.dispatchMouseEvent',{type:'mousePressed',...p,button:'left',clickCount:1});await send('Input.dispatchMouseEvent',{type:'mouseReleased',...p,button:'left',clickCount:1});}await sleep(150);};
const receives=selector=>ev(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}),r=e.getBoundingClientRect();return e.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));})()`);
for(const [w,h,touch] of [[390,844,true],[844,390,true],[1440,900,false]]){
 await load(w,h,touch);
 await ev(`window.joinFrames=[];ws={readyState:1,send:s=>joinFrames.push(JSON.parse(s))};
  networks[0].channels=[];setActive('preview','status');`);
 await tap('#topic-menu-btn',touch);
 const joinSelector=await ev(`Array.from(document.querySelectorAll('#topic-menu button'))
  .findIndex(b=>b.textContent.includes('Join channel'))+1`);
 if(!joinSelector)throw new Error('Missing Join channel menu item');
 await tap('#topic-menu button:nth-child('+joinSelector+')',touch);
 ok(w+'px: Join channel shows a reachable native input',await receives('#custom-prompt-input'));
 if(touch){
  // Chromium touch emulation has no OS keyboard. Check the app-side focus path:
  // don't pre-focus the field, so the first direct tap performs native focus.
  ok(w+'px: Join channel leaves input focus to the direct touch',await ev(`document.activeElement.id!=='custom-prompt-input'`));
  await tap('#custom-prompt-input');
 }
 ok(w+'px: Join channel input is focused for typing',await ev(`document.activeElement.id==='custom-prompt-input'`));
 await send('Input.insertText',{text:'fixture-room'});
 ok(w+'px: Join channel accepts typed text',await ev(`document.getElementById('custom-prompt-input').value==='fixture-room'`));
 if(touch)await tap('#custom-prompt-ok');
 else{
  await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
  await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
 }
 ok(w+'px: Join submits the channel on the selected network exactly once',await ev(`
  JSON.stringify(joinFrames.filter(f=>f.type==='join_channel'))===
   JSON.stringify([{type:'join_channel',conn_id:'preview',channel:'#fixture-room',key:null}])&&
  !document.getElementById('custom-prompt-overlay').classList.contains('open')`));
}
for(const [w,h] of [[320,640],[390,844],[768,1024]]){
 await load(w,h,true);await manyChannels();await ev('openSidebar()');await sleep(350);
 await tap('#sidebar-scroll .chan-item[data-target="#channel-1"]');
 ok(w+'px: tapping a channel selects it and dismisses drawer',await ev(`active.target==='#channel-1'&&!document.getElementById('sidebar').classList.contains('open')`));
 await ev('openSidebar()');await sleep(350);await tap('#settings-gear-btn');
 ok(w+'px: Settings button opens a reachable menu',await ev(`document.getElementById('settings-menu').classList.contains('open')`)&&await receives('#settings-search'));
 // Exercise the actual PWA banner and its shipped CSS, not a look-alike whose
 // hard-coded z-index would pass even if the product regressed.
 await ev(`_showPwaBanner()`);await sleep(350);
 ok(w+'px: real PWA banner is displayed',await ev(`!!document.querySelector('#pwa-banner.show')`));
 ok(w+'px: real PWA banner cannot block sidebar controls',await receives('#settings-gear-btn'));
 ok(w+'px: real PWA banner cannot block Settings search',await receives('#settings-search'));
 // Stress a genuine overlap at the drawer footer without substituting the
 // banner or its z-index. A z-index regression must change the actual hit-test.
 await ev(`(()=>{const b=document.getElementById('pwa-banner'),r=document.getElementById('settings-gear-btn').getBoundingClientRect();
   Object.assign(b.style,{top:r.y+'px',bottom:'auto',left:r.x+'px',transform:'none'});})()`);
 ok(w+'px: overlapping real PWA banner stays below drawer controls',await receives('#settings-gear-btn'));
 await ev(`['top','bottom','left','transform'].forEach(p=>document.getElementById('pwa-banner').style.removeProperty(p));closeSettingsMenu();`);
 // Tap the real scrim outside the drawer, not a JS-only close call.
 await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{x:w-8,y:h/2}]});await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});await sleep(350);
 ok(w+'px: backdrop tap closes the drawer',await ev(`!document.getElementById('sidebar').classList.contains('open')`));
 await ev('showAddNetwork()');await sleep(100);
 ok(w+'px: modal fields remain above app, scrim and real install banner',await receives('#modal-overlay .form-input'));
 await ev('closeModal()');await sleep(100);
 ok(w+'px: real install dismissal receives touch',await receives('#pwa-banner .pwa-b-x, #pwa-banner .pwa-b-btn:last-child'));
 await tap('#pwa-banner .pwa-b-x, #pwa-banner .pwa-b-btn:last-child');await sleep(350);
 ok(w+'px: native touch dismisses real install banner',await ev(`!document.getElementById('pwa-banner')`));
}
await load(320,640,true);
await ev(`applyThemeCSS({...loadAppearance(),sidebarW:360,nickPanelW:320});openSidebar();`);
await sleep(350);
ok('phone drawer width is independent of the saved desktop width',await ev(`
 Math.abs(document.getElementById('sidebar').getBoundingClientRect().width-innerWidth*.8)<1`));
await ev('closeSidebar()');await sleep(350);
const drawerState=()=>ev(`(()=>{const n=document.getElementById('sidebar');
 return {open:n.classList.contains('open'),right:n.getBoundingClientRect().right};})()`);
const beginPhoneSwipe=async(x1,x2,y=330)=>{
 await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{x:x1,y}]});
 await send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:[{x:x2,y}]});
 await sleep(350);
};
const endPhoneSwipe=async()=>{
 await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});
 await sleep(350);
};
await beginPhoneSwipe(16,100);
ok('dragging from the edge keeps the phone drawer in place until release',(await drawerState()).right<1);
await send('Input.dispatchTouchEvent',{type:'touchCancel',touchPoints:[]});await sleep(350);
ok('a cancelled swipe leaves the phone drawer fully closed',(await drawerState()).right<1);
await swipe(16,330,-140);
ok('vertical scrolling from the edge leaves the drawer closed',!(await drawerState()).open);
// Put nicks in the edge zone, then select a visible nick by hit testing.
await ev("document.querySelectorAll('#chat-area .msg-ts').forEach(n=>n.style.display='none')");
const edgeNickPoint=()=>ev(`(()=>{
 for(const nick of document.querySelectorAll('#chat-area .msg-nick[data-nick]')){
  const rect=nick.getBoundingClientRect();
  const x=Math.ceil(rect.left+2),y=Math.floor(rect.top+rect.height/2);
  if(x>0&&x<40&&document.elementFromPoint(x,y)?.closest('.msg-nick')===nick)return {x,y};
 }
 return null;
})()`);
const swipeNick=await edgeNickPoint();
if(!swipeNick)throw new Error('No visible message nick in the edge zone');
await beginPhoneSwipe(swipeNick.x,swipeNick.x+84,swipeNick.y);await endPhoneSwipe();
ok('a completed horizontal edge swipe still opens the phone drawer',(await drawerState()).open);
ok('an edge swipe over a message does not open a nick menu',await ev("!document.querySelector('.nick-ctx-overlay')"));
await beginPhoneSwipe(210,120);await endPhoneSwipe();
ok('a completed swipe left still closes the phone drawer',!(await drawerState()).open);
const nickDrawerOpen=()=>ev("document.getElementById('nick-panel').classList.contains('open')");
await beginPhoneSwipe(304,220);await endPhoneSwipe();
ok('a completed right-edge swipe still opens the user list',await nickDrawerOpen());
ok('phone user-list width is independent of the saved desktop width',await ev(`
 Math.abs(document.getElementById('nick-panel').getBoundingClientRect().width-innerWidth*.55)<1`));
await beginPhoneSwipe(220,304);await endPhoneSwipe();
ok('a completed swipe right still closes the user list',!await nickDrawerOpen());
const tapNick=await edgeNickPoint();
if(!tapNick)throw new Error('No visible message nick to tap');
await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[tapNick]});
await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});
ok('a plain tap on that message nick still opens its menu',await ev("!!document.querySelector('.nick-ctx-overlay')"));

const browserUserAgent=await ev('navigator.userAgent');
await send('Emulation.setUserAgentOverride',{userAgent:'iPhone test'});
await load(844,390,true);
const landscapeResize=await ev(`(()=>{
 const previous=loadAppearance(), cfg={...previous,sidebarW:320};
 saveAppearance(cfg);applyThemeCSS(cfg);
 const handle=document.getElementById('rz-sidebarW');
 const drag=pointerType=>{
  handle.dispatchEvent(new PointerEvent('pointerdown',{pointerType,pointerId:1,button:0,clientX:220}));
  document.dispatchEvent(new PointerEvent('pointermove',{pointerType,pointerId:1,clientX:270}));
  document.dispatchEvent(new PointerEvent('pointerup',{pointerType,pointerId:1,clientX:270}));
 };
 drag('touch');
 const touchDragLocked=loadAppearance().sidebarW===cfg.sidebarW;
 handle.dispatchEvent(new MouseEvent('dblclick'));
 const touchResetLocked=loadAppearance().sidebarW===cfg.sidebarW;
 drag('mouse');
 const mouseDragWorks=loadAppearance().sidebarW!==cfg.sidebarW;
 handle.dispatchEvent(new MouseEvent('dblclick'));
 const defaultWidth=RZ_DEFS.find(d=>d.key==='sidebarW').def;
 const mouseResetWorks=defaultWidth!==cfg.sidebarW&&loadAppearance().sidebarW===defaultWidth;
 saveAppearance(previous);applyThemeCSS(previous);
 return {landscape:_IS_IOS&&innerWidth>768,touchDragLocked,touchResetLocked,mouseDragWorks,mouseResetWorks};
})()`);
ok('landscape iPhone touch drag and double-tap leave the saved width alone',
 landscapeResize.landscape&&landscapeResize.touchDragLocked&&landscapeResize.touchResetLocked);
ok('a mouse can still drag and reset the width in a wide layout',
 landscapeResize.mouseDragWorks&&landscapeResize.mouseResetWorks);
await send('Emulation.setUserAgentOverride',{userAgent:browserUserAgent});

for(const theme of ['light','arctic','mirc','hexchat','xchat','irssi','lightning_storm']){
 await load(390,844,true);await manyChannels();await ev(`applyThemeCSS({...loadAppearance(),theme:${JSON.stringify(theme)},mobileTheme:''});openSidebar();`);await sleep(350);
 const g=await ev(`(()=>{const r=document.getElementById('sidebar-scroll').getBoundingClientRect();return {x:r.x+100,y:r.bottom-40};})()`);await swipe(g.x,g.y,-180);
 ok(theme+': touch scrolling works with theme styling',await ev(`document.getElementById('sidebar-scroll').scrollTop>30`));
}
await load(390,430,true);await manyChannels();await ev('openSidebar()');await sleep(350);
const small=await ev(`(()=>{const r=document.getElementById('sidebar-scroll').getBoundingClientRect();return {x:r.x+100,y:r.bottom-20,dy:-Math.min(110,r.height/2)};})()`);await swipe(small.x,small.y,small.dy);
ok('channel list still scrolls in a keyboard-sized viewport',await ev(`document.getElementById('sidebar-scroll').scrollTop>30`));
await load(1440,900,false);await manyChannels();
await tap('#settings-gear-btn',false);ok('desktop settings are reachable',await receives('#settings-search'));
await ev('closeSettingsMenu();showAddNetwork()');ok('desktop modal fields receive input above the app',await receives('#modal-overlay .form-input'));
await ev('closeModal();openFloatDdAt(500,300,[{text:"Synthetic action",action:()=>window.__menuPicked=true}])');await sleep(100);await tap('#float-dropdown button',false);
ok('body-level dropdown remains reachable above app',await ev(`window.__menuPicked===true`));

// Exercise the actual message composer rather than a generic settings input.
await load(1440,900,false);
const composerBox=()=>ev(`['input-wrap','input-inner','msg-input','send-btn','chat-area'].map(id=>{
 const {x,y,width,height}=document.getElementById(id).getBoundingClientRect();
 return [x,y,width,height];
})`);
for(const theme of ['arctic','light','mirc','hexchat','xchat','irssi']){
 await ev(`document.getElementById('msg-input').blur();applyThemeCSS({...loadAppearance(),theme:${JSON.stringify(theme)},mobileTheme:''});`);
 await sleep(250);
 const before=await composerBox();
 await tap('#msg-input',false);
 await sleep(1050);
 const after=await composerBox();
 ok(theme+': desktop click keeps composer and viewport geometry unchanged',JSON.stringify(before)===JSON.stringify(after));
 ok(theme+': desktop composer keeps focus',await ev("document.activeElement.id==='msg-input'"));
}

for(const mobile of [false,true]){
 await load(mobile?390:1440,mobile?844:900,mobile);
 await tap('#msg-input',mobile);
 const platform=mobile?'mobile':'desktop';
 ok(platform+': composer has no credential form or field name',await ev(`(()=>{
  const e=document.getElementById('msg-input');
  return e.tagName==='TEXTAREA' && !e.form && !e.name && e.rows===1 &&
   e.autocomplete==='off' && e.hasAttribute('data-1p-ignore') &&
   e.getAttribute('data-lpignore')==='true' && e.hasAttribute('data-bwignore') &&
   e.getAttribute('data-protonpass-ignore')==='true' && e.getAttribute('inputmode')==='text' &&
   e.getAttribute('enterkeyhint')==='send' &&
   document.getElementById('l-user').autocomplete==='username' &&
   document.getElementById('l-pass').autocomplete==='current-password';
 })()`));
 await ev(`window.composerSent=[];window.originalHandleInput=handleInput;handleInput=async text=>{composerSent.push(text);};`);
 await send('Input.insertText',{text:'Typed message 😺'});
 await ev(`document.getElementById('msg-input').dispatchEvent(new KeyboardEvent('keydown',{
  key:'Enter',bubbles:true,cancelable:true,isComposing:true
 }))`);
 ok(platform+': IME commit does not send a chat message',await ev("composerSent.length===0 && document.getElementById('msg-input').value==='Typed message 😺'"));
 if(mobile){
  await ev(`document.getElementById('msg-input').dispatchEvent(new InputEvent('beforeinput',{
   inputType:'insertLineBreak',bubbles:true,cancelable:true
  }))`);
 } else {
  await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
  await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
 }
 ok(platform+': sends exactly once and clears the line',await ev("composerSent.length===1 && composerSent[0]==='Typed message 😺' && !document.getElementById('msg-input').value"));
 await send('Input.insertText',{text:'one\ntwo'});
 ok(platform+': multi-line input stays a single chat line',await ev("document.getElementById('msg-input').value==='onetwo'"));
 await ev("handleInput=originalHandleInput;document.getElementById('msg-input').value='';");
}

await load(1440,900,false);
await ev(`(()=>{
 const time=Date.now()/1000-1000;
 for(const [target,base] of [['#dev',1000],['#lounge',2000],['Maya',3000]]){
  buffers[bk('preview',target)]=Array.from({length:180},(_,i)=>({
   id:base+i,ts:time+i,from:'Alex',text:target+' message '+i,kind:'privmsg'
  }));
 }
 setActive('preview','#dev');scrollForce();
})()`);
await sleep(220);
const scrollUp=async(deltaY)=>{
 const {chat}=await geometry();
 await send('Input.dispatchMouseEvent',{type:'mouseWheel',x:chat.x+chat.w/2,y:chat.y+chat.h/2,deltaX:0,deltaY});
 await sleep(240);
};
const snapshot=()=>ev("captureChatPosition(document.getElementById('chat-area'))");
const sameRow=(a,b)=>a&&b&&a.id===b.id&&Math.abs(a.offset-b.offset)<=2;
await scrollUp(-80);
const dev=await snapshot();
ok('short desktop scroll detaches from the live tail',dev&&await ev('_userScrolledAway'));
await ev("setActive('preview','Maya')");
await sleep(220);
await scrollUp(-510);
const dm=await snapshot();
await ev("setActive('preview','#lounge')");
await sleep(220);
await scrollUp(-280);
const lounge=await snapshot();
await ev(`addMessage('preview','#dev',{id:1400,ts:Date.now()/1000,from:'Sam',text:'new while away',kind:'privmsg'});
 setActive('preview','#dev');`);
ok('channel restores the same message and offset after new traffic',sameRow(dev,await snapshot()));
await ev("renderChat()");
ok('background re-render preserves the restored message and offset',sameRow(dev,await snapshot()));
await ev("setActive('preview','Maya')");
ok('DM restores its own position independently',sameRow(dm,await snapshot()));
await ev("setActive('preview','#lounge')");
ok('another channel retains a third position',sameRow(lounge,await snapshot()));
await ev(`(async()=>{
 const current=getBuf('preview','#lounge')[0].ts;
 await prependLogs('preview','#lounge',Array.from({length:30},(_,i)=>({
  id:600+i,ts:current-100+i,from:'Alex',text:'past '+i,kind:'privmsg'
 })));
})()`);
ok('loading older messages preserves the content in view',sameRow(lounge,await snapshot()));
await ev("_enterHistoryView('preview','#lounge');setActive('preview','#dev');setActive('preview','#lounge');");
ok('a historical window survives switching away and back',await ev("_historyView?.target==='#lounge'")&&sameRow(lounge,await snapshot()));
await ev("_historyView=null;scrollForce();setActive('preview','Maya');setActive('preview','#lounge');");
ok('returning to the bottom restores ordinary live following',await ev("!_userScrolledAway&&_isNearBottom(document.getElementById('chat-area'),8)"));
const signalEcho=await ev(`(async()=>{
 const connId='preview',from=getNick(connId),text='same message on two devices';
 const ts=Math.floor(Date.now()/1000), wire=label=>'[e2edm2]'+btoa(label);
 const local=wire('local'), sibling=wire('sibling'), continuation=wire('continuation');
 const reference=await hashChatReactionReference(local);
 const read=e2eReadDmHistory, wasReady=E2E.keyReady, oldSent=window._sentMsgs;
 const network=networks.find(n=>n.config.id===connId), hadReactions=network.reactions;
 const optimistic=()=>({ts,from,text,kind:'privmsg',own:true,encrypted:true,_dmHistoryWire:local,_dmHistoryState:'ready'});
 const line=(id,wire)=>({id,ts,from,text:wire,kind:'privmsg'});
 const echo=async(target,id,wire)=>{
  handleEvent({type:'irc_echo',conn_id:connId,target,msg_id:id,ts,from,text:wire,kind:'Privmsg'});
  await _e2eQueues.get(connId+'\\n'+target.toLowerCase());
 };
 const hasReaction=async row=>{
  for(let attempt=0;!row.reactionRef&&attempt<30;attempt++) await new Promise(resolve=>setTimeout(resolve,5));
  return row.reactionRef===reference;
 };
 const findings={};
 try{
  E2E.keyReady=true; network.reactions=true; window._sentMsgs=[];
  // Both authenticated wires open to the same text. Exercise the real live
  // and history reconciliation without assuming an IRC echo arrival order.
  e2eReadDmHistory=async(_conn,_target,lines)=>new Map(lines.filter(l=>e2eIsDmHistoryWire(l.text)).map(l=>[l,text]));
  for(const [i,method] of [echo,prependLogs,appendSyncLines].entries()){
   const peer='SignalFixture'+i, own=optimistic();
   const buf=getBuf(connId,peer);
   buf.push(own);
   const deliver=(id,ciphertext)=> i===0 ? method(peer,id,ciphertext) : method(connId,peer,[line(id,ciphertext)]);
   await deliver(5001,sibling);
   const both=buf.length===2&&!own.id&&buf.some(row=>row.id===5001&&row._dmHistoryWire===sibling);
   await deliver(5002,local);
   findings[i]=both&&buf.length===2&&own.id===5002&&await hasReaction(own);
   await deliver(5003,local);
   findings['dedup'+i]=buf.length===2&&own.id===5002;
  }
  const chunkPeer='SignalChunkFixture', first=optimistic(), other={ts,from,text:'unrelated draft',kind:'privmsg',own:true};
  getBuf(connId,chunkPeer).push(first,other);
  window._sentMsgs=[
   {t:Date.now(),conn:connId,target:chunkPeer,text:continuation},
   {t:Date.now(),conn:connId,target:chunkPeer,text:local,row:first},
  ];
  await echo(chunkPeer,5004,continuation);
  findings.chunk= !first.id&&!other.id&&getBuf(connId,chunkPeer).length===2;
  await echo(chunkPeer,5005,local);
  findings.tracked=first.id===5005&&await hasReaction(first);
  const plainPeer='PlainSignalFixture', signal=optimistic();
  getBuf(connId,plainPeer).push(signal);
  await echo(plainPeer,5006,text);
  findings.plain=!signal.id&&getBuf(connId,plainPeer).some(row=>row.id===5006&&!row.encrypted);
  return findings;
 }finally{
  e2eReadDmHistory=read;
  E2E.keyReady=wasReady;
  network.reactions=hadReactions;
  window._sentMsgs=oldSent;
 }
})()`);
ok('live sibling Signal echo matches only its exact wire',signalEcho[0]&&signalEcho.dedup0);
// Reactions: opening one message's menu, then tapping a message BELOW it, must open the
// second menu. Removing the first menu on focus used to shift the tapped row up before its
// click arrived, so the tap landed elsewhere (phones showed only "sometimes" a menu).
const reactNet=await ev(`(()=>{const n=networks.find(n=>n.config.id==='preview');const had=n.reactions;n.reactions=true;
 setActive('preview','#lounge');const base=Math.floor(Date.now()/1000);
 for(let i=1;i<=4;i++){handleEvent({type:'irc_message',conn_id:'preview',from:'Tapper',target:'#lounge',text:'tap row '+i,ts:base+i,kind:'Privmsg',msg_id:990000+i,replayed:false});
  handleEvent({type:'reaction_anchor',conn_id:'preview',target:'#lounge',msg_id:990000+i,reference:'TapRef000000'+i});}
 return had;})()`);
await sleep(300);
const clickRow=async(text,touch)=>{const p=await ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes(${JSON.stringify(text)}));
 if(!r)return null;r.scrollIntoView({block:'center'});const b=(r.querySelector('.msg-text')||r).getBoundingClientRect();return {x:b.left+Math.min(40,b.width/2),y:b.top+b.height/2};})()`);
 if(!p)return;await sleep(100);
 if(touch){await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p]});await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});}
 else{await send('Input.dispatchMouseEvent',{type:'mousePressed',...p,button:'left',clickCount:1});await send('Input.dispatchMouseEvent',{type:'mouseReleased',...p,button:'left',clickCount:1});}
 await sleep(250);};
const menuOn=()=>ev(`(()=>{const r=openMessageActions?.menu?.isConnected&&document.querySelector('.message-actions')&&openMessageActions.row;return r?(r.textContent.match(/tap row (\\d)/)||[])[1]||'other':null;})()`);
const menuChoices=()=>ev(`[...document.querySelectorAll('.message-actions .reaction-choice')].map(b=>b.dataset.emoji)`);
// Opening the menu like Discord: right-click / the hover ⋯ button (mouse), hold (touch).
const mouseAt=async(p,button,clickCount=1)=>{await send('Input.dispatchMouseEvent',{type:'mouseMoved',...p});
 await send('Input.dispatchMouseEvent',{type:'mousePressed',...p,button,clickCount});await send('Input.dispatchMouseEvent',{type:'mouseReleased',...p,button,clickCount});};
const rightClickRow=async text=>{const p=await rowPoint(text);await mouseAt(p,'right');await sleep(250);};
const rowPoint=text=>ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes(${JSON.stringify(text)}));
 r.scrollIntoView({block:'center'});const b=(r.querySelector('.msg-text')||r).getBoundingClientRect();return {x:b.left+Math.min(40,b.width/2),y:b.top+b.height/2};})()`);
await clickRow('tap row 1',false);
ok('a plain click on a message opens nothing',await menuOn()===null);
await rightClickRow('tap row 1');
ok('right-clicking a message opens its menu with Like and Heart',await menuOn()==='1'&&(await menuChoices()).includes('👍')&&(await menuChoices()).includes('❤️'));
const pop=await ev(`(()=>{const m=document.querySelector('.message-actions'),p=m.querySelector('.ma-panel').getBoundingClientRect();
 return {layout:m.dataset.layout,inView:p.left>=0&&p.top>=0&&p.right<=innerWidth&&p.bottom<=innerHeight,backdrop:!!m.querySelector('.ma-backdrop'),
  quick:m.querySelectorAll('.ma-quick .reaction-choice').length,more:!!m.querySelector('.ma-quick .reaction-more'),
  items:[...m.querySelectorAll('.ma-item .ma-label')].map(s=>s.textContent).join(','),highlight:openMessageActions.row.classList.contains('actions-open')};})()`);
if(pop.layout!=='popover'||!pop.inView) console.log('POPOVER', JSON.stringify(pop));
ok('with a mouse the menu is a panel beside the message: 5 quick reactions, the emoji button, then the actions',
 pop.layout==='popover'&&pop.inView&&!pop.backdrop&&pop.quick===5&&pop.more&&pop.items==='Reply,Mention,Private Message,Copy Text,Copy Nick'&&pop.highlight);
await rightClickRow('tap row 3');
ok('right-clicking a message below an open menu opens that message\'s menu',await menuOn()==='3');
{const p=await rowPoint('tap row 2');await mouseAt({x:p.x-25,y:p.y},'right');await sleep(250);}
ok('right-clicking a message above an open menu opens that message\'s menu',await menuOn()==='2');
// (the panel opens at the pointer, so click the message just left of it)
{const p=await rowPoint('tap row 2');await mouseAt({x:p.x-25,y:p.y},'left');await sleep(250);}
ok('a click on the message closes its open menu',await menuOn()===null);
// Headless Chromium has no mouse (hover:none) and CDP cannot emulate one: apply the page's own
// (hover:hover) and (pointer:fine) rule unconditionally, as a real desktop browser would.
const hoverRule=await ev(`(()=>{for(const ss of document.styleSheets){let rules;try{rules=[...ss.cssRules];}catch{continue;}
 for(const r of rules)if(r.media&&/hover: hover/.test(r.conditionText)&&/pointer: fine/.test(r.conditionText)&&[...r.cssRules].some(x=>x.selectorText?.includes('.message-more'))){
  const st=document.createElement('style');st.id='test-hover';st.textContent=[...r.cssRules].map(x=>x.cssText).join('\\n');document.head.append(st);return true;}}return false;})()`);
ok('the ⋯ button is shown by a (hover:hover) and (pointer:fine) rule only',hoverRule);
const morePoint=await ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 4'));
 r.scrollIntoView({block:'center'});const b=r.getBoundingClientRect();return {x:b.left+b.width/2,y:b.top+b.height/2};})()`);
await send('Input.dispatchMouseEvent',{type:'mouseMoved',...morePoint});await sleep(150);
const more=await ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 4'));
 const b=r.querySelector(':scope > .message-more');const box=b?.getBoundingClientRect();
 return {visible:!!box&&box.width>0&&getComputedStyle(b).display!=='none',x:box?box.left+box.width/2:0,y:box?box.top+box.height/2:0,label:b?.getAttribute('aria-label'),text:b?.textContent};})()`);
if(!more.visible) console.log('MORE', JSON.stringify(more), await ev(`[matchMedia('(hover:hover)').matches,matchMedia('(pointer:fine)').matches,innerWidth,document.querySelector('.msg-row:hover')?.textContent?.slice(0,30)]`));
ok('hovering a message shows its ⋯ button (glyph from CSS, so copies never include it)',more.visible&&more.label==='Message actions'&&more.text==='');
await mouseAt({x:more.x,y:more.y},'left');await sleep(250);
ok('the ⋯ button opens the menu',await menuOn()==='4');
const more2=await ev(`(()=>{const b=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 4')).querySelector(':scope > .message-more').getBoundingClientRect();return {x:b.left+b.width/2,y:b.top+b.height/2};})()`);
await mouseAt(more2,'left');await sleep(250);
ok('the ⋯ button closes it again',await menuOn()===null);
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:1,y:1});
await ev(`document.getElementById('test-hover')?.remove();1`);
const moreTouch=await ev(`(()=>{const b=document.querySelector('#chat-area .msg-row > .message-more');return getComputedStyle(b).display;})()`);
ok('the ⋯ button is hidden on devices without a mouse',moreTouch==='none');
// The menu floats over the chat: opening it never moves a message (at the bottom or anywhere).
await ev(`closeChatMessageActions();(()=>{const c=document.getElementById('chat-area');c.dataset.testStyle=c.getAttribute('style')||'';c.style.flex='none';c.style.height='150px';c.scrollTop=c.scrollHeight;})();1`);
await sleep(200);
const pinnedMenu=await ev(`(()=>{const c=document.getElementById('chat-area');const r=[...c.querySelectorAll('.msg-row')].find(r=>r.textContent.includes('tap row 3'));
 const top=c.scrollTop,h=c.scrollHeight,rt=r.getBoundingClientRect().top;
 toggleChatMessageActions(r,false);const p=document.querySelector('.message-actions .ma-panel')?.getBoundingClientRect();
 return {moved:c.scrollTop!==top||c.scrollHeight!==h||r.getBoundingClientRect().top!==rt,visible:!!p&&p.top>=0&&p.bottom<=innerHeight};})()`);
ok('opening the menu does not move the chat, and the menu is in view',!pinnedMenu.moved&&pinnedMenu.visible);
await ev(`closeChatMessageActions();(()=>{const c=document.getElementById('chat-area');c.setAttribute('style',c.dataset.testStyle);delete c.dataset.testStyle;})();1`);
// Long encrypted messages: the splitter's pieces fit, carry the continuation marker, and
// join back to the exact original; the chat shows consecutive pieces as one row.
const splitCheck=await ev(`(()=>{
 const strip=p=>p.replace(/\\u2063(\\x01)?$/,'$1');
 const joinAction=ps=>'\\x01ACTION '+ps.map(p=>strip(p).slice(8,-1)).join('')+'\\x01';
 const enc=new TextEncoder(); let ok=true, cases=0;
 const words=['a','link','https://example.com/'+'x/y'.repeat(60),'émoji😀','  ','word','longword'.repeat(30)];
 let seed=7; const rnd=n=>(seed=(seed*1103515245+12345)%2147483648)%n;
 for(let t=0;t<200;t++){
  const text=Array.from({length:5+rnd(60)},()=>words[rnd(words.length)]).join(rnd(3)?' ':'');
  for(const max of [40,111,200]){
   const ps=_e2eSplit(text,max); cases++;
   if(ps.length>1&&(ps.some(p=>enc.encode(p).length>max)||ps.slice(0,-1).some(p=>!p.endsWith('\\u2063'))||ps.at(-1).endsWith('\\u2063')||ps.map(strip).join('')!==text)) ok=false;
   const act='\\x01ACTION '+text+'\\x01', ap=_e2eSplit(act,max);
   if(ap.length>1&&(ap.some(p=>!p.startsWith('\\x01ACTION ')||!p.endsWith('\\x01')||enc.encode(p).length>max)||joinAction(ap)!==act)) ok=false;
  }
 }
 return {ok,cases,short:_e2eSplit('short',100).length===1&&_e2eSplit('short',100)[0]==='short'};
})()`);
ok('long encrypted messages split into fitting, marked pieces that join back exactly',splitCheck.ok&&splitCheck.short);
// DSE-4-1: rows join only as pieces of one authenticated v3 message (e2ePieceOf parses the
// real wire; its own tests are scripts/test-e2e-dse-A.mjs). Here fixture rows carry a test
// wire "__v3:<id>:<i>:<n>" that a wrapper around e2ePieceOf understands.
const V3_STUB=`(()=>{
 if(!window.__v3Stub){const real=e2ePieceOf;window.e2ePieceOf=function(w){const m=/^__v3:([^:]+):(\\d+):(\\d+)$/.exec(String(w));
  return m?{id:m[1],i:+m[2],n:+m[3]}:real(w);};window.__v3Stub=true;}
 window.__v3m=(m,id,i,n)=>Object.assign(m,{_pskHistoryWire:'__v3:'+id+':'+i+':'+n,_pskHistoryState:'ready'});
})()`;
await ev(V3_STUB);
const contCheck=await ev(`(async()=>{
 const cid='preview',t='#lounge',buf=getBuf(cid,t),base=Date.now()/1000|0,M='\\u2063';
 const L='https://example.com/'+'abc/'.repeat(40)+'end';
 const mk=(text,o={})=>({id:0,ts:base+1,from:'Signaler',text,kind:'privmsg',encrypted:true,...o});
 const parts=[mk('look '+L.slice(0,60)+M,{id:880001}),mk(L.slice(60,120)+M,{id:880002}),mk(L.slice(120)+' done',{id:880003})];
 parts.forEach((m,i)=>__v3m(m,'cc1',i,3));
 setActive(cid,t);
 const rowsWith=s=>[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes(s));
 for(const m of parts){buf.push(m);appendMsgRow(m,cid,t);}
 const live=rowsWith('look https://example.com/');
 const liveOk=live.length===1&&[...live[0].querySelectorAll('a')].some(a=>a.getAttribute('href')===L||a.textContent===L)&&live[0].textContent.includes(' done');
 renderChat();
 const again=rowsWith('look https://example.com/');
 const renderOk=again.length===1&&again[0].dataset.msgId==='880001'&&!rowsWith(L.slice(60,80)).some(r=>r!==again[0]);
 // not joined: plaintext pieces, another sender, a gap of minutes, no marker
 const other=[mk('plain one'+M,{encrypted:false,id:880011}),mk('plain two',{encrypted:false,id:880012}),
  mk('alice one'+M,{id:880013}),mk('bob two',{id:880014,from:'Bob'}),
  mk('late one'+M,{id:880015}),mk('late two',{id:880016,ts:base+400}),mk('nomark one',{id:880017}),mk('nomark two',{id:880018}),
  // an older sender's (v2) pieces: only the invisible marker links them, which a server can forge
  mk('legacy one'+M,{id:880019}),mk('legacy two',{id:880020}),
  // one piece of a v3 message whose other piece never arrives
  __v3m(mk('lonely piece'+M,{id:880021}),'lone',0,2)];
 for(const m of other){buf.push(m);appendMsgRow(m,cid,t);}
 const sep=['plain one','plain two','alice one','bob two','late one','late two','nomark one','nomark two','legacy one','legacy two'].every(s=>rowsWith(s).length===1&&
  !rowsWith(s)[0].textContent.includes(s==='plain one'?'plain two':s==='alice one'?'bob two':s==='late one'?'late two':s==='nomark one'?'nomark two':s==='legacy one'?'legacy two':'@@'));
 const lone=rowsWith('lonely piece')[0]?.textContent.includes('part 1 of 2')===true;
 buf.splice(buf.indexOf(parts[0]),parts.length+other.length);
 renderChat();
 return {liveOk,renderOk,sep,lone};
})()`);
ok('a long encrypted message arriving in pieces shows as one row with one working link',contCheck.liveOk);
ok('a full re-render keeps the pieces as one row (reactions attach to the first piece)',contCheck.renderOk);
ok('plaintext, other senders, late pieces, unmarked lines and older senders\' marker-only pieces are never joined',contCheck.sep);
ok('a piece of a longer encrypted message shown on its own says which part it is (DSE-4-1: a withheld piece is visible)',contCheck.lone);
// A status line (a high-latency notice, a join…) arriving between the pieces of one long
// encrypted message must not split it: one row, with the status line below it.
const contGap=await ev(`(async()=>{
 const cid='preview',t='#lounge',buf=getBuf(cid,t),base=Math.floor(Date.now()/1000),M='\\u2063';
 setActive(cid,t);
 const mk=(text,extra={})=>({id:0,ts:base,from:'Alice',kind:'privmsg',encrypted:true,text,...extra});
 const L='https://example.org/'+'gap'.repeat(30);
 const items=[mk('gapcheck '+L.slice(0,50)+M,{id:881001}),{id:881002,ts:base,from:'*',kind:'system',text:'High latency on Peer (832 ms).'},
   mk(L.slice(50)+M,{id:881003,ts:base+1}),{id:881004,ts:base+1,from:'bob',kind:'join',text:'bob joined'},mk(' gap done',{id:881005,ts:base+1})];
 [items[0],items[2],items[4]].forEach((m,i)=>__v3m(m,'gap1',i,3));
 for(const m of items){buf.push(m);appendMsgRow(m,cid,t);}
 const rowsWith=s=>[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes(s));
 const live=rowsWith('gapcheck');
 const liveOk=live.length===1&&live[0].textContent.includes(' gap done')&&[...live[0].querySelectorAll('a')].some(a=>a.getAttribute('href')===L||a.textContent===L)&&rowsWith('High latency on Peer (832').length===1;
 renderChat();
 const again=rowsWith('gapcheck');
 const order=[...document.querySelectorAll('#chat-area .msg-row')].map(r=>r.textContent.includes('gapcheck')?'msg':r.textContent.includes('High latency on Peer (832')?'lag':'');
 const renderOk=again.length===1&&again[0].textContent.includes(' gap done')&&order.indexOf('msg')<order.indexOf('lag')&&order.includes('lag');
 // R3-C: the other person's line between two pieces (a reply typed while the pieces were
 // still arriving, their CryptIRC's automatic notice) no longer splits it: one row, their line
 // right below it — live and after a reload (history re-render). Before R3-C: separate pieces.
 const items2=[mk('replycheck one '+M,{id:881011}),{id:881012,ts:base,from:'carol',kind:'privmsg',text:'carol talks'},
   {id:881014,ts:base,from:'carol',kind:'notice',text:'carol auto notice'},mk('replycheck two',{id:881013})];
 __v3m(items2[0],'gap2',0,2); __v3m(items2[3],'gap2',1,2);
 for(const m of items2){buf.push(m);appendMsgRow(m,cid,t);}
 const seq=()=>[...document.querySelectorAll('#chat-area .msg-row')].map(r=>r.textContent.includes('replycheck')?'msg':
   r.textContent.includes('carol talks')?'reply':r.textContent.includes('carol auto notice')?'notice':'').filter(Boolean);
 const replyLive=rowsWith('replycheck').length===1&&rowsWith('replycheck')[0].textContent.includes('replycheck two')&&seq().join()==='msg,reply,notice';
 renderChat();
 const replyRender=rowsWith('replycheck').length===1&&rowsWith('replycheck')[0].textContent.includes('replycheck two')&&seq().join()==='msg,reply,notice';
 // Still separate pieces: a line from the SAME sender between them, another person's piece of
 // their own split message, more lines between two pieces than the limit.
 const items3=[mk('samecheck one'+M,{id:881021}),mk('alice says more',{id:881022,encrypted:false}),mk('samecheck two',{id:881023})];
 __v3m(items3[0],'gap3',0,2); __v3m(items3[2],'gap3',1,2);
 const items4=[mk('piececheck one'+M,{id:881031}),mk('carol piece'+M,{id:881032,from:'carol'}),mk('piececheck two',{id:881033})];
 __v3m(items4[0],'gap4',0,2); __v3m(items4[1],'gap4c',0,2); __v3m(items4[2],'gap4',1,2);
 const items5=[mk('manycheck one'+M,{id:881041}),...[1,2,3,4,5].map(n=>({id:881041+n,ts:base,from:'carol',kind:'privmsg',text:'carol line '+n})),mk('manycheck two',{id:881049})];
 __v3m(items5[0],'gap5',0,2); __v3m(items5.at(-1),'gap5',1,2);
 for(const m of [...items3,...items4,...items5]){buf.push(m);appendMsgRow(m,cid,t);}
 const apart=()=>['samecheck','piececheck','manycheck'].every(s=>rowsWith(s).length===2);
 const apartLive=apart();
 renderChat();
 const apartRender=apart();
 // The printout follows the screen: the joined message, then the reply.
 const origPrint=window.print; window.print=()=>{};
 _printTranscript(cid,t,buf);
 const printed=document.getElementById('print-transcript')?.textContent||'';
 const printOk=printed.includes('replycheck one replycheck two')&&printed.indexOf('replycheck')<printed.indexOf('carol talks');
 await new Promise(r=>setTimeout(r,150)); window.print=origPrint;
 window.dispatchEvent(new Event('afterprint'));
 for(const m of [...items,...items2,...items3,...items4,...items5]){const i=buf.indexOf(m);if(i>=0)buf.splice(i,1);}
 renderChat();
 return {liveOk,renderOk,replyLive,replyRender,apartLive,apartRender,printOk,order:order.filter(Boolean)};
})()`);
if(!contGap.liveOk||!contGap.renderOk||!contGap.replyLive||!contGap.replyRender||!contGap.printOk) console.log('CONT-GAP', JSON.stringify(contGap));
ok('a status line between the pieces of a long encrypted message does not split it (live and re-rendered)',contGap.liveOk&&contGap.renderOk);
ok('R3-C: the other person\'s reply or notice between two pieces does not split the message (one row, their lines below it), live',contGap.replyLive);
ok('R3-C: … and after a reload (history re-render), and in the printout',contGap.replyRender&&contGap.printOk);
ok('a line from the same sender, another person\'s piece, or too many lines between two pieces still keep them apart',contGap.apartLive&&contGap.apartRender);
// Copy button in the message menu, and Print conversation in the ⋮ menu.
const copyPrint=await ev(`(async()=>{
 const cid='preview',t='#lounge',buf=getBuf(cid,t),base=Date.now()/1000|0,M='\\u2063';
 setActive(cid,t);
 const add=m=>{buf.push(m);appendMsgRow(m,cid,t);return m;};
 const a=add({id:770001,ts:base,from:'Copier',kind:'privmsg',text:'\\x02bold\\x02 and \\x0304,12red\\x03 text'});
 const p1=add(__v3m({id:770002,ts:base+1,from:'Copier',kind:'privmsg',encrypted:true,text:'long https://example.com/'+'x'.repeat(40)+M},'cp1',0,2));
 const p2=add(__v3m({id:770003,ts:base+1,from:'Copier',kind:'privmsg',encrypted:true,text:'y'.repeat(30)+' tail'},'cp1',1,2));
 const act=add({id:770004,ts:base+2,from:'Copier',kind:'action',text:'waves'});
 const evil=add({id:770005,ts:base+3,from:'Mallory',kind:'privmsg',text:'<img src=x onerror="window.pwned=1"> hi'});
 const rowOf=s=>[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes(s)).at(-1);
 const copied=[]; const orig=navigator.clipboard?.writeText;
 Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async v=>{copied.push(v);}}});
 const open=async s=>{closeChatMessageActions();toggleChatMessageActions(rowOf(s),false);await new Promise(r=>setTimeout(r,50));
   return [...document.querySelectorAll('.message-actions button')].map(b=>b.getAttribute('aria-label')||b.textContent.trim());};
 const labels=await open('and red text');
 const copyLast=labels.join('|')==='Like|Heart|Haha|Dislike|Middle finger|More emoji|Reply|Mention|Private Message|Copy message|Copy Nick';
 document.querySelector('.message-actions .message-copy').click(); await new Promise(r=>setTimeout(r,100));
 await open('long https://example.com/');
 document.querySelector('.message-actions .message-copy').click(); await new Promise(r=>setTimeout(r,100));
 const copyOk=copied[0]==='bold and red text'&&copied[1]==='long https://example.com/'+'x'.repeat(40)+'y'.repeat(30)+' tail';
 // Print: the ⋮ menu offers it for channels; older history is loaded first; the transcript is text.
 showTopicMenu(); const chanItem=[...document.querySelectorAll('#topic-menu .topic-menu-item')].some(b=>b.textContent==='🖨 Print conversation'); closeTopicMenu();
 const older={id:769999,ts:base-86400,from:'Ancient',kind:'privmsg',text:'from yesterday'};
 const origLoad=loadOlderMessages, origPrint=window.print; let loads=0, printed=null;
 loadOlderMessages=()=>{loads++; if(loads===1) buf.unshift(older);};
 window.print=()=>{const el=document.getElementById('print-transcript');printed={text:el?.innerText||el?.textContent,imgs:el?el.querySelectorAll('img').length:-1,
   cls:document.body.classList.contains('printing-transcript')};};
 await printConversation(cid,t); await new Promise(r=>setTimeout(r,200));
 loadOlderMessages=origLoad; window.print=origPrint;
 const tx=printed?.text||'';
 const printOk=!!printed&&printed.cls&&loads===2&&tx.includes('from yesterday')&&tx.includes('<Copier> bold and red text')&&
   tx.includes('long https://example.com/'+'x'.repeat(40)+'y'.repeat(30)+' tail')&&tx.includes('* Copier waves')&&
   tx.includes('<img src=x onerror="window.pwned=1"> hi')&&printed.imgs===0&&!window.pwned&&tx.includes('decrypted messages');
 window.dispatchEvent(new Event('afterprint'));
 const cleaned=!document.getElementById('print-transcript')&&!document.body.classList.contains('printing-transcript');
 // PMs offer it too
 setActive(cid,'Copier'); showTopicMenu(); const pmItem=[...document.querySelectorAll('#topic-menu .topic-menu-item')].some(b=>b.textContent==='🖨 Print conversation'); closeTopicMenu();
 setActive(cid,t);
 for(const m of [older,a,p1,p2,act,evil]){const i=buf.indexOf(m);if(i>=0)buf.splice(i,1);}
 if(orig) Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:orig}});
 closeChatMessageActions(); renderChat();
 return {labels,copyLast,copyOk,copied,chanItem,pmItem,printOk,loads,cleaned,tx:tx.slice(0,400)};
})()`);
if(!copyPrint.copyOk||!copyPrint.printOk||!copyPrint.copyLast) console.log('COPY-PRINT', JSON.stringify(copyPrint));
ok('the desktop menu, like Discord: quick reactions, the emoji button, then Reply, Mention, Private Message, Copy Text, Copy Nick',copyPrint.copyLast);
ok('Copy puts the plain message text on the clipboard (formatting removed, long encrypted pieces joined)',copyPrint.copyOk);
ok('the ⋮ menu offers Print conversation in channels and private chats',copyPrint.chanItem&&copyPrint.pmItem);
ok('Print loads older history first and prints a text-only transcript (joined pieces, actions, no markup)',copyPrint.printOk);
ok('the print-only transcript is removed after printing',copyPrint.cleaned);
// Who reacted: a Reactions item in the menu opens a sheet with a tab per emoji and the people.
const reactors=await ev(`(async()=>{
 const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 const key=reactionKey('preview','#lounge','TapRef0000002',false);
 const counts=new Map([['👍',new Map([['','me'],['bob','Bob'],['m','<img src=x onerror="window.pwned2=1">']])],['❤️',new Map([['alice','alice']])]]);
 const entries=new Map();for(const [e,names] of counts) for(const [a,n] of names) updateReactionActors(entries,e,a,n,false);
 chatReactions.set(key,{connId:'preview',encrypted:false,entries,ownOrder:{}});refreshReactionRows('preview');
 const row=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 2'));
 closeChatMessageActions();toggleChatMessageActions(row,false);await sleep(50);
 const item=document.querySelector('.message-actions .message-reactions-view');
 const summary=item?.querySelector('.ma-summary')?.textContent;
 item?.click();await sleep(50);
 const v=document.getElementById('reactions-view');
 const tabs=()=>[...v.querySelectorAll('.rv-tabs [role=tab]')].map(b=>b.textContent+(b.getAttribute('aria-selected')==='true'?'*':''));
 const people=()=>[...v.querySelectorAll('.rv-person')].map(p=>p.lastChild.textContent);
 const first={tabs:tabs(),people:people(),menu:!!document.querySelector('.message-actions')};
 v.querySelector('.rv-tabs [data-emoji="❤️"]').click();
 const second={tabs:tabs(),people:people()};
 entries.get('❤️')?.delete?.('alice'); updateReactionActors(entries,'❤️','alice','alice',true); refreshReactionRows('preview');
 const live={tabs:tabs(),people:people()};
 chatReactions.delete(key);refreshReactionRows('preview');
 const closed=!document.getElementById('reactions-view');
 return {summary,first,second,live,closed,imgs:document.querySelectorAll('.rv-person img').length,pwned:!!window.pwned2};
})()`);
if(reactors.first.people.join('|')!=='You|<img src=x onerror="window.pwned2=1">|Bob') console.log('REACTORS', JSON.stringify(reactors));
ok('the menu has a Reactions item with a summary; it opens a sheet with a tab per emoji and who reacted ("You" first)',
 reactors.summary==='👍 3  ❤️ 1'&&!reactors.first.menu&&reactors.first.tabs.join(',')==='👍 3*,❤️ 1'&&reactors.first.people.join('|')==='You|<img src=x onerror="window.pwned2=1">|Bob');
ok('choosing another emoji tab shows its people',reactors.second.tabs.join(',')==='👍 3,❤️ 1*'&&reactors.second.people.join('|')==='alice');
ok('the reactions sheet updates live and closes when no reactions are left',reactors.live.tabs.join(',')==='👍 3*'&&reactors.closed);
ok('nicks in the reactions sheet are text, never markup',reactors.imgs===0&&!reactors.pwned);
// Every emoji everywhere: reactions are readable IRC lines, no server module or capability decides.
const middle=await ev(`(()=>{
 const id='mf-test', net={config:{id},reactions:true};
 networks.push(net);
 const allowed=['👎','🖕','👍','🦄','👨‍👩‍👧‍👦'].every(e=>reactionAllows(id,e))&&!reactionAllows(id,'👍👍')&&!reactionAllows(id,'ok');
 const key=reactionKey(id,'#x','Ref1',false);
 chatReactions.set(key,{connId:id,encrypted:false,entries:new Map([['🖕',new Map([['bob','bob']])],['👍',new Map([['carol','carol']])]]),ownOrder:{}});
 reactionSupport(id,true);
 const kept=!!chatReactions.get(key)?.entries.has('🖕')&&!!chatReactions.get(key)?.entries.has('👍');
 reactionSupport(id,false);
 const cleared=!chatReactions.has(key)&&net.reactions===false;
 networks.splice(networks.indexOf(net),1);
 return {allowed,kept,cleared,label:CHAT_MESSAGE_REACTIONS.get('🖕'),last:CHAT_REACTION_EMOJI.at(-1),idx:CHAT_REACTION_EMOJI.indexOf('👎')};
})()`);
if(!middle.allowed||!middle.kept||!middle.cleared) console.log('MIDDLE', JSON.stringify(middle));
ok('every emoji the picker offers is allowed on every network, still exactly one emoji',middle.allowed);
ok('reaction chips stay while the network is connected and are cleared when it disconnects',middle.kept&&middle.cleared);
ok('🖕 is a message-menu choice appended after the existing encrypted reaction indices',
 middle.label==='Middle finger'&&middle.last==='🖕'&&middle.idx===8);
// Text references (older messages without an IRC msgid): every CryptIRC client must derive
// exactly the same value, so the hash is pinned here.
const textRef=await ev(`(()=>{const m={kind:'privmsg',from:'Lechero',text:"they'll have some bs like 1 x sata",id:1};
 const a=textReactionRef('preview',m),b=textReactionRef('preview',{...m,from:'lechero'}),c=textReactionRef('preview',{...m,text:m.text+'!'}),
 d=textReactionRef('preview',{...m,kind:'action'}),e=textReactionRef('preview',{...m,encrypted:true});
 return {a,same:a===b,diff:a!==c&&a!==d,enc:e===null,shape:/^CRt[A-Za-z0-9]{19}$/.test(a)};})()`);
console.log('text reference vector', textRef.a);
ok('a text reference is msgid-shaped, nick-case-insensitive, text- and kind-specific, never for encrypted',textRef.shape&&textRef.same&&textRef.diff&&textRef.enc);
ok('the text reference hash is stable across versions',textRef.a==='CRt6gCr22ISY6DRmgRDdgG');
// Double-click (mouse) opens the message menu at the pointer; double-tap (touch) gives a 👍 —
// only ever adding it; holding a finger half a second opens the menu; a quick tap or a scroll
// does not.
await ev(`(()=>{closeChatMessageActions();window._likes=[];window._realReact=reactToMessage;
 reactToMessage=(row,emoji)=>window._likes.push([(row.textContent.match(/tap row (\\d)/)||[])[1],emoji]);return 1;})()`);
const likes=()=>ev(`window._likes.map(l=>l.join(':')).join(',')`);
let p1=await rowPoint('tap row 1');
await mouseAt(p1,'left',1);await mouseAt(p1,'left',2);await sleep(250);
const dbl=await ev(`({sel:getSelection().toString(),layout:document.querySelector('.message-actions')?.dataset.layout,
 dt:!!document.querySelector('.message-actions .double-tap-setting'),
 near:(()=>{const p=document.querySelector('.message-actions .ma-panel')?.getBoundingClientRect();return p?Math.round(Math.min(Math.abs(p.left-${p1.x}),Math.abs(p.right-${p1.x}))):-1;})()})`);
ok('double-clicking a message opens its menu by the pointer (no like, no word left selected)',
 await menuOn()==='1'&&dbl.layout==='popover'&&dbl.near>=0&&dbl.near<=40&&await likes()===''&&dbl.sel==='');
ok('the desktop menu leaves out the touch-only double-tap setting',dbl.dt===false);
const p3=await rowPoint('tap row 3');
await mouseAt(p3,'left',1);await mouseAt(p3,'left',2);await sleep(250);
ok('double-clicking another message moves the menu to it',await menuOn()==='3'&&await likes()==='');
await ev(`closeChatMessageActions();1`);
await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:1});await sleep(100);
const touchTap=async(p,hold=0,move=0)=>{await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p]});
 if(move){await sleep(60);await send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:[{x:p.x,y:p.y-move}]});}
 if(hold)await sleep(hold);await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});};
const p2=await rowPoint('tap row 2');
await touchTap(p2);await sleep(500);
ok('a quick tap on a message opens nothing',await menuOn()===null&&await likes()==='');
await touchTap(p2);await sleep(80);await touchTap(p2);await sleep(300);
ok('double-tapping a message likes it',await likes()==='2:👍'&&await menuOn()===null);
const p4=await rowPoint('tap row 4');
await touchTap(p4,250);await sleep(400);
ok('a short press (a quarter second) opens nothing',await menuOn()===null);
await touchTap(p4,650);await sleep(250);
ok('holding a message for half a second opens its menu',await menuOn()==='4');
const after=await ev(`({len:document.querySelectorAll('.message-actions').length})`);
ok('releasing the hold does not press a menu button or close the menu',after.len===1&&await menuOn()==='4'&&await likes()==='2:👍');
await ev(`closeChatMessageActions();1`);
await touchTap(p4,650);
// Chromium synthesizes a click where the finger lifted after a long press: it must neither
// press a menu button nor close the menu that just opened (the guard eats exactly that click).
const guard=await ev(`({open:!!document.querySelector('.message-actions'),eaten:messageHold===null&&messageHoldRelease===null})`);
ok('the click a browser sends after the hold neither presses a button nor closes the menu',guard.open&&await likes()==='2:👍');
await ev(`(()=>{const b=document.querySelector('.message-actions .reaction-choice[data-emoji="❤️"]'),r=b.getBoundingClientRect();
 b.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true,detail:1,clientX:r.left+r.width/2,clientY:r.top+r.height/2}));return 1;})()`);
ok('a quick tap on a menu button right after the hold still works',await likes()==='2:👍,4:❤️');
// A buzz when the hold opens the menu: Android's Vibration API, or on iPhone (none) a hidden
// switch toggled through its label, whose click no "click outside" handler may see.
await ev(`(()=>{closeChatMessageActions();window._buzz=[];window._docClicks=0;
 window._docClick=()=>window._docClicks++;document.addEventListener('click',window._docClick,true);
 Object.defineProperty(navigator,'vibrate',{configurable:true,value:ms=>{window._buzz.push(ms);return true;}});return 1;})()`);
await touchTap(p4,650);await sleep(250);
const buzzA=await ev(`({buzz:window._buzz.join(','),open:((openMessageActions?.menu?.isConnected?openMessageActions.row:null)?.textContent.match(/tap row (\\d)/)||[])[1]})`);
await ev(`(()=>{closeChatMessageActions();Object.defineProperty(navigator,'vibrate',{configurable:true,value:undefined});
 window._labels=[];window._realLabelClick=HTMLLabelElement.prototype.click;
 HTMLLabelElement.prototype.click=function(){const i=this.querySelector('input');window._labels.push([this.id,i?.type,i?.hasAttribute('switch'),this.isConnected].join(':'));
  const r=window._realLabelClick.call(this);window._labels.push('toggled:'+i.checked);return r;};window._docClicks=0;return 1;})()`);
await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p4]});await sleep(650);
const whileHeld=await ev(`({labels:window._labels.length,open:!!openMessageActions})`);
await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});await sleep(250);
const buzzI=await ev(`({labels:window._labels.join(','),docClicks:window._docClicks,left:!!document.getElementById('cryptirc-hold-haptic'),
 open:((openMessageActions?.menu?.isConnected?openMessageActions.row:null)?.textContent.match(/tap row (\\d)/)||[])[1],likes:window._likes.length})`);
await touchTap(p2);await sleep(500);
const buzzTap=await ev(`({buzz:window._buzz.length,labels:window._labels.length})`);
await ev(`(()=>{closeChatMessageActions();HTMLLabelElement.prototype.click=window._realLabelClick;delete navigator.vibrate;
 document.removeEventListener('click',window._docClick,true);return 1;})()`);
if(buzzI.labels.split(',').length!==2||buzzI.docClicks) console.log('HAPTIC', JSON.stringify({buzzA,buzzI,buzzTap}));
ok('holding a message buzzes the phone (Android vibration)',buzzA.buzz==='25'&&buzzA.open==='4');
ok('on iPhone nothing ticks while the finger is still down (Safari only allows it in response to a touch)',whileHeld.labels===0&&whileHeld.open);
ok('on iPhone lifting the finger after the hold toggles a hidden switch once for a haptic tick, unseen by click handlers, menu stays open',
 buzzI.labels==='cryptirc-hold-haptic:checkbox:true:true,toggled:true'&&buzzI.docClicks===0&&!buzzI.left&&buzzI.open==='4'&&buzzI.likes===2);
ok('a quick tap does not buzz',buzzTap.buzz===1&&buzzTap.labels===2);
await ev(`window._likes.pop();1`);
await touchTap(p4,650);await sleep(600);
await touchTap(p4);await sleep(450);
ok('a tap on the message closes its open menu',await menuOn()===null);
await touchTap(p2,650,40);await sleep(250);
ok('a finger that moves (scrolling) never opens the menu',await menuOn()===null);
// With the menu open as a sheet, a tap on the dimmed chat closes it (reacting to nothing),
// then holding another message opens that one.
await ev(`closeChatMessageActions();1`);
await touchTap(await rowPoint('tap row 1'),650);await sleep(300);
const firstOpen=await menuOn(), likesBefore=await likes();
const sheetLayout=await ev(`document.querySelector('.message-actions')?.dataset.layout`);
await touchTap({x:20,y:20});await sleep(400);
const closedByDim=await menuOn();
await touchTap(await rowPoint('tap row 3'),650);await sleep(400);
const next=await menuOn();
if(firstOpen!=='1'||closedByDim!==null||next!=='3') console.log('HOLD-SWITCH', JSON.stringify({firstOpen,sheetLayout,closedByDim,next}));
ok('a hold opens a sheet; a tap on the dimmed chat closes it; holding another message then opens that one',
 firstOpen==='1'&&sheetLayout==='sheet'&&closedByDim===null&&next==='3'&&await likes()===likesBefore);
await ev(`closeChatMessageActions();1`);
// The same hold at phone width (mobile viewport), as phones lay the chat out.
await ev(`closeChatMessageActions();window._pd=[];document.addEventListener('pointerdown',e=>window._pd.push(e.pointerType+':'+e.target.className),{capture:true});1`);
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
const mp=await ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 3'));r.scrollIntoView({block:'nearest'});
 const b=r.querySelector('.msg-body').getBoundingClientRect();return {x:b.left+10,y:b.top+b.height/2};})()`);
await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[mp]});await sleep(650);await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});await sleep(300);
const mobileHold=await ev(`({menu:((openMessageActions?.menu?.isConnected?openMessageActions.row:null)?.textContent.match(/tap row (\\d)/)||[])[1]||null,
 big:[...document.querySelectorAll('.message-actions button')].filter(b=>b.getBoundingClientRect().height>=44).length,pd:window._pd.slice(-3),
 at:(()=>{const e=document.elementFromPoint(${mp.x},${mp.y});return e&&(e.className+'|'+e.tagName);})()})`);
if(mobileHold.menu!=='3') console.log('MOBILE-HOLD', JSON.stringify(mobileHold), JSON.stringify(mp));
ok('holding a message at phone width opens its menu with 44px buttons',mobileHold.menu==='3'&&mobileHold.big>=3);
await ev(`closeChatMessageActions();1`);
await send('Emulation.clearDeviceMetricsOverride');
await send('Emulation.setTouchEmulationEnabled',{enabled:false});
const sel=await ev(`(()=>({touchCss:[...document.styleSheets].some(ss=>{try{return [...ss.cssRules].some(c=>{const t=String(c.cssText);
 return t.includes('pointer: coarse')&&t.includes('#chat-area .msg-row[tabindex]')&&/user-select: none/.test(t);});}catch{return false;}})}))()`);
ok('phones get no text-selection or iOS callout on messages during a hold (CSS present)',sel.touchCss);
await ev(`reactToMessage=window._realReact;chatReactions.delete(reactionKey('preview','#lounge','TapRef0000003',false));refreshReactionRows('preview');getSelection().removeAllRanges();1`);
// The message bar: a tap on its border (outside the shorter text box) focuses the box, so
// Android shows the keyboard; its buttons keep their own taps.
await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:1});await sleep(100);
await ev(`document.getElementById('msg-input').disabled=false;document.activeElement?.blur();1`);
const bar=await ev(`(()=>{const w=document.getElementById('input-wrap').getBoundingClientRect(),i=document.getElementById('msg-input').getBoundingClientRect(),
 s=document.getElementById('send-btn').getBoundingClientRect();
 return {top:{x:i.left+20,y:w.top+1.5},bottom:{x:i.left+20,y:w.bottom-1.5},send:{x:s.left+s.width/2,y:s.top+s.height/2},gap:i.top-w.top};})()`);
await touchTap(bar.top);await sleep(200);
const barTop=await ev(`document.activeElement?.id`);
await ev(`document.activeElement?.blur();1`);
await touchTap(bar.bottom);await sleep(200);
const barBottom=await ev(`document.activeElement?.id`);
await ev(`document.activeElement?.blur();window._sendTaps=0;document.getElementById('send-btn').addEventListener('click',()=>window._sendTaps++,{once:true});1`);
await touchTap(bar.send);await sleep(200);
const sendTap=await ev(`({taps:window._sendTaps,active:document.activeElement?.id})`);
if(barTop!=='msg-input'||barBottom!=='msg-input') console.log('BAR', JSON.stringify({bar,barTop,barBottom,sendTap}));
ok('a tap on the message bar\'s top or bottom edge puts the caret in the box (Android keyboard)',barTop==='msg-input'&&barBottom==='msg-input');
ok('the send button still gets its own tap',sendTap.taps===1);
await send('Emulation.setTouchEmulationEnabled',{enabled:false});
await ev(`document.activeElement?.blur();1`);
await mouseAt(bar.top,'left');await sleep(150);
ok('a click on the bar around the box focuses the box (mouse)',await ev(`document.activeElement?.id`)==='msg-input');
await ev(`document.activeElement?.blur();1`);
// Reply from the menu (opened by keyboard-style activation) arms the reply.
const replyArm=await ev(`(()=>{closeChatMessageActions();cancelReply();getSelection().removeAllRanges();document.getElementById('msg-input').focus();
 const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 2'));
 r.querySelector('.msg-body').click();const b=document.querySelectorAll('.message-actions .ma-item');const first=b[0]?.textContent;b[0]?.click();
 const got=_replyTo?.text;cancelReply();return {first,got,n:b.length,release:messageHoldRelease,now:performance.now()};})()`);
if(replyArm.got!=='tap row 2') console.log('REPLY-ARM', JSON.stringify(replyArm));
ok('Reply in the message menu arms a reply to that message',replyArm.got==='tap row 2');
// Any emoji: the validator (same rule as the server module and the web server).
const emojiRule=await ev(`(()=>{const ok=['🦄','👍🏽','👨‍👩‍👧‍👦','🏳️‍🌈','🇺🇸','1️⃣','#️⃣','❤️','🏴󠁧󠁢󠁳󠁣󠁴󠁿','☺️','🫠','©️'];
 const bad=['👍👍','🇺🇸🇬🇧','🇺🇸👍','1️⃣2️⃣','','a','ok','👍 ',' 👍','1','#','\\u200D','\\uFE0F','🏽','x👍','👍;','👍\\r\\nQUIT','日本','€','→',null,7];
 return {okFail:ok.filter(e=>!reactionEmojiValid(e)),badPass:bad.filter(e=>reactionEmojiValid(e))};})()`);
ok('a reaction is exactly one emoji (sequences, flags, keycaps, skin tones; nothing else)',!emojiRule.okFail.length&&!emojiRule.badPass.length);
if(emojiRule.okFail.length||emojiRule.badPass.length) console.log('EMOJI-RULE', JSON.stringify(emojiRule));
// The picker: ➕ only where the chat can carry any emoji; search, choose, Frequently Used, tones.
await ev(`(()=>{localStorage.removeItem('cryptirc_reaction_recent');localStorage.removeItem('cryptirc_reaction_tone');localStorage.removeItem('cryptirc_double_tap_emoji');
 window._likes=[];window._realReact2=reactToMessage;reactToMessage=(row,emoji)=>window._likes.push([(row.textContent.match(/tap row (\\d)/)||[])[1],emoji]);
 closeChatMessageActions();return 1;})()`);
const openOn=async n=>{await ev(`(()=>{closeChatMessageActions();const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row ${n}'));
 r.querySelector('.msg-body').click();return 1;})()`);await sleep(80);};
// No IRC server decides which emoji a chat carries any more (reactions are readable lines):
// the emoji button always opens the full list.
await openOn(1);
const hasMore=await ev(`document.querySelector('.message-actions .ma-quick .reaction-more')?.getAttribute('aria-label')==='More emoji'&&!!document.querySelector('.message-actions .reaction-more svg')`);
ok('the emoji button (last in the quick row) opens the full emoji list',hasMore);
await ev(`document.querySelector('.message-actions .reaction-more').click();1`);
for(let i=0;i<50&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
const pick=await ev(`(()=>{const p=document.getElementById('reaction-picker');return {open:!!p,menu:!!document.querySelector('.message-actions'),
 sections:p.querySelectorAll('section').length,buttons:p.querySelectorAll('.rp-emoji').length,first:p.querySelector('h3')?.textContent,
 invalid:window.CRYPTIRC_EMOJI_DATA.emoji.filter(([e,,,t])=>!reactionEmojiValid(e)||(t&&!['\\u{1F3FB}','\\u{1F3FF}'].every(x=>reactionEmojiValid(emojiWithTone(e,x))))).map(x=>x[0]).slice(0,5),
 total:window.CRYPTIRC_EMOJI_DATA.emoji.length,label:reactionLabel('🦄'),focused:document.activeElement?.className};})()`);
if(pick.invalid.length) console.log('PICK', JSON.stringify(pick));
ok('➕ opens the emoji picker: Frequently Used plus 9 categories, every emoji valid',pick.open&&!pick.menu&&pick.sections===10&&pick.first==='Frequently Used'&&pick.buttons>1800&&pick.total>1800&&!pick.invalid.length);
ok('emoji have names once the picker data is loaded',pick.label==='unicorn');
await ev(`(()=>{const s=document.querySelector('#reaction-picker .rp-search');s.value='unicorn';s.dispatchEvent(new Event('input'));return 1;})()`);
const found=await ev(`[...document.querySelectorAll('#reaction-picker .rp-emoji')].map(b=>b.dataset.e).join(' ')`);
await ev(`document.querySelector('#reaction-picker .rp-emoji[data-e="🦄"]').click();1`);
const chose=await ev(`({likes:window._likes.map(l=>l.join(':')).join(','),open:!!document.getElementById('reaction-picker'),recent:recentReactions()[0]})`);
ok('searching finds an emoji by name and choosing it reacts with it',found==='🦄'&&chose.likes==='1:🦄'&&!chose.open);
ok('a chosen emoji goes to the front of Frequently Used',chose.recent==='🦄');
await openOn(2);
await ev(`document.querySelector('.message-actions .reaction-more').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
await ev(`document.querySelector('#reaction-picker .rp-tone').click();document.querySelector('#reaction-picker .rp-tones [data-tone="3"]').click();1`);
const toned=await ev(`(()=>{const s=document.querySelector('#reaction-picker .rp-search');s.value='thumbs up';s.dispatchEvent(new Event('input'));
 return [...document.querySelectorAll('#reaction-picker .rp-emoji')].map(b=>b.dataset.e)[0];})()`);
ok('the skin tone applies to emoji that take one',toned==='👍🏽');
await ev(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));1`);
ok('Escape closes the picker without reacting',await ev(`!document.getElementById('reaction-picker')`)&&await ev(`window._likes.length`)===1);
// Android Back (history) closes the picker instead of leaving the app.
await openOn(2);
await ev(`document.querySelector('.message-actions .reaction-more').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
const urlBefore=await ev(`location.href`);
await ev(`history.back();1`);await sleep(400);
ok('Android Back closes the picker and stays in the app',await ev(`!document.getElementById('reaction-picker')`)&&await ev(`location.href`)===urlBefore);
// Chips for any emoji, with their names; at most 20 different emoji on one message.
const chips=await ev(`(()=>{const key=reactionKey('preview','#lounge','TapRef0000004',false);
 const entries=new Map();for(const e of ['🦄','🍕','🚀']) updateReactionActors(entries,e,'bob','Bob',false);
 chatReactions.set(key,{connId:'preview',encrypted:false,entries,ownOrder:{}});refreshReactionRows('preview');
 const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 4'));
 const labels=[...r.querySelectorAll('.reaction-count')].map(c=>c.getAttribute('aria-label'));
 const many=new Map();for(const e of ['😀','😃','😄','😁','😆','😅','🤣','😂','🙂','🙃','😉','😊','😇','🥰','😍','🤩','😘','😗','☺️','😚','😙','🥲']) updateReactionActors(many,e,'x','x',false);
 refreshReactionRows('preview');
 const shown=r.querySelectorAll('.reaction-count').length;
 // (Drawn: the first 20; the message's state keeps the rest, which show when one of those goes — codex-rx34.)
 chatReactions.set(key,{connId:'preview',encrypted:false,entries:many,ownOrder:{}});refreshReactionRows('preview');
 const drawn=r.querySelectorAll('.reaction-count').length;
 chatReactions.delete(key);refreshReactionRows('preview');
 return {labels,kinds:drawn,kept:many.size,shown};})()`);
ok('any emoji shows as a chip with its name',chips.labels.join('|')==='unicorn, 1: Bob|pizza, 1: Bob|rocket, 1: Bob');
ok('at most 20 different emoji shown on one message (the rest kept: codex-rx34)',chips.kinds===20&&chips.kept===22);
ok('any emoji stays shown on plain messages (no server capability hides it)',chips.shown===3);
// "Double-tap 👍 · Edit" (touch screens): choose the double-tap reaction; double-tap then gives it.
await ev(`window._realTouchCanDoubleTap=touchCanDoubleTap;touchCanDoubleTap=()=>true;1`);
const dtGive=n=>ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row ${n}'));const b=r.getBoundingClientRect();likeChatMessage(r,{x:b.left+40,y:b.top+b.height/2});return 1;})()`);
await openOn(3);
const dtLine=await ev(`document.querySelector('.message-actions .double-tap-setting')?.textContent+'|'+document.querySelector('.message-actions .double-tap-setting')?.getAttribute('aria-label')`);
await ev(`document.querySelector('.message-actions .double-tap-setting').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
const dtOpen=await ev(`({title:document.querySelector('#reaction-picker .rp-title')?.textContent,
 on:document.querySelector('#reaction-picker .rp-mode [aria-checked=true]')?.dataset.mode})`);
await ev(`document.querySelector('#reaction-picker .rp-mode [data-mode=doubletap]').click();1`);
const dtTitle=await ev(`document.querySelector('#reaction-picker .rp-title')?.textContent`);
await ev(`document.querySelector('#reaction-picker .rp-emoji[data-e="🍕"]').click();1`);
const dtSaved=await ev(`({e:localStorage.getItem('cryptirc_double_tap_emoji'),ts:+localStorage.getItem('cryptirc_double_tap_emoji_ts')>0,likes:window._likes.length})`);
const p3b=await rowPoint('tap row 3');
await dtGive(3);await sleep(100);
const dtLikes=await ev(`window._likes.map(l=>l.join(':')).join(',')`);
await openOn(3);
const dtLine2=await ev(`document.querySelector('.message-actions .double-tap-setting')?.textContent+'|'+document.querySelector('.message-actions .double-tap-setting')?.getAttribute('aria-label')`);
ok('the menu says what double-tap gives; Edit opens the picker on React once, switchable to Set double-tap',
 dtLine==='Double-tap a message to 👍Edit|Double-tap gives 👍. Change it'&&dtOpen.title==='Add a reaction'&&dtOpen.on==='react'&&dtTitle==='Choose your double-tap emoji');
ok('choosing a double-tap reaction saves it (synced to the account) without reacting',dtSaved.e==='🍕'&&dtSaved.ts&&dtSaved.likes===1);
ok('double-tap then gives the chosen reaction',dtLikes==='1:🦄,3:🍕'&&dtLine2==='Double-tap a message to 🍕Edit|Double-tap gives 🍕. Change it');
await dtGive(3);await sleep(100);
ok('double-tap gives the chosen emoji on every network (no server capability)',await ev(`window._likes.map(l=>l.join(':')).join(',')`)==='1:🦄,3:🍕,3:🍕');
// "React once | Set double-tap" in the picker: one emoji list for both.
await openOn(4);
await ev(`document.querySelector('.message-actions .double-tap-setting').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
ok('Edit opens on React once',await ev(`document.querySelector('#reaction-picker .rp-mode [aria-checked=true]')?.dataset.mode==='react'&&document.querySelector('#reaction-picker .rp-title').textContent==='Add a reaction'`));
await ev(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));1`);
await openOn(4);
await ev(`document.querySelector('.message-actions .double-tap-setting').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
const sw1=await ev(`(()=>{const p=document.getElementById('reaction-picker');const b=[...p.querySelectorAll('.rp-mode [role=radio]')];
 const before=b.map(x=>x.textContent+':'+x.getAttribute('aria-checked')).join(',');
 b.find(x=>x.dataset.mode==='react').click();
 return {before,after:b.map(x=>x.getAttribute('aria-checked')).join(','),title:p.querySelector('.rp-title').textContent,label:p.getAttribute('aria-label')};})()`);
await ev(`(()=>{const s=document.querySelector('#reaction-picker .rp-search');s.value='taco';s.dispatchEvent(new Event('input'));
 document.querySelector('#reaction-picker .rp-emoji[data-e="🌮"]').click();return 1;})()`);
const sw1r=await ev(`({likes:window._likes.map(l=>l.join(':')).join(','),dt:doubleTapEmoji(),open:!!document.getElementById('reaction-picker')})`);
ok('Edit opens the picker on React once (the default), with the switch',sw1.before==='React once:true,Set double-tap:false'&&sw1.after==='true,false'&&sw1.title==='Add a reaction'&&sw1.label==='Choose a reaction');
ok('React once reacts with the emoji and keeps the double-tap reaction',sw1r.likes==='1:🦄,3:🍕,3:🍕,4:🌮'&&sw1r.dt==='🍕'&&!sw1r.open);
await openOn(4);
await ev(`document.querySelector('.message-actions .reaction-more').click();1`);
for(let i=0;i<30&&!(await ev(`!!document.querySelector('#reaction-picker .rp-emoji')`));i++) await sleep(100);
const sw2=await ev(`(()=>{const p=document.getElementById('reaction-picker');const b=[...p.querySelectorAll('.rp-mode [role=radio]')];
 const before=b.map(x=>x.getAttribute('aria-checked')).join(',');b.find(x=>x.dataset.mode==='doubletap').click();
 const title=p.querySelector('.rp-title').textContent;p.querySelector('.rp-emoji[data-e="🔥"]').click();
 return {before,title,likes:window._likes.length,dt:doubleTapEmoji(),open:!!document.getElementById('reaction-picker')};})()`);
ok('➕ More emoji opens on React once and can set the double-tap instead, without reacting',sw2.before==='true,false'&&sw2.title==='Choose your double-tap emoji'&&sw2.likes===4&&sw2.dt==='🔥'&&!sw2.open);
await ev(`(()=>{closeChatMessageActions();reactToMessage=window._realReact2;localStorage.removeItem('cryptirc_double_tap_emoji');localStorage.removeItem('cryptirc_double_tap_emoji_ts');
 localStorage.removeItem('cryptirc_reaction_recent');localStorage.removeItem('cryptirc_reaction_tone');getSelection().removeAllRanges();return 1;})()`);
await ev(`touchCanDoubleTap=window._realTouchCanDoubleTap;1`);
// Keyboard (Enter) still opens the menu.
await ev(`(()=>{const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes('tap row 1'));r.focus();
 r.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));return 1;})()`);await sleep(150);
ok('Enter on a focused message opens its menu',await menuOn()==='1');
await ev(`getSelection().removeAllRanges();1`);
await ev(`closeChatMessageActions();networks.find(n=>n.config.id==='preview').reactions=${JSON.stringify(reactNet)};1`);
ok('paged Signal history matches only its exact wire',signalEcho[1]&&signalEcho.dedup1);
ok('synced Signal tail matches only its exact wire',signalEcho[2]&&signalEcho.dedup2);
ok('only the first tracked Signal chunk stamps its exact row',signalEcho.chunk&&signalEcho.tracked);
ok('a plaintext echo cannot claim an optimistic Signal row',signalEcho.plain);
await ev(`(()=>{
 const cid='preview', target='FixtureHeld', key=_e2eDmKey(target,cid);
 const input=document.getElementById('msg-input'), state=E2E.state;
 const original={view:active,input:input.value,user:currentUser,state,ready:E2E.keyReady,
   known:E2E._krReceived,resync:E2E._resyncPending,refresh:_e2eRefreshAccountState,read:_e2eRequestSession,decode:_e2eDecodeState,
   queue:_queueChatParts,translate:translateOutgoing,repair:new Map(E2E._sessionSyncRepair)};
 const sent=[], translations=[];
 Object.assign(E2E,{keyReady:true,_krReceived:true,_resyncPending:false,state:{dm:{},ch:{},trust:{}}});
 _e2eRequestSession=async(slot,floor,...rest)=>slot==='__state__' ? {blob:'fixture-held-settings'} :
   slot===key&&floor ? {blob:'',floor_blob:''} : original.read(slot,floor,...rest);
 _e2eDecodeState=async blob=>blob==='fixture-held-settings' ? {dm:{[key]:{on:0,n:2,closedEpoch:2}},trust:{}} : original.decode(blob);
 _e2eRefreshAccountState=async()=>{ E2E.state.dm[key]={on:0,n:2,closedEpoch:2}; return true; };
 _queueChatParts=(c,t,parts)=>sent.push({c,t,parts});
 translateOutgoing=async value=>{ translations.push(value); return value; };
 setActive(cid,target);
 window.fixtureHeldDraft={cid,target,key,input,sent,translations,original};
})()`);
const heldDraft=await ev(`(async()=>{
 const {cid,target,key,input,sent,translations,original}=fixtureHeldDraft;
 const draft='First Signal draft', edited='Corrected Signal draft with another word';
 input.value=draft;
 const hold=(await handleInput(input.value))==='keep'&&E2E._sessionSyncRepair.has(key)&&!sent.length;
 // Device lock discards the repair map. Unlock reloads the authenticated off state.
 E2E._sessionSyncRepair.clear();
 E2E.keyReady=false;
 const locked=(await handleInput(input.value))==='keep'&&input.value===draft&&!sent.length;
 E2E.keyReady=true;
 input.value=edited;
 const unlocked=e2eTargetState(target,{conn_id:cid}).mode==='none'&&
   (await handleInput(input.value))==='keep'&&input.value===edited&&!sent.length;
 const privateEdit=_histLocal.has(edited)&&!translations.includes(edited);
 // FBL-6-5: the draft of an encrypted chat is stored sealed under the account's E2E key (never in
 // clear), so the fixture needs one; put back before this block returns.
 const hadSealKey=E2E.e2eEncKey;
 E2E.e2eEncKey=hadSealKey||await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const save=async()=>{
  await _saveReloadDraft(active,input.value);
  _reloadDraft=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft'));
  _heldSignalDraft=null;
  input.value='';
  _restoreReloadDraft(cid,target);
  for(let i=0;_reloadDraft&&i<20;i++) await new Promise(resolve=>setTimeout(resolve,10));
 };
 await save();
 const scope=!_signalHeldDraftFor('another-network',target)&&!_signalHeldDraftFor(cid,'AnotherTarget');
 const reloaded=input.value===edited&&!!_signalHeldDraftFor(cid,target)&&
   (await handleInput(input.value))==='keep'&&!sent.length;
 const slashEdits=['/me '+edited,'/say '+edited,'/msg '+target+' '+edited,
   '/notice '+target+' '+edited,'/q '+target+' '+edited,'/msg '+target+',AnotherTarget '+edited];
 let commandsHeld=true;
 for(const command of slashEdits){
  input.value=command;
  commandsHeld=await handleInput(command)==='keep'&&commandsHeld&&!sent.length;
 }
 input.value=edited;
 const originalHold=_heldSignalDraft;
 _heldSignalDraft={...originalHold,target:'erin|Work'};
 const aliasMatch=!!_signalHeldDraftFor(cid,'Erin|work');
 _releaseHeldSignalDraft(cid,'ERIN|WORK');
 const aliasRelease=!_heldSignalDraft;
 _heldSignalDraft=originalHold;
 setActive(cid,'#dev');
 const crossView=(await handleInput(input.value))==='keep'&&!sent.length;
 await _saveReloadDraft(active,input.value);
 const fromAnotherView=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft'));
 const originalDestination=fromAnotherView.g===target&&fromAnotherView.c===cid&&!!fromAnotherView.heldFor;
 setActive(cid,target);
 await _saveReloadDraft(active,input.value);
 const record=sessionStorage.getItem('cryptirc_reload_draft');
 _reloadDraft=JSON.parse(record);
 _heldSignalDraft=null;
 input.value='';
 currentUser='other-fixture-account';
 _restoreReloadDraft(cid,target);
 for(let i=0;_reloadDraft&&i<20;i++) await new Promise(resolve=>setTimeout(resolve,10));
 const differentAccount=!_reloadDraft&&!input.value&&!_signalHeldDraftFor(cid,target);
 currentUser=original.user;
 sessionStorage.setItem('cryptirc_reload_draft',record);
 _reloadDraft=JSON.parse(record);
 _restoreReloadDraft(cid,target);
 for(let i=0;_reloadDraft&&i<20;i++) await new Promise(resolve=>setTimeout(resolve,10));
 const sealedDraft=!/Corrected Signal draft/.test(record)&&typeof JSON.parse(record).s==='string';
 E2E.e2eEncKey=hadSealKey;
 input.focus();input.select();
 return {hold,locked,unlocked,privateEdit,reloaded,scope,differentAccount,commandsHeld,aliasMatch,aliasRelease,crossView,originalDestination,sealedDraft};
})()`);
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
const freshDraft=await ev(`(async()=>{
 const {cid,target,input,sent,original}=fixtureHeldDraft;
 try{
  if(input.value||_signalHeldDraftFor(cid,target)) return false;
  input.value='An ordinary new draft';
  return (await handleInput(input.value))!=='keep'&&sent.length===1&&
   sent[0].c===cid&&sent[0].t===target&&!sent[0].parts[0].encrypted;
 }finally{
  currentUser=original.user;
  Object.assign(E2E,{state:original.state,keyReady:original.ready,_krReceived:original.known,
    _resyncPending:original.resync,_sessionSyncRepair:original.repair});
  _e2eRefreshAccountState=original.refresh;
  _e2eRequestSession=original.read;
  _e2eDecodeState=original.decode;
  _queueChatParts=original.queue;
  translateOutgoing=original.translate;
  _heldSignalDraft=null;
  _reloadDraft=null;
  sessionStorage.removeItem('cryptirc_reload_draft');
  setActive(original.view.conn_id,original.view.target);
  input.value=original.input;
  delete window.fixtureHeldDraft;
 }
})()`);
ok('a Signal draft held after a sibling disables it stays held after lock, unlock and edits',heldDraft.hold&&heldDraft.locked&&heldDraft.unlocked);
ok('an edited held Signal draft stays out of synced input history and translation',heldDraft.privateEdit);
ok('an update reload restores the hold only to the same account, network and peer',heldDraft.reloaded&&heldDraft.scope&&heldDraft.differentAccount);
ok('the held draft is kept for the reload sealed, not in clear (FBL-6-5)',heldDraft.sealedDraft);
ok('editing a held DM into an action, chat command or multi-target message keeps the draft local',heldDraft.commandsHeld);
ok('case changes in IRC nicks with punctuation preserve and release the original hold',heldDraft.aliasMatch&&heldDraft.aliasRelease);
ok('switching views cannot send or save a held draft to another chat',heldDraft.crossView&&heldDraft.originalDestination);
ok('clearing the held composer deliberately lets an ordinary fresh draft send afterward',freshDraft);
const namedStatus=await ev(`(async()=>{
 const cid='preview',nick='status',alias=_dmTarget(nick),key=_e2eDmKey(nick,cid),text='Draft to the IRC user named status';
 const flags={keyReady:E2E.keyReady,_krReceived:E2E._krReceived,_resyncPending:E2E._resyncPending,
   state:E2E.state,_serverHints:E2E._serverHints,_sessionSyncRepair:E2E._sessionSyncRepair};
 const original={view:active,held:_heldSignalDraft,read:_e2eRequestSession,translate:translateOutgoing,queue:_queueChatParts};
 let translations=0,sends=0;
 try{
  Object.assign(E2E,{keyReady:true,_krReceived:true,_resyncPending:false,state:_e2eEmptyState(),
    _serverHints:{peers:[],channels:[]},_sessionSyncRepair:new Map()});
  E2E.state.dm[key]={on:0,n:2,closedEpoch:4};
  _e2eRequestSession=async(slot,floor)=>slot===key&&floor?{blob:'saved opaque fixture',floor_blob:''}:null;
  translateOutgoing=async raw=>{translations++;return raw;};_queueChatParts=()=>{sends++;};
  setActive(cid,'status');await handleInput('server window text');await handleInput('/query status');
  const resolved=active.target===alias&&e2eSignalOptOutKey(alias,cid)===key;
  const retained=await handleInput(text)==='keep'&&!!_signalHeldDraftFor(cid,alias)&&!_signalHeldDraftFor(cid,'status');
  _releaseHeldSignalDraft(cid,nick);
  return resolved&&retained&&!_heldSignalDraft&&!translations&&!sends&&_histLocal.has(text)&&!_histSyncOk.has(text);
 }finally{
  Object.assign(E2E,flags);_e2eRequestSession=original.read;translateOutgoing=original.translate;_queueChatParts=original.queue;
  _heldSignalDraft=original.held;setActive(original.view.conn_id,original.view.target);
 }
})()`);
ok('a held draft to the IRC user named status stays in its private query and out of translation and synced history',namedStatus);
const siblingOffDraft=await ev(`(async()=>{
 const cid='preview', activePeer='FixtureStillInstalled', emptyPeer='FixtureDraftOptOut';
 const activeKey=_e2eDmKey(activePeer,cid), emptyKey=_e2eDmKey(emptyPeer,cid);
 const input=document.getElementById('msg-input'), sent=[], translated=[];
 const flags={keyReady:E2E.keyReady,_krReceived:E2E._krReceived,_resyncPending:E2E._resyncPending,
   state:E2E.state,_sessionSyncRepair:E2E._sessionSyncRepair};
 const original={flags,view:active,value:input.value,refresh:_e2eRefreshAccountState,send:_queueChatParts,
   translate:translateOutgoing,read:_e2eRequestSession,decode:_e2eDecodeState,historyIdx};
 window.fixtureOffDraft={cid,emptyPeer,emptyKey,input,sent,translated,original};
 Object.assign(E2E,{keyReady:true,_krReceived:true,_resyncPending:false,state:_e2eEmptyState(),_sessionSyncRepair:new Map()});
 _e2eRequestSession=async(slot,floor,...rest)=>slot==='__state__' ? {blob:'fixture-off-settings'} :
   [emptyKey,activeKey].includes(slot)&&floor ? {blob:'',floor_blob:''} : original.read(slot,floor,...rest);
 _e2eDecodeState=async blob=>blob==='fixture-off-settings' ? {dm:{[activeKey]:{on:0,n:2},[emptyKey]:{on:0,n:2}},trust:{}} : original.decode(blob);
 _e2eRefreshAccountState=async()=>{E2E.state.dm[emptyKey]={on:0,n:2,closedEpoch:8};return true;};
 _queueChatParts=(c,t,parts)=>sent.push({c,t,parts});
 translateOutgoing=async raw=>{translated.push(raw);return raw;};
 const session={RK:'fixture root',CKs:'fixture send chain',startEph:'previous offer',epoch:7};
 E2E.dmSessions[activeKey]=session;
 E2E.state.dm[activeKey]={on:0,n:2,closedEpoch:8};
 setActive(cid,activePeer);
 const text='Draft for a disabled but still installed Signal session';
 input.value=text;
 const held=await handleInput(input.value)==='keep'&&_signalHeldDraftFor(cid,activePeer)&&
   E2E.dmSessions[activeKey]===session&&!E2E._sessionSyncRepair.has(activeKey)&&E2E.lastBlockReason.includes('/encrypt on '+activePeer);
 // A lock and subsequent reopen can remove that stale ratchet while the draft stays in the composer.
 E2E.keyReady=false;
 delete E2E.dmSessions[activeKey];
 const afterLock=await handleInput(input.value)==='keep'&&input.value===text&&sent.length===0;
 E2E.keyReady=true;
 const afterUnlock=e2eTargetState(activePeer,{conn_id:cid}).mode==='none'&&await handleInput(input.value)==='keep'&&sent.length===0;
 _heldSignalDraft=null;
 setActive(cid,emptyPeer);
 input.value='Draft held while checking the account opt-out';
 const noSession=await handleInput(input.value)==='keep'&&!!_signalHeldDraftFor(cid,emptyPeer)&&E2E._sessionSyncRepair.has(emptyKey);
 historyIdx=-1;
 input.focus();input.select();
 return {held:!!held,afterLock,afterUnlock,noSession};
})()`);
// The user clears the draft (Down Arrow no longer does: it leaves a draft alone).
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
const clearedOffDraft=await ev(`(async()=>{
 const {cid,emptyPeer,emptyKey,input,sent,translated}=fixtureOffDraft;
 const discarded=!input.value&&!_signalHeldDraftFor(cid,emptyPeer)&&!E2E._sessionSyncRepair.has(emptyKey);
 const text='Fresh cleartext after discarding the old draft';
 input.value=text;
 const sentFresh=await handleInput(text)!=='keep'&&sent.length===1&&sent[0].t===emptyPeer&&
   !sent[0].parts[0].encrypted&&translated.includes(text);
 // A real repair can also have an empty server revision and must survive a draft clear.
 E2E._sessionSyncRepair.set(emptyKey,'');
 const held='New draft while an independent repair is still required';
 input.value=held;
 const blocked=await handleInput(held)==='keep'&&_histLocal.has(held)&&!_histSyncOk.has(held)&&!translated.includes(held);
 input.focus();input.select();
 return {discarded,sentFresh,blocked};
})()`);
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Backspace',code:'Backspace',windowsVirtualKeyCode:8});
const keptRepair=await ev(`(async()=>{
 const {cid,emptyPeer,emptyKey,input,sent,translated,original}=fixtureOffDraft;
 try{
  if(input.value||_signalHeldDraftFor(cid,emptyPeer)||E2E._sessionSyncRepair.get(emptyKey)!=='') return false;
  const text='Fresh draft with an independent repair still blocking';
  input.value=text;
  return await handleInput(text)==='keep'&&sent.length===1&&!translated.includes(text)&&_histLocal.has(text)&&!_histSyncOk.has(text);
 }finally{
  Object.assign(E2E,original.flags);
  _e2eRefreshAccountState=original.refresh;
  _e2eRequestSession=original.read;
  _e2eDecodeState=original.decode;
  _queueChatParts=original.send;
  translateOutgoing=original.translate;
  _heldSignalDraft=null;
  historyIdx=original.historyIdx;
  setActive(original.view.conn_id,original.view.target);
  input.value=original.value;
  delete window.fixtureOffDraft;
 }
})()`);
ok('another device turning Signal off holds a draft while its previous ratchet is still installed',
 siblingOffDraft.held&&siblingOffDraft.afterLock&&siblingOffDraft.afterUnlock);
ok('clearing the draft clears the opt-out hold so a deliberately fresh draft can send',
 siblingOffDraft.noSession&&clearedOffDraft.discarded&&clearedOffDraft.sentFresh);
ok('clearing a draft preserves a genuine empty-revision repair and keeps new blocked drafts private',
 clearedOffDraft.blocked&&keptRepair);
await ev(`(()=>{
 const cid='preview', input=document.getElementById('msg-input'), sent=[];
 const flags={keyReady:E2E.keyReady,identityReady:E2E.identityReady,_krReceived:E2E._krReceived,
   _resyncPending:E2E._resyncPending,state:E2E.state,_sessionSyncRepair:E2E._sessionSyncRepair};
 const original={flags,view:active,value:input.value,parts:_queueChatParts,wire:_queueChatSend,encrypt:e2eEncryptOutgoing};
 Object.assign(E2E,{keyReady:true,identityReady:true,_krReceived:true,_resyncPending:false,state:_e2eEmptyState(),_sessionSyncRepair:new Map()});
 _queueChatParts=(c,t,parts,kind)=>sent.push({c,t,kind,encrypted:parts.every(p=>p.encrypted)});
 _queueChatSend=(p,row)=>sent.push({t:p.raw.split(' ')[1],encrypted:!!row.encrypted});
 const installed={RK:'fixture root',CKs:'fixture chain',startEph:'fixture old offer',epoch:7};
 const setOff=(nick,view,raw)=>{
  const key=_e2eDmKey(nick,cid);
  E2E.state.dm[key]={on:0,n:2,closedEpoch:8};
  E2E.dmSessions[key]=installed;
  _heldSignalDraft=null;
  historyIdx=-1;
  setActive(cid,view);
  input.value=raw;input.focus();
  E2E.lastBlockReason=null;
  return key;
 };
 window.fixtureSlashDraft={cid,input,sent,installed,setOff,original};
 // These composer checks type through blocked sends; the fix pop-up has its own checks at the end.
 original.showFix=window.e2eShowFix; window.e2eShowFix=()=>{};
 // An earlier blocked send left its fix pop-up open over the composer; close it.
 document.getElementById('e2e-fix-dialog')?.remove();
 fixtureSlashDraft.action='/me action retained for Signal';
 fixtureSlashDraft.a=setOff('FixtureSlashAction','FixtureSlashAction',fixtureSlashDraft.action);
})()`);
const pressDraftKey=async(key,code)=>{
 await send('Input.dispatchKeyEvent',{type:'keyDown',key,code:key,windowsVirtualKeyCode:code});
 await send('Input.dispatchKeyEvent',{type:'keyUp',key,code:key,windowsVirtualKeyCode:code});
};
const waitDraft=async expression=>{
 for(let n=0;n<35;n++){if(await ev(expression))return true;await sleep(50);}
 return false;
};
await pressDraftKey('Enter',13);
await waitDraft("E2E.lastBlockReason?.includes('/encrypt on FixtureSlashAction')");
const firstActionHeld=await ev(`(()=>{
 const {cid,input,sent,a,action}=fixtureSlashDraft;
 const held=input.value===action&&!!_signalHeldDraftFor(cid,'FixtureSlashAction')&&!sent.length;
 E2E.keyReady=false;delete E2E.dmSessions[a];E2E.keyReady=true;
 input.focus();input.select();
 return held;
})()`);
await pressDraftKey('Backspace',8);   // (the user clears it; Down Arrow leaves a draft alone)
const clearedAction=await ev(`!fixtureSlashDraft.input.value&&!_signalHeldDraftFor('preview','FixtureSlashAction')`);
await pressDraftKey('ArrowUp',38);
const recalledAction=await ev(`fixtureSlashDraft.input.value===fixtureSlashDraft.action&&!!_signalHeldDraftFor('preview','FixtureSlashAction')`);
await pressDraftKey('Enter',13);
await sleep(120);
const recalledActionSafe=await ev(`!fixtureSlashDraft.sent.length&&fixtureSlashDraft.input.value===fixtureSlashDraft.action`);
await ev(`(()=>{
 const {setOff}=fixtureSlashDraft;
 fixtureSlashDraft.msg='/msg FixtureSlashMessage text retained for Signal';
 fixtureSlashDraft.b=setOff('FixtureSlashMessage','#dev',fixtureSlashDraft.msg);
})()`);
const submitDraftButton=async()=>{
 const button=await ev(`(()=>{const r=document.getElementById('send-btn').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
 await send('Input.dispatchMouseEvent',{type:'mousePressed',...button,button:'left',clickCount:1});
 await send('Input.dispatchMouseEvent',{type:'mouseReleased',...button,button:'left',clickCount:1});
 await waitDraft('!_sendLock');
};
await submitDraftButton();
const firstMessageHeld=await ev(`(()=>{
 const {cid,input,sent,msg,b}=fixtureSlashDraft;
 const held=input.value===msg&&!!_signalHeldDraftFor(cid,'FixtureSlashMessage')&&!sent.some(e=>e.t==='FixtureSlashMessage');
 E2E.keyReady=false;delete E2E.dmSessions[b];E2E.keyReady=true;
 input.value='/msg #dev text retained for Signal';
 return held;
})()`);
await submitDraftButton();
const readdressedSafe=await ev(`!fixtureSlashDraft.sent.some(e=>e.t==='#dev')&&fixtureSlashDraft.input.value.startsWith('/msg #dev ')`);
await ev(`(()=>{
 const {b,msg,input,installed,original}=fixtureSlashDraft;
 E2E.state.dm[b]={on:1,n:3,closedEpoch:8};E2E.dmSessions[b]=installed;
 e2eEncryptOutgoing=async (...args)=>args[0]==='FixtureSlashMessage'?'[e2edm2]test-wire':original.encrypt(...args);
 input.value=msg;
})()`);
await submitDraftButton();
const encryptedAndReleased=await ev(`(()=>{
 const {cid,input,sent}=fixtureSlashDraft;
 const sentEncrypted=sent.some(e=>e.t==='FixtureSlashMessage'&&e.encrypted)&&!input.value&&!_signalHeldDraftFor(cid,'FixtureSlashMessage');
 setActive(cid,'#dev');input.value='ordinary fresh draft after encrypted slash command';input.focus();
 return sentEncrypted;
})()`);
await pressDraftKey('Enter',13);
await sleep(120);
const freshAfterSlash=await ev(`fixtureSlashDraft.sent.filter(e=>e.t==='#dev'&&!e.encrypted).length===1&&!fixtureSlashDraft.input.value`);
// Put the already-held action above the ordinary channel line just sent. Words from an encrypted
// chat are recalled only in that chat: in #dev, Up never shows the held action (the ordinary line
// comes first); in its own chat it comes back with its hold, and a send there keeps it private.
await ev(`inputHistory.push(fixtureSlashDraft.action);historyIdx=-1;fixtureSlashDraft.input.focus()`);
const devSeen=[];let ordinaryUnheld=false;
for(let n=0;n<3;n++){ await pressDraftKey('ArrowUp',38); devSeen.push(await ev(`fixtureSlashDraft.input.value`)); if(!n) ordinaryUnheld=await ev(`!_heldSignalDraft`); }
const ordinaryRecalled=devSeen[0]==='ordinary fresh draft after encrypted slash command'&&ordinaryUnheld&&!devSeen.includes(await ev(`fixtureSlashDraft.action`));
await ev(`historyIdx=-1;_histShown=null;_histDraft=null;fixtureSlashDraft.input.value='';setActive('preview','FixtureSlashAction');fixtureSlashDraft.input.focus()`);
await pressDraftKey('ArrowUp',38);
await submitDraftButton();
const recalledHoldStillPrivate=await ev(`fixtureSlashDraft.input.value===fixtureSlashDraft.action&&
  !!_signalHeldDraftFor('preview','FixtureSlashAction')&&fixtureSlashDraft.sent.filter(e=>e.t==='#dev').length===1`);
await ev(`historyIdx=-1;_histShown=null;_histDraft=null;fixtureSlashDraft.input.value='';_heldSignalDraft=null;setActive('preview','#dev');fixtureSlashDraft.input.focus()`);
// Every send (also a held one, from the button) leaves the sent lines, as Enter does: Up starts
// again from the newest line, so go up to the ordinary channel line.
for(let n=0;n<4&&!await ev(`fixtureSlashDraft.input.value==='ordinary fresh draft after encrypted slash command'`);n++) await pressDraftKey('ArrowUp',38);
await pressDraftKey('Enter',13);
await waitDraft("!fixtureSlashDraft.input.value");
const unrelatedHistorySent=await ev(`(()=>{
 const {input,sent,original,a,b}=fixtureSlashDraft;
 try{
  return sent.filter(e=>e.t==='#dev'&&!e.encrypted).length===2&&!input.value;
 }finally{
  _releaseHeldSignalDraft('preview','FixtureSlashAction');_releaseHeldSignalDraft('preview','FixtureSlashMessage');
  delete E2E.dmSessions[a];delete E2E.dmSessions[b];
  Object.assign(E2E,original.flags);
  _queueChatParts=original.parts;_queueChatSend=original.wire;e2eEncryptOutgoing=original.encrypt;
  setActive(original.view.conn_id,original.view.target);input.value=original.value;
  window.e2eShowFix=original.showFix;
  delete window.fixtureSlashDraft;
 }
})()`);
ok('a first blocked /me stays protected when it is cleared and recalled through the real composer',
 firstActionHeld&&clearedAction&&recalledAction&&recalledActionSafe);
ok('a first blocked /msg from another chat stays held and cannot be readdressed into that chat',firstMessageHeld&&readdressedSafe);
ok('a successful encrypted slash command releases its live hold and an ordinary fresh draft can send afterward',
 encryptedAndReleased&&freshAfterSlash);
ok('history navigation sends the unrelated channel line while the recalled Signal action stays private in its original chat',
 ordinaryRecalled&&recalledHoldStillPrivate&&unrelatedHistorySent);
// DSE-6-3: local-only (E2E) history is stored only sealed under the account's E2E key, so
// this fixture gives the page a fixed key before saving and again after the reload.
const fixtureSealKey=`E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']);E2E.keyReady=true;`;
const heldStorage=await ev(`(async()=>{
 const text='/me locally held history storage fixture', user=currentUser;
 const was={key:E2E.e2eEncKey,ready:E2E.keyReady};
 try{
 ${fixtureSealKey}
 inputHistory.push(text);
 _composerChatApproval(active,text,null).holdSignal('preview','StoredFixtureOne');
 currentUser='other-history-fixture';
 _composerChatApproval(active,text,null).holdSignal('preview','StoredFixtureTwo');
 currentUser=user;
 saveInputHistory();
 await _sealSave('hist');
 const sealed=await _sealRead('hist'), snapshot=sealed?.l||[];
 const metadata=snapshot.at(-1)?.signalHeld, index=snapshot.indexOf(text);
 const compact=index>=0&&snapshot.filter(x=>x===text).length===1&&Array.isArray(metadata)&&
   metadata.filter(row=>row[0]===index).length===2&&!JSON.stringify(metadata).includes(text)&&
   localStorage.getItem('cryptirc_input_history_signal_held')===null&&
   localStorage.getItem('cryptirc_input_history_local')===null&&
   !(localStorage.getItem('cryptirc_input_history')||'').includes(text)&&
   !(localStorage.getItem('cryptirc_sealed_hist')||'').includes('locally held');
 if(metadata){
  const bad={user:'untrusted-history-fixture',connId:'preview',target:'OutOfBounds'};
  metadata.push([-1,bad],[0.25,bad],[snapshot.length-1,bad],[snapshot.length,bad]);
  const blob=await _e2eGcmEnc(E2E.e2eEncKey,new TextEncoder().encode(JSON.stringify(sealed)),_sealAAD('hist',currentUser));
  localStorage.setItem('cryptirc_sealed_hist',bytesToBase64(blob));
 }
 return compact;
 }finally{ E2E.e2eEncKey=was.key; E2E.keyReady=was.ready; }
})()`);
await load(390,844,true);
await ev(`(async()=>{
 const was={key:E2E.e2eEncKey,ready:E2E.keyReady};
 try{ ${fixtureSealKey} await _sealRestoreAll(); }finally{ E2E.e2eEncKey=was.key; E2E.keyReady=was.ready; }
})()`);
// (A held line is recalled in the chat it is held for — words from an encrypted chat are recalled
// only there.)
const recallStoredFor=async(user,chat)=>{
 await ev(`currentUser=${JSON.stringify(user)};historyIdx=-1;_histShown=null;_histDraft=null;_heldSignalDraft=null;setActive('preview',${JSON.stringify(chat)});{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await pressDraftKey('ArrowUp',38);
 return ev(`_heldSignalDraft?.target||null`);
};
const firstScope=await recallStoredFor('demo','StoredFixtureOne');
const secondScope=await recallStoredFor('other-history-fixture','StoredFixtureTwo');
const invalidScope=await recallStoredFor('untrusted-history-fixture','OutOfBounds');
await ev(`(()=>{
 currentUser='demo';_releaseHeldSignalDraft('preview','StoredFixtureOne');
 currentUser='other-history-fixture';_releaseHeldSignalDraft('preview','StoredFixtureTwo');
 currentUser='demo';_heldSignalDraft=null;historyIdx=-1;document.getElementById('msg-input').value='';
})()`);
ok('held history persists as indexed metadata beside its original local-only line',heldStorage);
ok('reopening restores held history by account and ignores invalid snapshot indices',
 firstScope==='StoredFixtureOne'&&secondScope==='StoredFixtureTwo'&&invalidScope===null);
const pinnedLookup=await ev(`(async()=>{
 const cid='preview', target='FixturePinned', draft='draft for pinned Signal peer';
 const key=_e2eDmKey(target,cid), input=document.getElementById('msg-input');
 const original={view:active,input:input.value,user:currentUser,ready:E2E.keyReady,
   refresh:_e2eRefreshAccountState,send:wsend,wsReady:_wsReady,confirm:customConfirm,pin:E2E.trustStore[key],
   reason:E2E.lastBlockReason,boot:E2E._bootPhase,resync:E2E._resyncPending};
 const frames=[];
 let deliverLookup,prompts=0;
 try{
  E2E.keyReady=true;
  E2E._bootPhase='ready';
  E2E._resyncPending=false;
  E2E.trustStore[key]={fingerprint:'authenticated fixture pin',verified:true,keyChanged:false};
  _e2eRefreshAccountState=async()=>true;
  _wsReady=()=>true;
  customConfirm=async()=>{prompts++;return false;};
  wsend=frame=>{
   frames.push(frame);
   if(frame.type==='e2e_fetch_bundle'&&frame.username===target) deliverLookup(frame);
   return true;
  };
  const submit=async (change,reason='unconfirmed')=>{
   setActive(cid,target);
   input.value=draft;
   const lookup=new Promise(resolve=>{deliverLookup=resolve;});
   const submitted=doSend();
   const request=await Promise.race([lookup,new Promise((_,reject)=>setTimeout(()=>reject(new Error('Pinned DM lookup was not requested')),2000))]);
   change?.();
   await e2eHandleEvent({type:'e2e_bundle_missing',conn_id:cid,req:request.req,reason});
   await submitted;
   const result={reason:E2E.lastBlockReason,draft:input.value===draft,longWait:request.wait_for_peer===true,
     visible:document.getElementById('chat-area').textContent.includes('retry /encrypt on '+target)};
   await new Promise(resolve=>setTimeout(resolve,225)); // the composer releases its send lock after 200 ms
   return result;
  };
  const current=await submit();
  const offline=await submit(null,'peer-offline');
  const offlineNotice=getBuf(cid,target).some(row=>row.kind==='error'&&row.text===target+' is offline.');
  const switchedView=await submit(()=>setActive(cid,'#dev'));
  const elsewhere=await submit(()=>setActive(cid,'#dev'),'peer-offline');
  const noOfflineNotice=!getBuf(cid,'#dev').some(row=>row.text?.includes(target+' is offline.'));
  const switchedAccount=await submit(()=>{currentUser='demo-other';});
  const sentChat=frames.some(frame=>frame.type==='send'&&frame.raw?.includes(' '+target+' :'));
  return {current,offline,offlineNotice,switchedView,switchedAccount,elsewhere,noOfflineNotice,prompts,sentChat};
 }finally{
  currentUser=original.user;
  E2E.keyReady=original.ready;
  E2E._bootPhase=original.boot;
  E2E._resyncPending=original.resync;
  _e2eRefreshAccountState=original.refresh;
  wsend=original.send;
  _wsReady=original.wsReady;
  customConfirm=original.confirm;
  if(original.pin) E2E.trustStore[key]=original.pin;
  else delete E2E.trustStore[key];
  _e2ePlainConnections.delete(cid);
  E2E.lastBlockReason=original.reason;
  if(original.view) setActive(original.view.conn_id,original.view.target);
  input.value=original.input;
 }
})()`);
ok('pinned Signal lookup timeout keeps the draft and shows the IRC retry command',
 pinnedLookup.current.longWait&&pinnedLookup.current.draft&&pinnedLookup.current.visible&&
 pinnedLookup.current.reason?.includes('retry /encrypt on '));
ok('pinned Signal lookup timeout neither offers plaintext nor sends the draft',
 pinnedLookup.prompts===0&&!pinnedLookup.sentChat);
ok('an offline recipient is reported in the chat and the draft is kept',pinnedLookup.offlineNotice&&pinnedLookup.offline.draft);
ok('a pinned Signal timeout withholds the retry command after the view or account changes',
 [pinnedLookup.switchedView,pinnedLookup.switchedAccount].every(result=>!result.reason?.includes('retry /encrypt on ')));
ok('a late offline reply cannot display a private contact nickname in the new chat',
 pinnedLookup.noOfflineNotice&&!pinnedLookup.elsewhere.reason?.includes('FixturePinned'));
// R1-01, round 2 (owner's decision): an unanswered key lookup never releases plaintext. A
// contact not known to use CryptIRC (no pin, no session) is held with the "doesn't seem to use
// CryptIRC" line naming /encrypt off; a pinned contact keeps the retry line (pinnedLookup above).
const knownLookup=await ev(`(async()=>{
 const cid='preview', target='FixtureKnownPeer', draft='draft for a contact who uses encryption';
 const key=_e2eDmKey(target,cid), input=document.getElementById('msg-input');
 const original={view:active,input:input.value,user:currentUser,ready:E2E.keyReady,
   refresh:_e2eRefreshAccountState,send:wsend,wsReady:_wsReady,confirm:customConfirm,pin:E2E.trustStore[key],
   reason:E2E.lastBlockReason,boot:E2E._bootPhase,resync:E2E._resyncPending,policy:E2E.state?.dmPolicy};
 const frames=[];
 let deliverLookup,prompts=0;
 try{
  E2E.keyReady=true;
  E2E._bootPhase='ready';
  E2E._resyncPending=false;
  delete E2E.trustStore[key];
  _e2eRefreshAccountState=async()=>true;
  _wsReady=()=>true;
  customConfirm=async()=>{prompts++;return false;};
  wsend=frame=>{
   frames.push(frame);
   if(frame.type==='e2e_fetch_bundle'&&frame.username===target) deliverLookup(frame);
   return true;
  };
  setActive(cid,target);
  input.value=draft;
  const lookup=new Promise(resolve=>{deliverLookup=resolve;});
  const submitted=doSend();
  const request=await Promise.race([lookup,new Promise(resolve=>setTimeout(()=>resolve(null),2000))]);
  if(request) await e2eHandleEvent({type:'e2e_bundle_missing',conn_id:cid,req:request.req,reason:'unconfirmed-known'});
  await submitted;
  const held={asked:!!request,firstLookup:request?.wait_for_peer===false,draft:input.value===draft,reason:E2E.lastBlockReason,
    sentChat:frames.some(frame=>frame.type==='send'&&frame.raw?.includes(' '+target+' :'))};
  await new Promise(resolve=>setTimeout(resolve,225));
  // A late key reply after a plaintext release warns once; one with no release says nothing.
  const probeKey=_e2eChatProbeKey(cid,key);
  const before=getBuf(cid,target).length;
  const late={type:'e2e_bundle_late',conn_id:cid,nick:target,req:request?.req,plaintext_sent:true};
  const newer=e2ePrepareChatProbe(target,cid);
  await e2eHandleEvent(late);
  const silentLate=getBuf(cid,target).length===before;
  const keptNewer=_e2eChatProbeCurrent(newer)&&!!newer.finish;
  const cached=e2ePrepareChatProbe(target,cid)||newer;
  if(cached) await e2eHandleEvent({type:'e2e_bundle_missing',conn_id:cid,req:cached.req,reason:'unconfirmed'});
  await e2eHandleEvent({type:'e2e_bridge_peer_known',conn_id:cid,nick:target});
  const droppedCached=!!cached&&!_e2eChatProbeCurrent(cached);
  if(newer) _e2eDropChatProbe(newer);
  _e2eNoteUnansweredPlain(probeKey,request?.req);
  await e2eHandleEvent({...late,req:'0'.repeat(32)});
  const ignoredOther=getBuf(cid,target).length===before;
  await e2eHandleEvent({...late,plaintext_sent:false});
  const silentUnsent=getBuf(cid,target).length===before;
  _e2eNoteUnansweredPlain(probeKey,request?.req);
  await e2eHandleEvent(late);
  const warned=getBuf(cid,target).slice(before).filter(row=>String(row.text||'').includes('went unencrypted')).length;
  await e2eHandleEvent(late);
  const warnedOnce=getBuf(cid,target).slice(before).filter(row=>String(row.text||'').includes('went unencrypted')).length===1;
  const cleared=!_e2eUnansweredPlain.has(probeKey)&&!_e2eUnansweredPlain.has(request?.req);
  return {held,prompts,silentLate,keptNewer,droppedCached,ignoredOther,silentUnsent,warned,warnedOnce,cleared};
 }finally{
  currentUser=original.user;
  E2E.keyReady=original.ready;
  E2E._bootPhase=original.boot;
  E2E._resyncPending=original.resync;
  _e2eRefreshAccountState=original.refresh;
  wsend=original.send;
  _wsReady=original.wsReady;
  customConfirm=original.confirm;
  if(original.pin) E2E.trustStore[key]=original.pin;
  else delete E2E.trustStore[key];
  _e2ePlainConnections.delete(cid);
  E2E.lastBlockReason=original.reason;
  if(original.view) setActive(original.view.conn_id,original.view.target);
  input.value=original.input;
 }
})()`);
// R2FX-A (L-3): "unconfirmed-known" means the server saw their CryptIRC answer: held up, not
// "doesn't seem to use CryptIRC".
ok('R1-01: an unanswered key lookup holds the draft with a clear line (/encrypt off), never plaintext',
 knownLookup.held.asked&&knownLookup.held.firstLookup&&knownLookup.held.draft&&!knownLookup.held.sentChat&&knownLookup.prompts===0&&
 knownLookup.held.reason?.includes("FixtureKnownPeer's encryption keys didn't arrive in time")&&knownLookup.held.reason?.includes('/encrypt off FixtureKnownPeer'),knownLookup);
if(!knownLookup.held.reason?.includes("didn't arrive in time"))console.error('KNOWN-LOOKUP',JSON.stringify(knownLookup));
ok('R1-01: keys that arrive after a plaintext release warn once, and only then',
 knownLookup.silentLate&&knownLookup.warned===1&&knownLookup.warnedOnce&&knownLookup.cleared,knownLookup);
ok('R1-01: a delayed result does not cancel a newer key lookup for the same contact',knownLookup.keptNewer,knownLookup);
ok('R1-01: a contact observed using encryption invalidates a cached unanswered lookup',knownLookup.droppedCached,knownLookup);
ok('R1-01: a late reply warns only for a matching plaintext handoff',knownLookup.ignoredOther&&knownLookup.silentUnsent,knownLookup);
const overlappingLateNotices=await ev(`(async()=>{
 const cid='preview', target='FixtureLatePeer';
 const key=_e2eChatProbeKey(cid,_e2eDmKey(target,cid));
 const first='1'.repeat(32), second='2'.repeat(32), before=getBuf(cid,target).length;
 const late={type:'e2e_bundle_late',conn_id:cid,nick:target,plaintext_sent:true};
 const notices=()=>getBuf(cid,target).slice(before).filter(row=>row.text?.includes('went unencrypted')).length;
 _e2eNoteUnansweredPlain(key,first);
 _e2eNoteUnansweredPlain(key,second);
 await e2eHandleEvent({...late,req:first});
 const firstNotice=notices()===1;
 await e2eHandleEvent({...late,req:first});
 const deduplicated=notices()===1;
 await e2eHandleEvent({...late,req:second});
 return {firstNotice,deduplicated,secondNotice:notices()===2};
})()`);
ok('R1-01: separate timeout sends to the same chat each retain their notice until their reply arrives',
 overlappingLateNotices.firstNotice&&overlappingLateNotices.deduplicated&&overlappingLateNotices.secondNotice);
const restartProof=await ev(`(async()=>{
 const peer='fixture-restart-proof',cid='fixture-network';
 const original={keys:E2E.identityKeys,pin:E2E.trustStore[peer]};
 const identity=async()=>({
   dhKeyPair:await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']),
   signKeyPair:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])
 });
 try{
   const [own,contact,otherDevice]=await Promise.all([identity(),identity(),identity()]);
   E2E.identityKeys=own;
   const [local,remote,other]=await Promise.all([own,contact,otherDevice].map(_e2ePublicIdentity));
   const start=other[0], header={sender_ik:remote[0],sender_sign_ik:remote[1],ephemeral_pub:local[0],spk_id:3,used_otpk_id:4};
   const session={connId:cid,isInitiator:true,startEph:start,x3dhPending:{ephemeral_pub:start},
     theirIdentityPub:remote[0],theirSignPub:remote[1],identityAD:bytesToBase64(e2eIdentityAD(...local,...remote))};
   const pin=await _e2eSessFp(session);
   E2E.trustStore[peer]={fingerprint:pin,verified:true,keyChanged:false};
   const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},contact.signKeyPair.privateKey,
     _e2eRestartSignatureData(session,header));
   header.restart_sig=bytesToBase64(new Uint8Array(signature));
   const matches=(options=session,h=header,network=cid)=>_e2eIsSignedSuccessor(peer,options,h,network);
   const exact=await matches();
   const archived={...session,x3dhPending:null,_storeRevision:'synthetic-sealed-revision'};
   const archivedExact=await _e2eIsSignedSuccessor(peer,archived,header,cid,true);
   const archivedOtherStart=await _e2eIsSignedSuccessor(peer,{...archived,startEph:remote[0]},header,cid,true);
   const archivedWithoutRecord=await _e2eIsSignedSuccessor(peer,{...archived,_storeRevision:null},header,cid,true);
   const otherStart=await matches({...session,startEph:remote[0]});
   const confirmed=await matches({...session,x3dhPending:null});
   const otherNetwork=await matches(session,header,'another-network');
   const otherPrekey=await matches(session,{...header,used_otpk_id:5});
   E2E.trustStore[peer].keyChanged=true;
   const disputed=await matches();
   E2E.trustStore[peer].keyChanged=false;
   E2E.identityKeys=otherDevice;
   return {exact,archivedExact,archivedOtherStart,archivedWithoutRecord,otherStart,confirmed,otherNetwork,otherPrekey,disputed,otherIdentity:await matches()};
 }finally{
   E2E.identityKeys=original.keys;
   if(original.pin)E2E.trustStore[peer]=original.pin;else delete E2E.trustStore[peer];
 }
})()`);
ok('a deliberate restart proof matches the original offer on its pinned conversation',restartProof.exact);
ok('history accepts a signed successor for the exact previously saved confirmed session',restartProof.archivedExact);
ok('a restart proof stays bound to both identities, the network, the prekey and an unconfirmed start',
 Object.entries(restartProof).every(([key,value])=>['exact','archivedExact'].includes(key)||value===false));
async function checkCrossedReceiptTiming() {
 const cid=crypto.randomUUID(),nick='FixtureReceipts',peer=_e2eDmKey(nick,cid);
 const saved={identityKeys:E2E.identityKeys,identityReady:E2E.identityReady,keyReady:E2E.keyReady,
   e2eEncKey:E2E.e2eEncKey,state:E2E.state};
 const ws=_e2eWs,decrypt=_e2eDecryptWithFallback,now=Date.now;
 const identity=async()=>({
   dhKeyPair:await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']),
   signKeyPair:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])
 });
 try {
   let [own,contact]=await Promise.all([identity(),identity()]);
   let [local,remote]=await Promise.all([own,contact].map(_e2ePublicIdentity));
   if (_e2eCmpBytes(base64ToBytes(local[0]),base64ToBytes(remote[0]))>0) {
     [own,contact]=[contact,own]; [local,remote]=[remote,local];
   }
   const ephemeral=async()=>exportPub((await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits'])).publicKey,'ECDH');
   const [ours,theirs]=await Promise.all([ephemeral(),ephemeral()]);
   const offer={ephemeral_pub:theirs,sender_ik:remote[0],sender_sign_ik:remote[1],used_otpk_id:17,spk_id:3};
   offer.sender_sign_sig=bytesToBase64(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},
     contact.signKeyPair.privateKey,_x3dhHeaderSigMsg(remote[0],theirs,3,17))));
   if (!await _e2eVerifyOffer(offer)) throw new Error('Synthetic restart signature failed');
   E2E.identityKeys=own;
   E2E.identityReady=E2E.keyReady=true;
   E2E.e2eEncKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   _e2eIdentityRevisions.set(own,'a'.repeat(64));
   E2E.state=_e2eEmptyState();
   E2E.state.dm[peer]={on:1,signal:1};
   const session={connId:cid,startEph:ours,isInitiator:true,x3dhPending:{ephemeral_pub:ours,restart_sig:'locally signed'},
     identityAD:bytesToBase64(e2eIdentityAD(...local,...remote)),theirIdentityPub:remote[0],theirSignPub:remote[1],_storeRevision:'b'.repeat(64)};
   E2E.dmSessions[peer]=session;
   E2E.trustStore[peer]={fingerprint:await _e2eSessFp(session),verified:true};
   _e2eNoteCrossedStart(peer,offer,cid);
   // Seed the exact foreground failure already observed on IRC. The sibling
   // uses real per-message keys, and incoming events go through the renderer.
   _e2eDecryptWithFallback=async()=>{throw new Error('E2E_OTPK_MISSING:17');};
   let sent;
   _e2eWs=async msg=>{if (msg.type==='e2e_live_receipt') sent=msg;};
   async function issue(text,n,{required=true,two=false}={}) {
     const mk=crypto.getRandomValues(new Uint8Array(32)),h={d:theirs,p:0,n};
     const encrypted=await messageEncrypt(mk,new TextEncoder().encode(text),{dh:theirs,pn:0,n},base64ToBytes(session.identityAD));
     const envelope={h,c:bytesToBase64(encrypted)},wire=E2E_DM_PREFIX+btoa(JSON.stringify(envelope));
     _e2eDmHistoryWires.set(envelope,{from:nick,target:nick,text:wire,live:true});
     const sibling={...session,isInitiator:false,startEph:theirs,recent:{}};
     _e2eNoteRecent(sibling,peer+'/'+theirs+'/'+n,mk);
     mk.fill(0);
     sent=null;
     await _e2eShareLiveReceipt(peer,sibling,envelope);
     const receipt=sent;
     if (required && !receipt) throw new Error('The authenticated sibling produced no receipt');
     if (two) await _e2eShareLiveReceipt(peer,sibling,envelope);
     return {text,n,wire,receipt,second:two?sent:null};
   }
   const idle=()=>_e2eEnqueue(cid,nick,()=>{});
   const body=async item=>{
     handleEvent({type:'irc_message',conn_id:cid,from:nick,target:nick,kind:'Privmsg',ts:Math.floor(Date.now()/1000),msg_id:item.n,text:item.wire});
     await idle();
   };
   const rows=getBuf(cid,nick);
   const exact=item=>rows.filter(row=>row._dmHistoryWire===item.wire);
   const delivered=item=>exact(item).length===1 && exact(item)[0].text===item.text && exact(item)[0]._dmHistoryState==='ready';
   const first=await issue('Receipt before its message',1);
   Date.now=()=>now()+600000;
   handleEvent(first.receipt);
   await idle();
   const unopened=rows.length===0 && E2E.dmSessions[peer]===session;
   await body(first);
   const before=delivered(first);
   Date.now=now;
   const delayed=await issue('Receipt after its message',2,{two:true});
   await body(delayed);
   const pending=exact(delayed)[0];
   handleEvent(delayed.receipt);
   handleEvent(delayed.second);
   await idle();
   handleEvent(delayed.receipt);
   await idle();
   const after=delayed.receipt.blob!==delayed.second.blob && !!pending && exact(delayed)[0]===pending && delivered(delayed);
   const absent=await issue('Body never received',3),count=rows.length;
   handleEvent(absent.receipt);
   await idle();
   const noBody=unopened && rows.length===count && !exact(absent).length && E2E.dmSessions[peer]===session;
   const gesture=await e2eDecryptIncoming(nick,nick,absent.wire.replace(E2E_DM_PREFIX,E2E_REACTION_DM_PREFIX),
     {conn_id:cid,live:true,reaction:true});
   const noGesture=gesture.plaintext===null && E2E.dmSessions[peer]===session;
   const explicit=await issue('Receiving profile has no enablement record',5);
   const paused=await issue('Chat turned off before receipt',4);
   await body(paused);
   const pausedRow=rows.find(row=>row.id===paused.n),unread=pausedRow?.text;
   E2E.state.dm[peer].on=0;
   handleEvent(paused.receipt);
   await idle();
   const off=!!pausedRow && pausedRow.text===unread && unread!==paused.text && E2E.dmSessions[peer]===session;
   _e2eCrossedStarts.delete(peer);
   _e2eNoteCrossedStart(peer,offer,cid);
   const disabled=await issue('Sending profile has turned Signal off',6,{required:false});
   delete E2E.state.dm[peer];
   _e2eNoteCrossedStart(peer,offer,cid);
   handleEvent(explicit.receipt);
   const refused=await e2eDecryptIncoming(nick,nick,explicit.wire,{conn_id:cid,live:true});
   const implicit=await issue('Sibling follows its installed signed session',7,{required:false});
   E2E.state.dm[peer]={on:1,signal:1};
   _e2eNoteCrossedStart(peer,offer,cid);
   if (implicit.receipt) handleEvent(implicit.receipt);
   await body(implicit);
   return {before,after,noBody,noGesture,off,published:!!implicit.receipt && delivered(implicit),
     sourceOff:!disabled.receipt,receiverImplicit:!refused.reactionReady && refused.plaintext!==explicit.text};
 } finally {
   Date.now=now; _e2eWs=ws; _e2eDecryptWithFallback=decrypt;
   _e2eForgetSessionRuntime(peer);
   delete E2E.dmSessions[peer]; delete E2E.trustStore[peer]; delete buffers[bk(cid,nick)];
   Object.assign(E2E,saved);
 }
}
const receiptTiming=await ev('('+checkCrossedReceiptTiming+')()');
ok('an earlier receipt opens the exact incoming DM with ten minutes of device clock skew',receiptTiming.before);
ok('a delayed receipt updates the original unread row exactly once',receiptTiming.after);
ok('a receipt alone leaves the conversation empty of that message',receiptTiming.noBody);
ok('crossed-restart receipts leave the existing gesture authentication in effect',receiptTiming.noGesture);
ok('turning off Signal preserves an unread row when its delayed receipt arrives',receiptTiming.off);
ok('a sibling with an installed signed session can share its authenticated message before its DM setting arrives',receiptTiming.published);
ok('an explicit Signal opt-out prevents the sibling from publishing a receipt',receiptTiming.sourceOff);
ok('a foreground profile requires explicit Signal enablement before opening a receipt',receiptTiming.receiverImplicit);
async function checkPassiveSiblingReceive() {
 const saved={identityKeys:E2E.identityKeys,identityReady:E2E.identityReady,keyReady:E2E.keyReady,
   e2eEncKey:E2E.e2eEncKey,state:E2E.state,stateOps:E2E._stateOps};
 const fetchSession=_e2eFetchSession,saveState=e2eSaveState,clock=performance.now;
 const ecdhPair=()=>crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
 const identity=async()=>({dhKeyPair:await ecdhPair(),
   signKeyPair:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])});
 const pub=pair=>exportPub(pair.publicKey,'ECDH');
 const server=new Map(),peers=[];
 try {
   const [own,contact]=await Promise.all([identity(),identity()]);
   const [local,remote]=await Promise.all([own,contact].map(_e2ePublicIdentity));
   E2E.identityKeys=own;
   E2E.identityReady=E2E.keyReady=true;
   E2E.e2eEncKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   _e2eIdentityRevisions.set(own,'c'.repeat(64));
   E2E.state=_e2eEmptyState();
   E2E._stateOps=[];
   e2eSaveState=async()=>{};
   // The account server holds only the latest committed revision of each session.
   _e2eFetchSession=async slot=>server.get(slot)??null;
   const seal=(peer,session)=>{
     const {skipped,skippedMeta,recent,restartPrev,_storeRevision,...persist}=session;
     return aesEncryptBlob(new TextEncoder().encode(JSON.stringify({...persist,skipped:{}})),_e2eCtxSession(peer));
   };
   // The desktop committed its first send to a new contact (`before`). The
   // contact's first reply arrives on both devices; the desktop opens it and
   // commits `after` before this passive device first loads the session.
   async function firstContact(nick,text,{pinned=true,later=null}={}) {
     const cid=crypto.randomUUID(),peer=_e2eDmKey(nick,cid);
     peers.push(peer);
     const [ratchet,spk,answer,start]=await Promise.all([ecdhPair(),ecdhPair(),ecdhPair(),ecdhPair()]);
     const startEph=await pub(start);
     const before={nick:peer,connId:cid,RK:bytesToBase64(crypto.getRandomValues(new Uint8Array(32))),
       CKs:bytesToBase64(crypto.getRandomValues(new Uint8Array(32))),CKr:null,Ns:1,Nr:0,PN:0,
       DHs:{pub:await pub(ratchet),priv:await exportPriv(ratchet.privateKey)},DHr:await pub(spk),
       theirIdentityPub:remote[0],theirSignPub:remote[1],identityAD:bytesToBase64(e2eIdentityAD(...local,...remote)),
       skipped:{},isInitiator:true,x3dhPending:{ephemeral_pub:startEph},offerVersion:2,startEph,epoch:2};
     // The contact derives its first reply key from its own private keys.
     const ours=await importPub(before.DHs.pub,'ECDH');
     const root=(await hkdf(concat(base64ToBytes(before.RK),await ecdh(spk.privateKey,ours)),'DR-Ratchet-v1',64)).slice(0,32);
     const [mk]=await chainKeyStep((await _e2eRatchetKdf(root,answer.privateKey,ours)).slice(32,64));
     const dh=await pub(answer);
     const envelope={h:{d:dh,p:0,n:0},c:bytesToBase64(await messageEncrypt(mk,new TextEncoder().encode(text),
       {dh,pn:0,n:0},base64ToBytes(before.identityAD)))};
     let after;
     const opened=await _ratchetDecryptInner(peer,envelope,{candidate:structuredClone(before),historySave:s=>{after=s;}});
     if (opened!==text || after?.Nr!==1) throw new Error('The sibling fixture did not open the reply');
     after.epoch=3;
     const item={cid,nick,peer,text,wire:E2E_DM_PREFIX+btoa(JSON.stringify(envelope)),previous:await seal(peer,before),
       before,fingerprint:await _e2eSessFp(before)};
     let committed=after;
     if (later) {
       // The contact's next reply starts a new receive chain, which the desktop also opens.
       const next=await ecdhPair(),theirs=await importPub(after.DHs.pub,'ECDH'),dh2=await pub(next);
       const [mk2]=await chainKeyStep((await _e2eRatchetKdf(base64ToBytes(after.RK),next.privateKey,theirs)).slice(32,64));
       const envelope2={h:{d:dh2,p:1,n:0},c:bytesToBase64(await messageEncrypt(mk2,new TextEncoder().encode(later),
         {dh:dh2,pn:1,n:0},base64ToBytes(before.identityAD)))};
       const opened2=await _ratchetDecryptInner(peer,envelope2,{candidate:structuredClone(after),historySave:s=>{committed=s;}});
       if (opened2!==later || committed.DHr!==dh2) throw new Error('The sibling fixture did not open the second reply');
       committed.epoch=4;
       item.next={cid,nick,peer,text:later,wire:E2E_DM_PREFIX+btoa(JSON.stringify(envelope2)),previous:await seal(peer,after)};
     }
     server.set(peer,await seal(peer,committed));
     if (pinned) E2E.trustStore[peer]={fingerprint:item.fingerprint,verified:false};
     return item;
   }
   const idle=item=>_e2eEnqueue(item.cid,item.nick,()=>{});
   let lines=0;
   const body=async(item,id=++lines)=>{
     handleEvent({type:'irc_message',conn_id:item.cid,from:item.nick,target:item.nick,kind:'Privmsg',
       ts:Math.floor(Date.now()/1000),msg_id:id,text:item.wire});
     await idle(item);
   };
   const sibling=(item,previous=item.previous)=>handleEvent({type:'e2e_live_receive',partner:item.peer,previous});
   const exact=item=>getBuf(item.cid,item.nick).filter(row=>row._dmHistoryWire===item.wire);
   const readable=item=>exact(item).filter(row=>row.text===item.text&&row._dmHistoryState==='ready').length;
   const settle=async(item,want,tries=100)=>{
     for (let i=0;i<tries;i++) {
       await idle(item);
       if (readable(item)===want) return true;
       await new Promise(r=>setTimeout(r,20));
     }
     return readable(item)===want;
   };
   // The order seen on the live testnet: the revision, then the reply.
   const early=await firstContact('FixturePassiveA','Reply after the sibling revision');
   sibling(early);
   await body(early);
   const revisionFirst=await settle(early,1) && exact(early).length===1 && !!E2E.dmSessions[early.peer] &&
     E2E.dmSessions[early.peer].Nr===1;
   await body(early);
   const replayRefused=readable(early)===1;
   // The reply was held before the revision arrived.
   const late=await firstContact('FixturePassiveB','Reply before the sibling revision');
   await body(late);
   const held=exact(late)[0];
   const heldFirst=exact(late).length===1 && held?._dmHistoryState==='pending' && readable(late)===0;
   const liveBefore=E2E.dmSessions[late.peer], liveState=JSON.stringify(liveBefore);
   sibling(late);
   const revisionLater=heldFirst && await settle(late,1) && exact(late).length===1 && exact(late)[0]===held;
   const readOnly=!!liveBefore && E2E.dmSessions[late.peer]===liveBefore && JSON.stringify(E2E.dmSessions[late.peer])===liveState;
   // A delayed sibling event can update a pending row only while the row exists.
   const cleared=await firstContact('FixturePassiveH','Reply in an unloaded buffer');
   await body(cleared);
   const [clearedRow]=exact(cleared);
   const wasHeld=exact(cleared).length===1 && clearedRow?._dmHistoryState==='pending';
   const clearedBuffer=getBuf(cleared.cid,cleared.nick);
   if (clearedRow) clearedBuffer.splice(clearedBuffer.indexOf(clearedRow),1);
   sibling(cleared);
   await idle(cleared);
   const noNewRow=wasHeld && exact(cleared).length===0;
   const history=await firstContact('FixturePassiveK','Reply held before opening history');
   await body(history);
   const [beforeHistory]=exact(history);
   let historyStaysUnread=false;
   if (beforeHistory?._dmHistoryState==='pending' && _replaceHistoryWindow(history.cid,history.nick,()=>true)) {
     try {
       await prependLogs(history.cid,history.nick,[{id:beforeHistory.id,ts:beforeHistory.ts,from:history.nick,
         text:history.wire,kind:'privmsg'}]);
       const [historicalRow]=exact(history);
       const loaded=historicalRow && historicalRow!==beforeHistory && historicalRow._dmHistoryState==='unavailable';
       sibling(history);
       await idle(history);
       historyStaysUnread=loaded && exact(history)[0]===historicalRow && historicalRow._dmHistoryState==='unavailable';
     } finally { _exitHistoryView(); }
   }
   const duplicate=await firstContact('FixturePassiveL','One reply delivered twice');
   await body(duplicate);
   const [duplicateRow]=exact(duplicate);
   const duplicateWasHeld=duplicateRow?._dmHistoryState==='pending';
   const redelivered=body(duplicate,duplicateRow?.id);
   sibling(duplicate);
   await redelivered;
   const duplicateOpensOriginal=duplicateWasHeld && await settle(duplicate,1) && exact(duplicate).length===1 &&
     exact(duplicate)[0]===duplicateRow;
   // The pin is still required; the held line opens once the pin arrives.
   const unpinned=await firstContact('FixturePassiveC','Reply before the pin',{pinned:false});
   sibling(unpinned);
   await body(unpinned);
   const pinRequired=!await settle(unpinned,1,25) && exact(unpinned).length===1;
   E2E.state.trust[unpinned.peer]={fp:unpinned.fingerprint,n:1};
   _e2eApplyMergedState();
   const pinLater=pinRequired && await settle(unpinned,1) && exact(unpinned).length===1;
   // A revision bound to another session start cannot open the line, even with usable keys.
   const foreign=await firstContact('FixturePassiveD','Reply under another session start');
   const elsewhere=await pub(await ecdhPair());
   sibling(foreign,await seal(foreign.peer,{...foreign.before,startEph:elsewhere,x3dhPending:{ephemeral_pub:elsewhere}}));
   await body(foreign);
   const otherStart=!await settle(foreign,1,25) && exact(foreign).length===1;
   const scoped=await firstContact('FixturePassiveI','Reply with a revision sealed in another slot');
   sibling(scoped,await seal(foreign.peer,scoped.before));
   await body(scoped);
   const slotBound=!await settle(scoped,1,25) && exact(scoped).length===1;
   sibling(scoped);
   const correctSlot=slotBound && await settle(scoped,1) && exact(scoped).length===1;
   const repinned=await firstContact('FixturePassiveJ','Reply held while the saved pin changes');
   await body(repinned);
   E2E.trustStore[repinned.peer]={fingerprint:'0'.repeat(64),verified:false};
   let releaseRatchet;
   const gate=new Promise(resolve=>{releaseRatchet=resolve;});
   const locked=_withRatchetLock(repinned.peer,()=>gate), firstLock=E2E._encryptLock[repinned.peer];
   let retryQueued=false;
   try {
     sibling(repinned);
     for (let i=0;i<100&&!retryQueued;i++) {
       retryQueued=E2E._encryptLock[repinned.peer]!==firstLock;
       if (!retryQueued) await new Promise(r=>setTimeout(r,20));
     }
     E2E.state.trust[repinned.peer]={fp:repinned.fingerprint,n:1};
     _e2eApplyMergedState();
   } finally { releaseRatchet(); await locked; }
   const pinWhileQueued=retryQueued && await settle(repinned,1) && exact(repinned).length===1;
   // A revision only opens a line on the live session's current receive chain.
   const turns=await firstContact('FixturePassiveG','Reply on a chain the account has left',{later:'Reply on the current chain'});
   sibling(turns);
   sibling(turns.next);
   await body(turns);
   const chainBound=!await settle(turns,1,25) && exact(turns).length===1;
   await body(turns.next);
   const currentChain=chainBound && await settle(turns.next,1) && exact(turns.next).length===1;
   // An expired revision cannot open the line.
   const stale=await firstContact('FixturePassiveE','Reply after the revision expired');
   sibling(stale);
   performance.now=()=>clock.call(performance)+61000;
   await body(stale);
   const expired=!await settle(stale,1,25) && exact(stale).length===1;
   // A new delivery after expiry can still open the held line.
   sibling(stale);
   const renewed=expired && await settle(stale,1) && exact(stale).length===1;
   performance.now=clock;
   // Only a few recent revisions are retained for one conversation.
   const crowded=_e2eDmKey('FixturePassiveF',crypto.randomUUID());
   for (const peer of peers) _e2eForgetSessionRuntime(peer);
   peers.push(crowded);
   const setTimer=window.setTimeout;
   let expiryTimers=0;
   try {
     window.setTimeout=(fn,ms,...args)=>{
       if (ms===E2E_LIVE_RECEIPT_MS) expiryTimers++;
       return setTimer(fn,ms,...args);
     };
     for (let i=0;i<12;i++) handleEvent({type:'e2e_live_receive',partner:crowded,previous:E2E_BLOB_PREFIX+'A'.repeat(i+1)});
   } finally { window.setTimeout=setTimer; }
   const bounded=typeof _e2eSiblingReceives!=='undefined' && _e2eSiblingReceives.get(crowded)?.length===8;
   return {revisionFirst,replayRefused,heldFirst,revisionLater,readOnly,noNewRow,historyStaysUnread,duplicateOpensOriginal,
     pinRequired,pinLater,otherStart,correctSlot,pinWhileQueued,
     chainBound,currentChain,expired,renewed,bounded,expiryTimers};
 } finally {
   performance.now=clock; _e2eFetchSession=fetchSession; e2eSaveState=saveState;
   for (const peer of peers) {
     const scope=_e2eDmScope(peer);
     _e2eForgetSessionRuntime(peer);
     delete E2E.trustStore[peer]; delete E2E._orphans?.[peer]; delete E2E._lazyTried?.[peer];
     if (scope) delete buffers[bk(scope[1],scope[2])];
   }
   E2E.identityKeys=saved.identityKeys; E2E.identityReady=saved.identityReady; E2E.keyReady=saved.keyReady;
   E2E.e2eEncKey=saved.e2eEncKey; E2E.state=saved.state; E2E._stateOps=saved.stateOps;
 }
}
const passiveSibling=await ev('('+checkPassiveSiblingReceive+')()');
ok('a passive device opens a live reply that a sibling already committed when the sibling revision arrives first',passiveSibling.revisionFirst);
ok('a repeated live copy of that reply is not opened again',passiveSibling.replayRefused);
ok('a passive device updates its held reply exactly once when the sibling revision follows it',passiveSibling.heldFirst&&passiveSibling.revisionLater);
ok('opening a held sibling reply preserves the installed ratchet',passiveSibling.readOnly);
ok('a delayed sibling revision does not recreate a held reply evicted from the buffer',passiveSibling.noNewRow);
ok('a delayed sibling revision does not open a log row that replaced the held live row',passiveSibling.historyStaysUnread);
ok('a duplicate that queues before the sibling revision opens the original live row once',passiveSibling.duplicateOpensOriginal);
ok('a sibling revision does not open a reply before the contact’s identity is pinned',passiveSibling.pinRequired);
ok('the held reply opens once the pin arrives',passiveSibling.pinLater);
ok('a sibling revision of another session start does not open the reply',passiveSibling.otherStart);
ok('a sibling revision opens a reply only in the slot where it was sealed',passiveSibling.correctSlot);
ok('the queued sibling retry leaves the reply available for the current pin',passiveSibling.pinWhileQueued);
ok('a sibling revision opens only a reply on the live session’s current receive chain',passiveSibling.chainBound&&passiveSibling.currentChain);
ok('an expired sibling revision does not open the reply, and a current one does',passiveSibling.expired&&passiveSibling.renewed);
ok('only a bounded number of sibling revisions are retained per conversation',passiveSibling.bounded);
ok('sibling revision updates share one expiry timer',passiveSibling.expiryTimers===1);
const legacyOff=await ev(`(async()=>{
 const nick='LegacyOffFixture', cid='preview', key=_e2eDmKey(nick,cid);
 const saved={state:E2E.state,keyReady:E2E.keyReady,e2eEncKey:E2E.e2eEncKey,_resyncPending:E2E._resyncPending};
 const request=_e2eRequestSession, priorPin=E2E.trustStore[key];
 try{
  E2E.state=_e2eEmptyState();
  E2E.state.dm[key]={on:0,n:1};
  E2E.keyReady=true; E2E._resyncPending=false;
  E2E.e2eEncKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  E2E.trustStore[key]={fingerprint:'current-fixture-pin'};
  const state=structuredClone(E2E.state);
  _e2eRequestSession=async slot=>slot==='__state__' ? {
   blob:await aesEncryptBlob(new TextEncoder().encode(JSON.stringify(state)),_e2eCtxSession('__state__'))
  } : {blob:'',floor_blob:''};
  const check=()=>e2eCheckOptOutSlot(nick,cid,key);
  const unpinned=await check();
  state.trust[key]={fp:'current-fixture-pin',n:1};
  const legacy=await check();
  state.dm[key].plainFingerprint='current-fixture-pin';
  const confirmed=await check();
  state.trust[key].fp='changed-fixture-pin';
  const changed=await check();
  const guidance=_e2eBundleFailure(nick,legacy);
  return {unpinned,legacy,confirmed,changed,both:guidance.includes('/encrypt on '+nick)&&guidance.includes('/encrypt off '+nick)};
 }finally{
  Object.assign(E2E,saved); _e2eRequestSession=request;
  if(priorPin) E2E.trustStore[key]=priorPin; else delete E2E.trustStore[key];
 }
})()`);
ok('a legacy opt-out with a saved contact pin requires a deliberate choice and offers both commands',
 legacyOff.legacy==='enabling'&&legacyOff.both&&legacyOff.unpinned==='empty');
ok('explicit plaintext is allowed for the confirmed contact and held after its fingerprint changes',
 legacyOff.confirmed==='empty'&&legacyOff.changed==='enabling');
const siblingSignal=await ev(`(async()=>{
 const cid='937abed0-dafd-40e4-a428-f4260cd91129', originalNetwork=networks[0];
 const original={view:active,user:currentUser,request:_e2eReq,send:_e2eWs,refresh:_e2eRefreshAccountState,
   writeSession:_e2eWriteDeviceSession,
   flags:{keyReady:E2E.keyReady,identityReady:E2E.identityReady,identityKeys:E2E.identityKeys,
     e2eEncKey:E2E.e2eEncKey,state:E2E.state,_serverLocked:E2E._serverLocked}};
 const identity=async()=>({
   dhKeyPair:await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits','deriveKey']),
   signKeyPair:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])
 });
 const cases=[['FixtureSiblingConfirmed','on','initiator'],['FixtureSiblingResponder','on','responder'],
   ['FixtureSiblingRestart','restart','initiator'],['FixtureSiblingMismatch','on','mismatch'],
   ['FixtureSiblingOff','on','off']];
 try{
  networks.push({...originalNetwork,config:{...originalNetwork.config,id:cid},channels:[]});
  currentUser='fixture-sibling-signal';
  Object.assign(E2E,{keyReady:true,identityReady:true,identityKeys:await identity(),
    e2eEncKey:await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']),
    state:_e2eEmptyState(),_serverLocked:false});
  _e2eRefreshAccountState=async()=>true;
  const outcomes={};
  for(const [nick,command,kind] of cases){
   // Each case is a different person (own identity): one identity under several nicks is
   // the same person, whose chats CryptIRC links across nick changes.
   const peer=await identity(), spk=await identity();
   const spkPub=await exportPub(spk.dhKeyPair.publicKey,'ECDH');
   const spkSig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},peer.signKeyPair.privateKey,base64ToBytes(spkPub));
   const bundle={identity_dh_key:await exportPub(peer.dhKeyPair.publicKey,'ECDH'),
     identity_sign_key:await exportPub(peer.signKeyPair.publicKey,'ECDSA'),signed_prekey:{
       key_id:1,public_key:spkPub,signature:bytesToBase64(new Uint8Array(spkSig))}};
   const pinned=await computeIdentityFingerprint(bundle.identity_dh_key,bundle.identity_sign_key);
   const seed=await x3dhInitiate(bundle);
   const root=bytesToBase64(seed.sharedSecret.subarray(0,32));
   const chain=bytesToBase64(seed.sharedSecret.subarray(32));
   const key=_e2eDmKey(nick,cid), isInitiator=kind!=='responder';
   const winner={nick:key,connId:cid,epoch:8,RK:root,CKs:chain,CKr:chain,Ns:1,Nr:1,PN:0,
     DHs:{pub:spkPub,priv:await exportPriv(spk.dhKeyPair.privateKey)},DHr:spkPub,
     startEph:seed.ephemeralPub,isInitiator,identityAD:seed.identityAD,
     theirIdentityPub:kind==='mismatch'?spkPub:bundle.identity_dh_key,theirSignPub:bundle.identity_sign_key,
     ...(isInitiator?{}:{establishEph:seed.ephemeralPub})};
   const conflict=await aesEncryptBlob(new TextEncoder().encode(JSON.stringify(winner)),_e2eCtxSession(key));
   E2E.trustStore[key]={fingerprint:pinned,verified:true};
   E2E.state.trust[key]={fp:pinned,ver:true,n:1};
   let savedSettings=await aesEncryptBlob(new TextEncoder().encode(JSON.stringify(E2E.state)),_e2eCtxSession('__state__'));
   const frames=[];
   let commits=0;
   _e2eWs=async frame=>{frames.push(frame);return true;};
   _e2eReq=async request=>{
    if(request.partner==='__state__'){
      if(request.type==='e2e_load_session')return {blob:savedSettings,req:request.req};
      if(request.type==='e2e_store_session'){savedSettings=request.blob;return {ok:true,req:request.req};}
    }
    if(request.type==='e2e_load_session'&&request.partner===key)
      return {blob:'',...(request.with_floor?{floor_blob:''}:{})};
    if(request.type!=='e2e_commit_session'||request.partner!==key||!request.create)return null;
    commits++;
    return {ok:false,conflict};
   };
   _e2eWriteDeviceSession=async (slot,session)=>{
    await original.writeSession(slot,session);
    if(kind==='off'&&slot===key) E2E.state.dm[key]={on:0,closedEpoch:9,n:2};
   };
   setActive(cid,nick);
   await handleEncryptCommand([command,nick],cid,nick);
   const discovery=frames.find(frame=>frame.type==='e2e_fetch_bundle'&&frame.username===nick);
   if(!discovery)throw new Error('The Signal command did not request the key bundle');
   await e2eHandleEvent({type:'e2e_bundle',username:nick,conn_id:cid,req:discovery.req,bundle});
   const messages=document.getElementById('chat-area').textContent;
   const adopted=E2E.dmSessions[key];
   outcomes[kind==='initiator'?command:kind]={commits,
     winner:adopted?.startEph===winner.startEph&&adopted?.epoch===winner.epoch&&!adopted.x3dhPending,
     mode:e2eTargetState(nick,{conn_id:cid}).mode,off:E2E.state.dm[key]?.on===0,pinned:E2E.trustStore[key]?.fingerprint===pinned,
     ready:messages.includes('is active and ready to send'),waiting:messages.includes('An encrypted reply will confirm'),
     race:messages.includes('Another device updated Signal encryption'),invalid:messages.includes('invalid key bundle')};
  }
  return outcomes;
 }finally{
  await E2E._stateSaving;
  for(const [nick] of cases){
   const key=_e2eDmKey(nick,cid);
   delete E2E.trustStore[key];delete E2E.dmSessions[key];delete E2E._sessionEpoch[key];
   E2E._sessionSyncRepair.delete(key);delete _e2eAdoptedEpochs[key];
  }
  networks.pop();
  currentUser=original.user;
  Object.assign(E2E,original.flags);
  _e2eReq=original.request;
  _e2eWs=original.send;
  _e2eRefreshAccountState=original.refresh;
  _e2eWriteDeviceSession=original.writeSession;
  setActive(original.view.conn_id,original.view.target);
 }
})()`);
ok('Signal setup uses the confirmed initiator session that won the account save',
 siblingSignal.on.commits===1&&siblingSignal.on.winner&&siblingSignal.on.mode==='dm'&&
 siblingSignal.on.ready&&!siblingSignal.on.waiting&&!siblingSignal.on.invalid);
ok('an already established responder stays usable and is reported as a concurrent update',
 siblingSignal.responder.commits===1&&siblingSignal.responder.winner&&siblingSignal.responder.mode==='dm'&&
 siblingSignal.responder.race&&!siblingSignal.responder.ready&&!siblingSignal.responder.invalid);
ok('an explicit restart that loses the save does not claim it restarted the winning session',
 siblingSignal.restart.commits===1&&siblingSignal.restart.winner&&siblingSignal.restart.race&&
 !siblingSignal.restart.ready&&!siblingSignal.restart.invalid);
ok('a competing account save cannot bypass the current identity pin or Signal off',
 siblingSignal.mismatch.commits===1&&!siblingSignal.mismatch.winner&&siblingSignal.mismatch.pinned&&!siblingSignal.mismatch.ready&&
 siblingSignal.off.commits===1&&siblingSignal.off.winner&&siblingSignal.off.off&&
 siblingSignal.off.mode==='blocked'&&!siblingSignal.off.ready);
const signalHeaders=await ev(`(()=>{
 const target='HeaderFixture', connId='preview', originalSend=rateLimitedSend;
 const originalClock=Date.now, originalSent=E2E._hdrSent;
 const equivalent='[headerfixture]', alias='{headerfixture}', originalCaseMap=_e2eCaseMap;
 const oldSession=E2E.dmSessions[equivalent];
 const queued=[];
 let now=Date.now();
 const offer=ephemeral=>({connId,x3dhPending:{ephemeral_pub:ephemeral,sender_sign_sig:'a'.repeat(420)}});
 const send=session=>_e2eSendHeader(target,session,connId);
 const take=()=>{
  const frames=queued.splice(0);
  const prefix='PRIVMSG '+target+' :'+E2E_HDR_FRAG;
  if(frames.length<2||frames.some(frame=>frame.conn_id!==connId||!frame.raw.startsWith(prefix)))return null;
  const fragments=frames.map(frame=>frame.raw.slice(prefix.length).split('~'));
  return JSON.parse(atob(fragments.map(part=>part[3]).join(''))).ephemeral_pub;
 };
 try{
  rateLimitedSend=payload=>queued.push(payload);
  E2E._hdrSent=Object.create(null);
  Date.now=()=>now;
  send(offer('old-offer'));
  const original=take()==='old-offer';
  send(offer('old-offer'));
  const repeat=queued.length===0;
  // Adopting a sibling's session gives this device a different pending offer
  // without running its own bundle handler or resetting the local throttle.
  send(offer('replacement-offer'));
  const replaced=take()==='replacement-offer';
  send(offer('replacement-offer'));
  now+=5*60*1000-1;
  send(offer('replacement-offer'));
  const throttled=queued.length===0;
  now++;
  send(offer('replacement-offer'));
  const expired=take()==='replacement-offer';
  _e2eCaseMap=()=>'rfc1459';
  E2E.dmSessions[equivalent]=offer('alias-offer');
  _e2eSendHeader(alias,E2E.dmSessions[equivalent],connId);
  const aliasSent=queued.splice(0).length>0;
  _e2eSendHeader(equivalent,E2E.dmSessions[equivalent],connId);
  const sharedThrottle=queued.length===0;
  delete E2E._hdrSent[_e2eDmKey(equivalent,connId)];
  _e2eSendHeader(alias,E2E.dmSessions[equivalent],connId);
  return {original,repeat,replaced,throttled,expired,aliasRetry:aliasSent&&sharedThrottle&&queued.length>0};
 }finally{
  rateLimitedSend=originalSend;
  Date.now=originalClock;
  E2E._hdrSent=originalSent;
  _e2eCaseMap=originalCaseMap;
  if(oldSession) E2E.dmSessions[equivalent]=oldSession; else delete E2E.dmSessions[equivalent];
 }
})()`);
ok('a sibling replacement sends its distinct Signal offer despite a recent old offer',signalHeaders.original&&signalHeaders.replaced);
ok('duplicate Signal offers remain throttled for five minutes',signalHeaders.repeat&&signalHeaders.throttled&&signalHeaders.expired);
ok('equivalent IRC nick spellings share the offer throttle and explicit retry',signalHeaders.aliasRetry);
ok('a failed Signal restart gives the applicable retry command',await ev(
 "_e2eBundleFailure('RetryFixture','unconfirmed',true).includes('/encrypt restart RetryFixture')&&_e2eBundleFailure('RetryFixture','unconfirmed').includes('/encrypt on RetryFixture')"));
const sharedReceipt=await ev(`(async()=>{
 const user=currentUser, authed=_wsAuthed, master=E2E.e2eEncKey, ready=E2E.keyReady;
 const cid='preview', target='ReceiptFixture', msgId=7309;
 const prior=new Map(reactionHistory), states=[], refusals=[];
 try{
  currentUser='receipt-'+crypto.randomUUID();
  _wsAuthed=true; E2E.keyReady=true;
  E2E.e2eEncKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  for(const encrypted of [false,true]){
   const key=crypto.randomUUID(), yesterday=Date.now()-86400000, receipt={request_id:key,expires_at:yesterday};
   const reference=encrypted?'a'.repeat(32):'IRC-fixture-anchor', anchor=encrypted?null:reference;
   const slot=reactionHistorySlot(encrypted), row=reactionHistoryKey(cid,target,msgId);
   const stateKey=reactionKey(cid,target,reference,encrypted), cache=loadReactionHistory(encrypted);
   await cache.ready;
   await updateReactionHistory(slot,cache.master,records=>{
    for(const emoji of ['👍','❤️']) saveReactionChange(records,row,anchor,reference,emoji,false,'Fixture','',0);
    records.set(reactionReceiptKey(key),{connId:cid,target,msgId,reference,emoji:'❤️',remove:true,sender:'Fixture',until:yesterday});
   });
   // A still-open second tab may have read its row before the first tab
   // journaled or settled the echo. Both ultimately see the identical receipt.
   const stale=structuredClone(cache.records);
   stale.delete(reactionReceiptKey(key));
   const first=await settleReactionReceipt(cid,receipt,encrypted);
   cache.records=stale;
   chatReactions.set(stateKey,{connId:cid,encrypted,entries:reactionEntryMap(stale.get(row).entries)});
   const wrong=await settleReactionReceipt('other-connection',receipt,encrypted);
   const second=await settleReactionReceipt(cid,receipt,encrypted);
   const shown=chatReactions.get(stateKey).entries;
   states.push(first&&!wrong&&second&&shown.has('👍')&&!shown.has('❤️')&&
     cache.records.get(row).ownReceipts['❤️']===key);
   const refused=crypto.randomUUID(), other=crypto.randomUUID(), unknown=crypto.randomUUID();
   await updateReactionHistory(slot,cache.master,records=>{
    const request={connId:cid,target,msgId,reference,emoji:'❤️',remove:false,sender:'Fixture'};
    for(const requestId of [refused,other])records.set(reactionReceiptKey(requestId),request);
   });
   const error='IRC refused this reaction.';
   await receiveReactionResult({request_id:unknown,error});
   const unrelatedChanges=await readReactionHistory(slot,cache.master);
   await receiveReactionResult({request_id:refused,error});
   const after=await readReactionHistory(slot,cache.master);
   refusals.push(!pendingChatReactions.has(refused)&&unrelatedChanges.has(reactionReceiptKey(refused))&&
     !after.has(reactionReceiptKey(refused))&&after.has(reactionReceiptKey(other))&&
     after.get(row).ownReceipts['❤️']===key);
   chatReactions.delete(stateKey);
   await _e2eIdbOp('readwrite',store=>store.delete(slot),2000);
  }
  return {states,refusals};
 }finally{
  currentUser=user; _wsAuthed=authed; E2E.keyReady=ready; E2E.e2eEncKey=master;
  reactionHistory.clear(); for(const [kind,cache] of prior) reactionHistory.set(kind,cache);
 }
})()`);
ok('a second tab reconciles yesterday’s confirmed plain or sealed reaction only on its original connection',
 sharedReceipt.states.length===2&&sharedReceipt.states.every(Boolean));
ok('an unmatched late refusal leaves other journals intact and a matching refusal clears only its plain or sealed request',
 sharedReceipt.refusals.length===2&&sharedReceipt.refusals.every(Boolean));
const {targetId:reactionTab}=await send('Target.createTarget',{url:'about:blank'});
const {sessionId:reactionSession}=await send('Target.attachToTarget',{targetId:reactionTab,flatten:true});
const otherReactionTab=async(expression)=>{
 const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true},reactionSession);
 if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));
 return r.result.value;
};
try{
 await send('Runtime.enable',{},reactionSession);
 await send('Network.enable',{},reactionSession);
 await send('Network.setBlockedURLs',{urls:['https://*','wss://*']},reactionSession);
 await send('Page.enable',{},reactionSession);
 await send('Page.navigate',{url:'http://127.0.0.1:'+port+'/cryptirc/'},reactionSession);
 const waitReaction=async(probe,label)=>{
  for(let i=0;i<120;i++){
   const result=await probe();
   if(result)return result;
   await sleep(25);
  }
  throw new Error('Timed out waiting for '+label);
 };
 await waitReaction(()=>otherReactionTab("document.readyState==='complete'&&typeof sendChatReaction==='function'"),'second reaction tab');
 await otherReactionTab(fixture);
 const user=await ev("'reaction-order-'+crypto.randomUUID()");
 const prepare=`(async()=>{
  currentUser=${JSON.stringify(user)}; _wsAuthed=true; _wsReady=()=>true;
  E2E.keyReady=true;
  E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(47),'AES-GCM',false,['encrypt','decrypt']);
  const originalMode=e2eTargetState;
  e2eTargetState=(target,options)=>options?.conn_id==='preview'&&target==='OrderSealed' ?
   {mode:'psk'} : options?.conn_id==='preview'&&target==='OrderPlain' ? {mode:'none'} : originalMode(target,options);
  e2eEncryptReaction=async()=>'e2r1p:'+crypto.randomUUID();
  // (No server here: the chats' shared records of encrypted reactions are not read or written;
  // the claim of an operation number is answered at once, numbered as this page knows.)
  if(typeof sealedRecordLoad==='function'){ sealedRecordLoad=async()=>null; sealedRecordPut=async()=>true;
   sealedReserveSeq=async(c,t,m,r,e,remove)=>sealedNextSeq(c,t,m,r,e,remove); }
  window.reactionRequests=[];
  wsend=request=>{if(request.type==='react')window.reactionRequests.push(request);return true;};
  reactionSupport('preview',true);
 })()`;
 await Promise.all([ev(prepare),otherReactionTab(prepare)]);
 const hasHeart="!![...document.querySelectorAll('#chat-area .reaction-count')].find(chip=>chip.textContent==='❤️ 1')";
 const clickHeart=async tab=>{
  const at=await tab('window.reactionRequests.length');
  if(!await tab(`(()=>{
   const row=[...document.querySelectorAll('#chat-area .msg-row')].find(line=>line._msgRef?.text==='Reactions fixture');
   if(!row)return false;
   row.querySelector('.msg-body').click();
   const button=document.querySelector('.message-actions .reaction-choice[data-emoji="❤️"]');
   button?.click();
   return !!button;
  })()`))throw new Error('Heart action was unavailable in the reaction fixture');
  return waitReaction(()=>tab(`window.reactionRequests[${at}]`),'journaled Heart click');
 };
 for(const encrypted of [false,true]){
  const kind=encrypted?'sealed':'plain', target=encrypted?'OrderSealed':'OrderPlain';
  const reference=encrypted?'c'.repeat(32):'irc-order-fixture', msgId=encrypted?7311:7310;
  const setup=`(()=>{
   setActive('preview',${JSON.stringify(target)});
   addMessage('preview',${JSON.stringify(target)},{id:${msgId},kind:'privmsg',from:'FixturePeer',text:'Reactions fixture',
     ts:Math.floor(Date.now()/1000),encrypted:${encrypted},reactionRef:${JSON.stringify(encrypted?reference:null)}});
   if(!${encrypted})rememberReactionAnchor({conn_id:'preview',target:${JSON.stringify(target)},msg_id:${msgId},reference:${JSON.stringify(reference)}});
  })()`;
  await Promise.all([ev(setup),otherReactionTab(setup)]);
  const added=await clickHeart(otherReactionTab);
  const confirmation=(tab,request,order)=>{
   const {body,reference,emoji,remove}=request.reaction;
   const event={type:encrypted?'sealed_reaction':'irc_reaction',conn_id:'preview',target,from:'ghost',own:true,
     body,reference,emoji,remove,receipt:{request_id:request.request_id,expires_at:order}};
   return tab(`${encrypted?'receiveSealedReaction':'receiveChatReaction'}(${JSON.stringify(event)})`);
  };
  await confirmation(ev,added,100);
  await waitReaction(()=>ev(hasHeart),'first tab displays the add');
  if(!encrypted){
   // Receipt recovery can show the old Heart while its live echo is delayed.
   const recovered={conn_id:'preview',receipts:[{request_id:added.request_id,expires_at:100}]};
   await otherReactionTab(`receiveReactionReceipts(${JSON.stringify(recovered)})`);
   await waitReaction(()=>otherReactionTab(hasHeart),'second tab displays its recovered add');
  }
  const removed=await clickHeart(ev);
  await confirmation(ev,removed,200);
  if(encrypted)await confirmation(otherReactionTab,removed,200);
  await confirmation(otherReactionTab,added,100);
  const durable=await otherReactionTab(`(async()=>{
   await Promise.all(reactionHistoryQueues.values());
   const slot=reactionHistorySlot(${encrypted}), records=await readReactionHistory(slot,${encrypted?'E2E.e2eEncKey':'null'});
   const saved=records.get(reactionHistoryKey('preview',${JSON.stringify(target)},${msgId}));
   // (An encrypted one is ordered by its operation number, kept with the record: removal 2 > add 1.)
   return (${encrypted} ? (saved?.rowOrder?.['❤️']?.['']||0)>2**40+1 : saved?.ownOrder?.['❤️']===200)&&!saved.entries.some(([emoji])=>emoji==='❤️');
  })()`);
  ok('late '+kind+' Heart add stays removed in both open tabs and IndexedDB',
    added.reaction.kind===kind&&removed.reaction.kind===kind&&durable&&!await ev(hasHeart)&&!await otherReactionTab(hasHeart));
  // This click's journal is written, but the device loses storage before its
  // valid live acknowledgement arrives.
  const live=await clickHeart(ev);
  await ev(`window.restoreReactionIdb=(()=>{
   const original=_e2eIdbOp;
   _e2eIdbOp=async()=>{throw new Error('Fixture storage unavailable');};
   return ()=>{_e2eIdbOp=original;};
  })()`);
  try{
   await confirmation(ev,live,300);
   await ev('Promise.all(reactionHistoryQueues.values())');
   ok('confirmed '+kind+' Heart renders live when IndexedDB becomes unavailable',await ev(hasHeart));
  }finally{await ev('window.restoreReactionIdb();delete window.restoreReactionIdb;');}
 }
 ok('an account change during a reaction journal write prevents the send and storage warning',await ev(`(async()=>{
  const original={user:currentUser,journal:journalReaction,show:showToast};
  const attempts=window.reactionRequests.length, warnings=[];
  try{
   showToast=text=>warnings.push(text);
   journalReaction=async()=>{currentUser='superseded-reaction-fixture';return false;};
   await sendChatReaction('preview','OrderPlain','irc-order-fixture','👍',false,false,7310);
   return warnings.length===0&&window.reactionRequests.length===attempts;
  }finally{currentUser=original.user;journalReaction=original.journal;showToast=original.show;}
 })()`));
 const canceledReactions=await ev(`(async()=>{
  const peer=_e2eDmKey('OrderSealed','preview');
  const original={user:currentUser,socket:ws,keys:E2E.identityKeys,gen:E2E._lockGen,serverLock:E2E._serverLocked,
   session:E2E.dmSessions[peer],trust:E2E.trustStore[peer],
   deviceLock:encryptionDeviceLocked,mode:e2eTargetState,journal:journalReaction,toast:showToast};
  const results={};
  try{
   e2eTargetState=()=>({mode:'dm'});
   for(const change of ['identity','peer-pin','peer-dispute','session','device-lock','vault-lock','account','connection']){
    const alerts=[], start=window.reactionRequests.length;
    let locked=false, journalFinished=false;
    currentUser=original.user;ws=original.socket;E2E.identityKeys={};E2E._serverLocked=false;
    E2E.dmSessions[peer]={startEph:'first-session'};E2E.trustStore[peer]={fingerprint:'1'.repeat(64)};
    encryptionDeviceLocked=()=>locked;
    showToast=message=>{
     original.toast(message);
     const toast=document.getElementById('generic-toast');
     if(toast?.getAttribute('role')==='status'&&toast.style.opacity==='1')alerts.push(toast.textContent);
    };
    journalReaction=async()=>{
     journalFinished=true;
     if(change==='peer-pin')E2E.trustStore[peer]={fingerprint:'2'.repeat(64)};
     else if(change==='peer-dispute')E2E.trustStore[peer].keyChanged=true;
     else if(change==='session')E2E.dmSessions[peer]={startEph:'second-session'};
     else {E2E.identityKeys={};E2E._lockGen++;}
     if(change==='device-lock')locked=true;
     if(change==='vault-lock')E2E._serverLocked=true;
     if(change==='account')currentUser='different-reaction-fixture';
     if(change==='connection')ws={};
     return false;
    };
    await sendChatReaction('preview','OrderSealed','a'.repeat(32),'❤️',false,true,7311);
    results[change]={held:journalFinished&&window.reactionRequests.length===start,alerts};
   }
  }finally{
   currentUser=original.user;ws=original.socket;E2E.identityKeys=original.keys;E2E._lockGen=original.gen;
   if(original.session)E2E.dmSessions[peer]=original.session;else delete E2E.dmSessions[peer];
   if(original.trust)E2E.trustStore[peer]=original.trust;else delete E2E.trustStore[peer];
   E2E._serverLocked=original.serverLock;encryptionDeviceLocked=original.deviceLock;
   e2eTargetState=original.mode;journalReaction=original.journal;showToast=original.toast;
  }
  return results;
 })()`);
 ok('the originating phone explains a locally canceled Signal reaction',canceledReactions.identity.held&&
  canceledReactions.identity.alerts.length===1&&canceledReactions.identity.alerts[0].includes('Your encryption identity changed'));
 ok('changing or disputing the contact pin or replacing the session during a reaction journal write prevents handoff',
  ['peer-pin','peer-dispute','session'].every(change=>canceledReactions[change].held&&canceledReactions[change].alerts.length===1&&
   canceledReactions[change].alerts[0].includes('Check this contact')));
 ok('a locked device, locked vault, changed account or replacement connection gets no stale reaction notice',
  ['device-lock','vault-lock','account','connection'].every(change=>canceledReactions[change].held&&!canceledReactions[change].alerts.length));
 ok('an expired plaintext choice closes underneath another dialog and leaves that dialog usable',await ev(`(async()=>{
  const count=_confirmDialogs.length;
  const expiry=customConfirm('Timed consent','Send','Cancel',true,undefined,Date.now()+100);
  const first=_confirmDialogs.at(-1);
  const other=customConfirm('A separate decision','Continue','Cancel');
  const second=_confirmDialogs.at(-1);
  const declined=await expiry;
  const intact=!first.isConnected&&second.isConnected&&_confirmDialogs.at(-1)===second;
  second.querySelectorAll('button')[1].click();
  return !declined&&intact&&await other&&_confirmDialogs.length===count;
 })()`));
}finally{await send('Target.closeTarget',{targetId:reactionTab});}
// Split pane rows belong to their own network: own-nick styling, @/+ prefixes and nick
// highlights come from that conversation, not the one in the main view.
await load(1280,800,false);
const split=await ev(`(()=>{
 setActive('preview','#dev');
 networks.push({config:{id:'lab2',label:'Other',host:'irc.other.test',port:6697,nickname:'phantom'},nick:'phantom',connected:true,registered:true,
  channels:[{name:'#ops',names:['@opsy','+phantom','ghost']}]});
 const ts=Math.floor(Date.now()/1000);
 for(const [i,from,text] of [[1,'phantom','mine'],[2,'opsy','hi Alex and phantom'],[3,'ghost','same nick as main view']])
  getBuf('lab2','#ops').push({id:i,ts:ts+i,from,text,kind:'privmsg'});
 const existing=document.getElementById('split-chat-area');
 const area=existing||document.body.appendChild(Object.assign(document.createElement('div'),{id:'split-chat-area'}));
 const saved=_splitTarget;_splitTarget='lab2/#ops';
 try{
  renderSplitChat();
  const rows=[...area.querySelectorAll('.msg-row')];
  const nick=r=>r.querySelector('.msg-nick');
  return {count:rows.length,ownSelf:nick(rows[0]).classList.contains('nc-self'),ownPfx:nick(rows[0]).querySelector('.nick-pfx')?.textContent,
   opPfx:nick(rows[1]).querySelector('.nick-pfx.op')?.textContent,
   mentions:[...rows[1].querySelectorAll('.msg-body .nick-mention')].map(e=>e.dataset.nick),
   mainNickSelf:nick(rows[2]).classList.contains('nc-self'),mainNickPfx:!!nick(rows[2]).querySelector('.nick-pfx')};
 }finally{_splitTarget=saved;if(existing)area.innerHTML='';else area.remove();networks.splice(networks.findIndex(n=>n.config.id==='lab2'),1);}
})()`);
ok('split pane rows use their own network for self styling, prefixes and nick highlights',
 split.count===3&&split.ownSelf&&split.ownPfx==='+'&&split.opPfx==='@'&&!split.mainNickSelf&&!split.mainNickPfx&&
 JSON.stringify(split.mentions)==='["phantom"]');
if(checks.at(-1).pass===false)console.error(JSON.stringify(split));
await ev(V3_STUB);   // the page was reloaded since
const splitPrivacy=await ev(`(()=>{
 const savedTarget=_splitTarget,savedLock=_deviceLocked;
 const target='#split-fixture', cid='preview', key=bk(cid,target);
 const area=document.getElementById('split-chat-area');
 const ts=Math.floor(Date.now()/1000);
 const chunks=[
  __v3m({id:9001,ts,from:'Alex',kind:'privmsg',encrypted:true,text:'an encrypted '+String.fromCharCode(0x2063)},'sv1',0,2),
  __v3m({id:9002,ts,from:'Alex',kind:'privmsg',encrypted:true,text:'channel message'},'sv1',1,2),
 ];
 try{
  buffers[key]=chunks;
  _splitTarget=cid+'/'+target;
  renderSplitChat();
  const rows=area.querySelectorAll('.msg-row');
  const joined=rows.length===1&&rows[0].querySelector('.msg-body')?.textContent==='an encrypted channel message';
  _deviceLocked=true;
  renderSplitChat();
  const hidden=area.childElementCount===0;
  _deviceLocked=false;
  renderSplitChat();
  const restored=area.querySelectorAll('.msg-row').length>0;
  return {joined,hidden,restored};
 }finally{
  delete buffers[key];
  _splitTarget=savedTarget;_deviceLocked=savedLock;
  renderSplitChat();
 }
})()`);
ok('split view assembles encrypted channel continuations like the main view',splitPrivacy.joined);
ok('split view stays empty while the device is locked and renders again after unlock',splitPrivacy.hidden&&splitPrivacy.restored);
// Opt-in encryption for private messages: the server's policy gates automatic encryption,
// the one-time question shows once (recorded as "off" when shown), and its answers apply.
const optIn=await ev(`(async()=>{
 const saved={wsend,unlock:e2ePromptDeviceUnlock,state:E2E.state,hints:localStorage.getItem(_e2eHintKey()),policy:E2E.dmPolicy,
  kr:E2E._krReceived,ready:E2E.keyReady};
 const sent=[];wsend=f=>{sent.push(f);return true;};let unlocks=0;e2ePromptDeviceUnlock=async()=>{unlocks++;};
 const cid=active.conn_id, peer='optinpeer';
 try{
  E2E._krReceived=true;E2E.keyReady=false;
  const k=_e2eDmKey(peer,cid);
  E2E.state={...(E2E.state||{}),dm:{...(E2E.state?.dm||{}),[k]:{on:1,n:1}},ch:E2E.state?.ch||{}};
  _e2eLsSet(_e2eHintKey(),{dm:[k],ch:[]});
  const before=e2eTargetState(peer,{conn_id:cid}).mode;                  // no policy (older server): unchanged
  e2eOnDmPolicy({enabled:null,asked:true,explicit:[]});
  // C-NEW-1: the server's word alone does not make a chat with encrypted history plain…
  const forged=e2eTargetState(peer,{conn_id:cid}).mode;
  // …and neither does the owner's own "off" (auto-encrypt only decides how chats start)…
  E2E.state.dm['*acct']={off:1,t:Date.now(),n:1};
  const off=e2eTargetState(peer,{conn_id:cid});
  // …while a chat with no encrypted history is ordinary IRC: no unlock, no auto-encryption.
  const fresh='optinfresh', fresh0=e2eTargetState(fresh,{conn_id:cid});
  const conv=_isE2eConversation(fresh,cid), auto=e2eMayAutoEncrypt(fresh,cid);
  e2eOnDmPolicy({enabled:null,asked:true,explicit:[k]});
  const explicit=e2eTargetState(peer,{conn_id:cid}).mode;
  e2eOnDmPolicy({enabled:true,asked:true,explicit:[]});
  const on=e2eTargetState(peer,{conn_id:cid}).mode;
  // The one-time question.
  sent.length=0;
  e2eOnDmPolicy({enabled:null,asked:false,explicit:[]});
  for(let i=0;i<40&&!document.getElementById('e2e-dm-question');i++) await new Promise(r=>setTimeout(r,100));
  const q=document.getElementById('e2e-dm-question');
  const shown={open:!!q,title:q?.querySelector('.modal-title')?.textContent,focus:document.activeElement?.dataset?.choice,
   recorded:JSON.stringify(sent.find(f=>f.type==='e2e_set_dm_policy'))};
  q?.querySelector('[data-choice="off"]').click();
  const closedOff=!document.getElementById('e2e-dm-question')&&E2E.dmPolicy.enabled===false&&unlocks===0;
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[]});
  await new Promise(r=>setTimeout(r,1200));
  const notAgain=!document.getElementById('e2e-dm-question');
  // "Turn on auto-encrypt" saves it and starts setup/unlock on this device.
  sent.length=0;
  e2eOnDmPolicy({enabled:null,asked:false,explicit:[]});
  for(let i=0;i<40&&!document.getElementById('e2e-dm-question');i++) await new Promise(r=>setTimeout(r,100));
  document.querySelector('#e2e-dm-question [data-choice="on"]')?.click();
  await new Promise(r=>setTimeout(r,50));
  const turnedOn=E2E.dmPolicy.enabled===true&&unlocks===1&&sent.some(f=>f.type==='e2e_set_dm_policy'&&f.enabled===true);
  // Setup requests from peers are ignored while off; /encrypt on marks the chat.
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[]});
  sent.length=0;
  E2E.keyReady=true;   // marked once encryption is unlocked (a cancelled setup leaves the chat as it was)
  await handleEncryptCommand(['on',peer],cid,peer);
  const marked=sent.some(f=>f.type==='e2e_set_dm_policy'&&f.explicit_add?.[0]===k);
  return {before,forged,off:off.mode,gated:off.gated,fresh:fresh0.mode,freshGated:fresh0.gated,conv,auto,explicit,on,shown,closedOff,notAgain,turnedOn,marked};
 }finally{
  wsend=saved.wsend;e2ePromptDeviceUnlock=saved.unlock;E2E.state=saved.state;E2E.dmPolicy=saved.policy;E2E._krReceived=saved.kr;E2E.keyReady=saved.ready;
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}
  if(saved.hints===null)localStorage.removeItem(_e2eHintKey());else localStorage.setItem(_e2eHintKey(),saved.hints);
  document.getElementById('e2e-dm-question')?.remove();
 }
})()`);
ok('without a server policy (older server) private-message encryption is unchanged',optIn.before==='blocked');
ok('a server-only "encryption off" does not make a previously encrypted private chat plain (C-NEW-1)',optIn.forged!=='none');
ok('with auto-encrypt turned off by the owner, a previously encrypted private chat stays encrypted',
 optIn.off==='blocked'&&optIn.gated!==true);
ok('with auto-encrypt off, a new private chat is ordinary IRC: no unlock, no auto-encryption',
 optIn.fresh==='none'&&optIn.freshGated===true&&optIn.conv===false&&optIn.auto===false);
ok('a chat encrypted on purpose, or an account with encryption on, keeps encryption',optIn.explicit==='blocked'&&optIn.on==='blocked');
ok('the one-time question shows, with "Keep it off" focused, and is recorded as answered "off" when shown',
 optIn.shown.open&&optIn.shown.title==='🔐 Turn on auto-encrypt?'&&optIn.shown.focus==='off'&&
 optIn.shown.recorded==='{"type":"e2e_set_dm_policy","asked":true,"enabled":false}');
ok('"Keep it off" closes it without any unlock, and it does not come back',optIn.closedOff&&optIn.notAgain);
ok('"Turn on auto-encrypt" saves it and starts setup or unlock on this device',optIn.turnedOn);
ok('/encrypt on <nick> marks that chat as encrypted on purpose',optIn.marked);
if(checks.slice(-7).some(c=>!c.pass))console.error('OPTIN',JSON.stringify(optIn));
// The Encryption panel of a private chat: this chat first (status, one main button, the rest
// folded under "Other ways to encrypt" / "More", Stop last), then "All private chats" (the
// Auto-encrypt switch), then "This browser". And the "not sent" line: short, with buttons,
// once.
const panel=await ev(`(async()=>{
 const saved={state:E2E.state,policy:E2E.dmPolicy,ready:E2E.keyReady,id:E2E.identityReady,boot:E2E._bootPhase,kr:E2E._krReceived,
  wsend,cmd:handleEncryptCommand};
 const cid=active.conn_id, peer='panelpeer', k=_e2eDmKey(peer,cid), sent=[], cmds=[];
 wsend=f=>{sent.push(f);return true;};
 const read=()=>{
  const body=document.getElementById('encrypt-panel-body');
  const shown=b=>!b.closest('details:not([open])');
  const visible=[...body.querySelectorAll('button.encrypt-btn')].filter(shown);
  const name=b=>b.dataset.encryptCmd||b.dataset.encryptFn||'';
  return {titles:[...body.querySelectorAll('.encrypt-section-title')].map(t=>t.textContent),
   status:body.querySelector('.encrypt-status strong')?.textContent||'',
   first:visible.map(name)[0]||'', firstLabel:visible[0]?.querySelector('.encrypt-btn-text')?.childNodes[0]?.textContent.trim()||'',
   folded:[...body.querySelectorAll('details.encrypt-more:not([open]) .encrypt-btn')].map(name),
   more:[...body.querySelectorAll('details.encrypt-more > summary')].map(x=>x.textContent),
   stop:body.querySelectorAll('.encrypt-stop [data-encrypt-cmd=off]').length,
   lastIsStop:!!visible.at(-1)?.closest('.encrypt-stop')||visible.at(-1)?.closest('.encrypt-device-title')!==null,
   switchUnder:body.querySelector('.encrypt-dm-default')?.closest('.encrypt-account')?.querySelector('.encrypt-section-title')?.textContent||'',
   switchCmd:body.querySelector('.encrypt-account .encrypt-btn-cmd')?.textContent||'',
   hints:Object.fromEntries([...body.querySelectorAll('button.encrypt-btn')].map(b=>[name(b),b.querySelector('.encrypt-btn-cmd')?.textContent||''])),
   jargon:/Signal E2E|Shared Key \\(PSK\\)|End E2E Session|Ask to use Signal/.test(body.textContent)};
 };
 try{
  E2E.keyReady=true;E2E.identityReady=true;E2E._bootPhase='ready';E2E._krReceived=true;
  const st=E2E.state||{v:1,seq:1,idfp:'',trust:{},ch:{},dm:{}};
  E2E.state={...st,dm:{...(st.dm||{})},ch:st.ch||{},trust:st.trust||{}};
  delete E2E.state.dm[k];
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});
  setActive(cid,peer);
  showEncryptPanel();
  await new Promise(r=>setTimeout(r,50));
  const plain=read();
  // Encrypted on purpose, not set up yet (what a chat looked like when its messages were refused).
  E2E.state.dm[k]={x:1,n:1};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[k],plain:[]});
  showEncryptPanel();
  await new Promise(r=>setTimeout(r,50));
  const pending=read();
  // Every button runs exactly the command shown under it.
  const ran=[];
  handleEncryptCommand=async(args)=>{ran.push('/encrypt '+args.join(' '));};
  const savedConfirm=customConfirm; customConfirm=async()=>true;   // "Stop encrypting" asks first
  const clicked=[...document.querySelectorAll('#encrypt-panel-body button.encrypt-btn[data-encrypt-cmd]')]
   .filter(b=>b.querySelector('.encrypt-btn-cmd')).map(b=>{ b.click(); return b.querySelector('.encrypt-btn-cmd').textContent; });
  await new Promise(r=>setTimeout(r,50));
  handleEncryptCommand=saved.cmd; customConfirm=savedConfirm;
  closeEncryptPanel();
  // The "not sent" line.
  handleEncryptCommand=async(...a)=>{cmds.push(a[0].join(' '));};
  const reason="Encryption is on for this chat but isn't set up. Your draft is still here. Use /encrypt on "+peer+" to set it up, or /encrypt off "+peer+" to chat without encryption.";
  _notSentNotice(cid,peer,reason);
  _notSentNotice(cid,peer,reason);
  await new Promise(r=>setTimeout(r,50));
  const lines=getBuf(cid,peer).filter(m=>m._notSent).map(m=>m.text);
  const row=[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes('🔒 Not sent.')).at(-1);
  const buttons=row?[...row.querySelectorAll('button')].map(b=>b.textContent):[];
  const details=row?.querySelector('.not-sent-details');
  const hiddenFirst=!!details?.hidden;
  row?.querySelector('button:last-of-type')?.click();
  const shownAfter=details&&!details.hidden&&details.textContent.includes('/encrypt off '+peer);
  [...(row?.querySelectorAll('button')||[])].find(b=>b.textContent==='Set up encryption')?.click();
  await new Promise(r=>setTimeout(r,20));
  // Another person's nick in the reason (a nick only linked to a contact): no buttons for it.
  _notSentNotice(cid,peer,'Nothing was sent. Use /encrypt off someoneelse to send to someoneelse.');
  await new Promise(r=>setTimeout(r,50));
  const other=[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes('🔒 Not sent.'));
  const otherButtons=other.length===1?[...other[0].querySelectorAll('button')].map(b=>b.textContent):null;
  return {plain,pending,lines,buttons,hiddenFirst,shownAfter,cmds,otherButtons,clicked,ran};
 }finally{
  wsend=saved.wsend;handleEncryptCommand=saved.cmd;E2E.state=saved.state;E2E.dmPolicy=saved.policy;E2E.keyReady=saved.ready;E2E.identityReady=saved.id;
  E2E._bootPhase=saved.boot;E2E._krReceived=saved.kr;
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}
  closeEncryptPanel();setActive('preview','#dev');
 }
})()`);
ok('Encryption panel (private chat): "This chat" first, then "All private chats" with the Auto-encrypt switch, then "This browser"',
 panel.plain.titles.join('|')==='This chat|All private chats|This browser'&&panel.plain.switchUnder==='All private chats');
ok('Encryption panel, not encrypted: one main button "Encrypt this chat"; shared keys and "ask them" folded under "Other ways to encrypt"; no jargon',
 panel.plain.status==='Not encrypted'&&panel.plain.first==='on'&&panel.plain.firstLabel==='Encrypt this chat'&&
 panel.plain.more.join('|')==='Other ways to encrypt'&&['keygen','importKey'].every(x=>panel.plain.folded.includes(x))&&
 panel.plain.stop===0&&!panel.plain.jargon);
ok('Encryption panel, encrypted on purpose but not set up: says so, "Set up encryption" first, "Stop encrypting this chat" last',
 panel.pending.status==='Encryption on, not set up yet'&&panel.pending.first==='on'&&panel.pending.stop===1&&!panel.pending.jargon);
ok('Encryption panel buttons show their /encrypt command (and the switch its own)',
 panel.plain.hints.on==='/encrypt on panelpeer'&&panel.plain.hints.keygen==='/encrypt keygen'&&panel.plain.hints.importKey==='/encrypt add <32 words> [scope:code]'&&
 panel.plain.hints['suggest-signal']==='/encrypt suggest-signal'&&panel.pending.hints.off==='/encrypt off panelpeer'&&
 panel.plain.switchCmd==='/encrypt auto on | off');
ok('every Encryption panel button runs exactly the command shown under it',
 panel.clicked.length>=4&&JSON.stringify(panel.ran)===JSON.stringify(panel.clicked));
ok('"Not sent" line: short, said once (trying again replaces it), with Set up encryption / Details (on/off is in the lock menu and /encrypt)',
 panel.lines.length===1&&panel.lines[0]==="🔒 Not sent. Encryption is on for this chat but isn't set up."&&
 panel.buttons.join('|')==='Set up encryption|Details');
ok('"Not sent" line: Details shows the full reason; Set up encryption runs /encrypt on for this chat',
 panel.hiddenFirst&&panel.shownAfter&&panel.cmds.join('|')==='on panelpeer');
ok('"Not sent" line: no buttons for a command about another nick (only Details)',
 JSON.stringify(panel.otherButtons)==='["Details"]');
if(checks.slice(-8).some(c=>!c.pass))console.error('PANEL',JSON.stringify(panel));
// Audit fixes. The "Not sent" line's "Turn off encryption for <nick>": asks first, never while
// the nick may be someone else (also if that changes while asked), turns encryption off for
// the line's own chat and sends nothing (the message stays for the ordinary Send). The panel:
// its label follows what happens to the next message and the open chat (also after a chat
// switch); a panel left open never acts on another chat; Stop asks first and acts on the chat
// it named even if another chat opens meanwhile; a new chat says auto-encrypt will try first;
// the switch says Saving….
const audit=await ev(`(async()=>{
 const saved={state:E2E.state,policy:E2E.dmPolicy,ready:E2E.keyReady,id:E2E.identityReady,boot:E2E._bootPhase,kr:E2E._krReceived,
  wsend,cmd:handleEncryptCommand,confirm:customConfirm,send:doSend,toast:showToast,hold:_e2eHoldFor,may:e2eMayAutoEncrypt,
  pending:E2E._dmPolicyPending,sessions:{...E2E.dmSessions}};
 const cid=active.conn_id, input=document.getElementById('msg-input');
 const ran=[], toasts=[]; let sends=0, answer=true, duringConfirm=null;
 wsend=()=>true; showToast=t=>toasts.push(t); doSend=async()=>{sends++;};
 customConfirm=async()=>{ if(duringConfirm) duringConfirm(); return answer; };
 handleEncryptCommand=async(args,c,t)=>{ran.push(args.join(' ')+' @'+t);};
 const reason=n=>"Encryption is on for this chat but isn't set up. Your draft is still here. Use /encrypt on "+n+" to set it up, or /encrypt off "+n+" to chat without encryption.";
 const rowOf=()=>[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes('🔒 Not sent.')).at(-1);
 const labels=()=>{const r=rowOf();return r?[...r.querySelectorAll('button')].map(b=>b.textContent):[];};
 const click=async l=>{[...(rowOf()?.querySelectorAll('button')||[])].find(b=>b.textContent===l)?.click();await new Promise(r=>setTimeout(r,30));};
 try{
  E2E.keyReady=true;E2E.identityReady=true;E2E._bootPhase='ready';E2E._krReceived=true;
  const st=E2E.state||{v:1,seq:1,idfp:'',trust:{},ch:{},dm:{}};
  E2E.state={...st,dm:{...(st.dm||{})},ch:st.ch||{},trust:st.trust||{}};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});
  // The line, the first time, in a fresh chat: no way to turn encryption off from it.
  setActive(cid,'linepeer'); input.value='my message';
  _notSentNotice(cid,'linepeer',reason('linepeer'));
  await new Promise(r=>setTimeout(r,30));
  const first=labels();
  // The panel: a saved session whose messages go out unencrypted is "Not encrypted".
  const pk=_e2eDmKey('panelpeer2',cid);
  E2E.state.dm[pk]={on:1,po:1,n:3}; E2E.dmSessions[pk]={CKs:1,DHr:1,connId:cid,startEph:'e1'};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[pk]});
  setActive(cid,'panelpeer2'); showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  const body=document.getElementById('encrypt-panel-body');
  const plainSession={status:body.querySelector('.encrypt-status strong')?.textContent||'',
   encryptedWord:/Encrypted with Signal|Only you and/.test(body.textContent),first:body.querySelector('.encrypt-actions button.encrypt-btn')?.dataset.encryptCmd||''};
  // A click on a panel left open while another chat opened: nothing happens to the new chat.
  ran.length=0;
  setActive(cid,'#dev');
  body.querySelector('button.encrypt-btn[data-encrypt-cmd]')?.click();
  await new Promise(r=>setTimeout(r,40));
  const stale={ran:[...ran],toast:toasts.at(-1)||'',title:document.getElementById('encrypt-panel-title').textContent};
  // A chat switch on its own redraws the open panel for the chat now open.
  setActive(cid,'panelpeer2'); await new Promise(r=>setTimeout(r,40));
  const switched=document.getElementById('encrypt-panel-title').textContent;
  // The open panel follows a change made elsewhere.
  delete E2E.state.dm[pk].po; e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});
  updateE2EIndicator('panelpeer2'); await new Promise(r=>setTimeout(r,40));
  const followed=body.querySelector('.encrypt-status strong')?.textContent||'';
  closeEncryptPanel();
  // Stop asks first, and acts on the chat it named even if a notification opens another chat meanwhile.
  const sk=_e2eDmKey('stoppeer',cid);
  E2E.state.dm[sk]={x:1,n:1};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[sk],plain:[]});
  setActive(cid,'stoppeer'); showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  ran.length=0; answer=false;
  document.querySelector('#encrypt-panel-body .encrypt-stop [data-encrypt-cmd=off]')?.click(); await new Promise(r=>setTimeout(r,30));
  const stopCancelled=ran.length;
  // The nick comes into doubt (its key changed) while the question is open: nothing changes.
  answer=true; duringConfirm=()=>{ E2E.trustStore[sk]={fingerprint:'old',keyChanged:true,pendingFingerprint:'new'}; };
  document.querySelector('#encrypt-panel-body .encrypt-stop [data-encrypt-cmd=off]')?.click(); await new Promise(r=>setTimeout(r,40));
  duringConfirm=null; delete E2E.trustStore[sk];
  const stopDoubt={ran:ran.length,toast:toasts.at(-1)||''};
  showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  // (A message waiting to be sent in that chat: its wait ends, it does not go out by itself.)
  _composerSendAttempt={connId:cid,target:'stoppeer',user:currentUser,token:sessionToken,draft:'waiting text'};
  answer=true; duringConfirm=()=>{ setActive(cid,'#dev'); };
  document.querySelector('#encrypt-panel-body .encrypt-stop [data-encrypt-cmd=off]')?.click(); await new Promise(r=>setTimeout(r,60));
  duringConfirm=null;
  const stopRace=[...ran], waitingEnded=_composerSendAttempt===null;
  // The real nick "status": its identity doubt counts too.
  const statusKey=_e2eDmKey('status',cid);
  E2E.trustStore[statusKey]={fingerprint:'old',keyChanged:true};
  const statusDoubt=_encryptIdentityDoubt({conn_id:cid,target:_STATUS_NICK_Q})&&!_encryptIdentityDoubt({conn_id:cid,target:'status'});
  delete E2E.trustStore[statusKey];
  closeEncryptPanel();
  // A new chat while auto-encrypt would try first.
  e2eMayAutoEncrypt=(t)=>String(t).toLowerCase()==='newpeer';
  setActive(cid,'newpeer'); showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  const fresh=document.querySelector('#encrypt-panel-body .encrypt-status strong')?.textContent||'';
  e2eMayAutoEncrypt=saved.may;
  // The switch while its change is not saved yet.
  E2E._dmPolicyPending={user:_e2eUser(),change:{enabled:true,asked:true},sent:true,timer:0};
  _e2eRefreshDmPolicyControl();
  const saving=document.querySelector('#encrypt-panel-body .encrypt-dm-sub')?.textContent||'';
  E2E._dmPolicyPending=saved.pending;
  closeEncryptPanel();
  return {first,plainSession,stale,switched,followed,stopCancelled,stopDoubt,stopRace,waitingEnded,statusDoubt,fresh,saving};
 }finally{
  wsend=saved.wsend;handleEncryptCommand=saved.cmd;customConfirm=saved.confirm;doSend=saved.send;showToast=saved.toast;
  _e2eHoldFor=saved.hold;e2eMayAutoEncrypt=saved.may;E2E._dmPolicyPending=saved.pending;
  E2E.dmSessions=saved.sessions;E2E.state=saved.state;E2E.dmPolicy=saved.policy;E2E.keyReady=saved.ready;E2E.identityReady=saved.id;
  E2E._bootPhase=saved.boot;E2E._krReceived=saved.kr;input.value='';
  closeEncryptPanel();setActive('preview','#dev');
 }
})()`);
ok('"Not sent" line has no way to turn encryption off (that is the lock menu and /encrypt)',audit.first.join('|')==='Set up encryption|Details');
ok('Encryption panel never says "Encrypted" for a chat whose messages go out unencrypted',
 audit.plainSession.status==='Not encrypted'&&!audit.plainSession.encryptedWord&&audit.plainSession.first==='on');
ok('Encryption panel left open on one chat does nothing to the chat opened meanwhile',
 audit.stale.ran.length===0&&audit.stale.title==='Encryption — #dev');
ok('an open Encryption panel is redrawn for the chat a switch opens',audit.switched==='Encryption — panelpeer2');
ok('an open Encryption panel follows a change made elsewhere',audit.followed!=='Not encrypted'&&audit.followed!=='');
ok('"Stop encrypting this chat" asks first; confirmed, it acts on the chat it named even if another chat opened meanwhile',
 audit.stopCancelled===0&&audit.stopRace.join('|')==='off stoppeer @stoppeer');
ok('"Stop encrypting this chat": a nick that comes into doubt while asked changes nothing',audit.stopDoubt.ran===0&&/can't confirm who|identity changed while you were asked/.test(audit.stopDoubt.toast));
ok('"Stop encrypting this chat": a message waiting to be sent in that chat does not go out by itself',audit.waitingEnded);
ok('the real nick "status" gets the identity check (the server window does not)',audit.statusDoubt);
ok('a new chat while auto-encrypt will try first says "Not encrypted yet"',audit.fresh==='Not encrypted yet');
ok('the Auto-encrypt switch says "Saving…" until the server has the change',audit.saving==='Saving…');
if(checks.slice(-11).some(c=>!c.pass))console.error('AUDIT',JSON.stringify(audit));
// Fifth review: a line to several nicks never goes in clear to a pinned contact without a
// session; the lock starts a first encrypted chat on a browser that never set up encryption;
// a refused /msg to someone else gets help and buttons about that person, not the open chat.
const round6=await ev(`(async()=>{
 const saved={state:E2E.state,policy:E2E.dmPolicy,ready:E2E.keyReady,id:E2E.identityReady,boot:E2E._bootPhase,kr:E2E._krReceived,
  wsend,cmd:handleEncryptCommand,trust:{...E2E.trustStore}};
 const cid=active.conn_id, sent=[], cmds=[];
 wsend=f=>{sent.push(f);return true;};
 try{
  E2E.keyReady=true;E2E.identityReady=true;E2E._bootPhase='ready';E2E._krReceived=true;
  const st=E2E.state||{v:1,seq:1,idfp:'',trust:{},ch:{},dm:{}};
  E2E.state={...st,dm:{...(st.dm||{})},ch:st.ch||{},trust:st.trust||{}};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});
  E2E.trustStore[_e2eDmKey('pinpeer',cid)]={fingerprint:'fp-pin'};
  setActive(cid,'#dev');
  const ok=await _e2eSendToTargets(cid,'PRIVMSG','pinpeer,otherpeer','hello both',{approval:{view:{conn_id:cid,target:'#dev'}}});
  const multi={ok,plainSent:sent.some(f=>f.type==='send'&&/PRIVMSG (pinpeer|otherpeer) /.test(f.raw||''))};
  // The lock on a browser that never set up encryption, auto-encrypt off.
  E2E.keyReady=false;
  setActive(cid,'newcontact'); showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  const lockBtn=document.querySelector('#encrypt-panel-body [data-encrypt-cmd=on]');
  const lock={cmd:lockBtn?.dataset.encryptCmd||'',hint:lockBtn?.querySelector('.encrypt-btn-cmd')?.textContent||''};
  closeEncryptPanel(); E2E.keyReady=true;
  // A /msg to bobpeer refused while the chat with alicepeer is open.
  setActive(cid,'alicepeer');
  handleEncryptCommand=async(args)=>{cmds.push(args.join(' '));};
  _e2eBlockedWarn({e2eBlocked:true,reason:"Encryption is on for this chat but isn't set up. Your draft is still here. Use /encrypt on bobpeer to set it up, or /encrypt off bobpeer to chat without encryption."},
   {conn_id:cid,target:'alicepeer'},currentUser,{connId:cid,target:'alicepeer',user:currentUser,recipient:'bobpeer'});
  await new Promise(r=>setTimeout(r,30));
  const row=[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes('🔒 Not sent.')).at(-1);
  [...(row?.querySelectorAll('button')||[])].find(b=>b.textContent==='Set up encryption')?.click();
  await new Promise(r=>setTimeout(r,30));
  const line=getBuf(cid,'alicepeer').filter(m=>m._notSent).at(-1);
  const msgTo={buttons:row?[...row.querySelectorAll('button')].map(b=>b.textContent):[],cmds:[...cmds],fixTarget:line?.e2eFixTarget||null};
  return {multi,lock,msgTo};
 }finally{
  wsend=saved.wsend;handleEncryptCommand=saved.cmd;E2E.trustStore=saved.trust;
  E2E.state=saved.state;E2E.dmPolicy=saved.policy;E2E.keyReady=saved.ready;E2E.identityReady=saved.id;E2E._bootPhase=saved.boot;E2E._krReceived=saved.kr;
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}
  closeEncryptPanel();setActive('preview','#dev');
 }
})()`);
ok('a line to several nicks is not sent when one is a pinned contact without a session (nothing goes out in clear)',
 round6.multi.ok===false&&!round6.multi.plainSent);
ok('the lock offers "Encrypt this chat" on a browser that never set up encryption (auto-encrypt off)',
 round6.lock.cmd==='on'&&round6.lock.hint==='/encrypt on newcontact');
ok('a refused /msg to someone else: its line\'s Set up encryption acts on that person',
 round6.msgTo.buttons.includes('Set up encryption')&&round6.msgTo.cmds.join('|')==='on bobpeer'&&(round6.msgTo.fixTarget===null||round6.msgTo.fixTarget==='bobpeer'));
if(checks.slice(-3).some(c=>!c.pass))console.error('ROUND6',JSON.stringify(round6));
// Sixth review: a queued line to several nicks never leaves in clear to a pinned contact
// without a session (also the real nick "status").
const round7=await ev(`(()=>{
 const saved={trust:{...E2E.trustStore},ready:E2E.keyReady};
 const cid=active.conn_id;
 try{
  E2E.keyReady=true;
  E2E.trustStore[_e2eDmKey('status',cid)]={fingerprint:'fp-status'};
  const v=_queuedPlainVerdict({type:'send',conn_id:cid,raw:'PRIVMSG otherpeer,status :hello both'});
  const one=_queuedPlainVerdict({type:'send',conn_id:cid,raw:'PRIVMSG otherpeer :hello'});
  // The same group send after it was split into one line per nick.
  const split={type:'send',conn_id:cid,raw:'PRIVMSG status :hello both'}; _groupPlainFrames.add(split);
  const splitV=_queuedPlainVerdict(split);
  const alone=_queuedPlainVerdict({type:'send',conn_id:cid,raw:'PRIVMSG status :hello'});
  return {refused:!!v?.refuse,target:v?.target||'',restore:!!v?.restoreDraft,one,split:!!splitV?.refuse,alone:alone?.refuse?'refused':alone};
 }finally{ E2E.trustStore=saved.trust; E2E.keyReady=saved.ready; }
})()`);
ok('a queued line to several nicks is refused when one is a pinned contact (the real nick "status" too); the draft comes back',
 round7.refused&&round7.target==='status'&&round7.restore&&round7.one==='send');
ok('…also once that group send was split into one line per nick (a line to that contact alone takes the usual checks)',
 round7.split&&round7.alone!=='refused');
if(checks.slice(-2).some(c=>!c.pass))console.error('ROUND7',JSON.stringify(round7));
// A tapped notification on an iPhone: the app comes to the front before the service worker has
// recorded the click, and its postMessage is lost. The app keeps looking for a few seconds and
// opens the conversation the notification was about (a new private message here).
const notifTap=await ev(`(async()=>{
  setActive('preview','#dev');
  const before=active.target;
  document.dispatchEvent(new Event('visibilitychange'));
  await new Promise(r=>setTimeout(r,500));
  const cache=await caches.open('cryptirc-notif-intent');
  await cache.put('/__notif_click__',new Response(JSON.stringify({type:'notification_click',conn_id:'preview',target:'tapnewperson',ts:Math.floor(Date.now()/1000),from:'tapnewperson',t:Date.now()}),{headers:{'Content-Type':'application/json'}}));
  await new Promise(r=>setTimeout(r,2500));
  const after=active&&active.target, left=!!(await cache.match('/__notif_click__'));
  setActive('preview','#dev');
  return {before,after,left};
})()`);
ok('a tapped notification opens its conversation even when the iPhone wakes the app before the click is recorded',
 notifTap.before==='#dev'&&notifTap.after==='tapnewperson'&&!notifTap.left);
if(!checks.at(-1).pass)console.error('NOTIFTAP',JSON.stringify(notifTap));
// The app already open on screen: a notification is shown, the banner is tapped, and the
// service worker's message to the open page is lost (no visibility change either). The page
// watches for taps for a minute after a notification and opens the chat; the BroadcastChannel
// copy of a tap opens it too, once.
const notifOpen=await ev(`(async()=>{
  setActive('preview','#dev');
  // (This window is the one you are looking at: the tap is for it.)
  const hf=document.hasFocus; document.hasFocus=()=>true;
  _watchNotifTaps(5000);
  const cache=await caches.open('cryptirc-notif-intent'), t=Date.now();
  await cache.put('/__notif_click__/'+t,new Response(JSON.stringify({type:'notification_click',conn_id:'preview',target:'openapptap',ts:Math.floor(t/1000),from:'openapptap',t}),{headers:{'Content-Type':'application/json'}}));
  await new Promise(r=>setTimeout(r,2600));
  const viaWatch=active&&active.target;
  setActive('preview','#dev');
  // (The copy is followed by the window the tap brought up: this one, focused.)
  const bc=new BroadcastChannel('cryptirc-notif');
  bc.postMessage({type:'notification_click',conn_id:'preview',target:'bctap',ts:Math.floor(Date.now()/1000),from:'bctap',t:t+5});
  await new Promise(r=>setTimeout(r,800));
  const viaBc=active&&active.target;
  setActive('preview','#dev');
  bc.postMessage({type:'notification_click',conn_id:'preview',target:'bctap',ts:Math.floor(Date.now()/1000),from:'bctap',t:t+5});
  await new Promise(r=>setTimeout(r,800));
  const again=active&&active.target; bc.close(); document.hasFocus=hf;
  return {viaWatch,viaBc,again};
})()`);
ok('a tapped notification opens its chat with the app already open (message lost: the record is watched for); a second channel copy opens it once',
 notifOpen.viaWatch==='openapptap'&&notifOpen.viaBc==='bctap'&&notifOpen.again==='#dev');
if(!checks.at(-1).pass)console.error('NOTIFOPEN',JSON.stringify(notifOpen));
// The audit's two high findings. (1) A tap for a message newer than what the chat has loaded
// (it is still being caught up) waits in the live chat: no frozen "older history" view, and the
// message and later replies show when they arrive. (2) A tap while the device is locked is kept
// and followed after unlocking.
const tapLive=await ev(`(async()=>{
  const cid='preview', nick='taplate', now=Math.floor(Date.now()/1000);
  addMessage(cid,nick,{ts:now-3600,from:nick,text:'an older line',kind:'privmsg',id:7001});
  setActive(cid,'#dev');
  jumpToMessage(cid,nick,now,nick,undefined,{live:true});   // a notification tap
  await new Promise(r=>setTimeout(r,400));
  const opened=active&&active.target, frozen=!!_historyView;
  addMessage(cid,nick,{ts:now,from:nick,text:'the new message',kind:'privmsg',id:7002});
  addMessage(cid,nick,{ts:now+5,from:nick,text:'a reply after it',kind:'privmsg',id:7003});
  await new Promise(r=>setTimeout(r,600));
  const shown=getBuf(cid,nick).map(m=>m.text);
  setActive(cid,'#dev');
  // locked
  const saved=encryptionDeviceLocked; encryptionDeviceLocked=()=>true;
  try{ jumpToMessage(cid,'taplocked',now,'taplocked',undefined,{live:true}); }finally{}
  const whileLocked=active&&active.target, kept=!!_pendingNotifNav;
  encryptionDeviceLocked=saved;
  _drainPendingNotifNav();
  await new Promise(r=>setTimeout(r,200));
  const afterUnlock=active&&active.target;
  setActive(cid,'#dev');
  return {opened,frozen,shown,whileLocked,kept,afterUnlock};
})()`);
ok('a tap for a message not loaded yet opens the live chat (no frozen history view); it and later replies show',
 tapLive.opened==='taplate'&&!tapLive.frozen&&tapLive.shown.includes('the new message')&&tapLive.shown.includes('a reply after it'));
ok('a tap while locked is kept and followed after unlocking',tapLive.whileLocked==='#dev'&&tapLive.kept&&tapLive.afterUnlock==='taplocked');
if(checks.slice(-2).some(c=>!c.pass))console.error('TAPLIVE',JSON.stringify(tapLive));
// Codex notification audit (highs): a tap newer than an older-history window of that chat goes
// to the live chat; a window you are not looking at (or a pop-out) never takes a tap's record;
// locking takes message notifications off the screen.
const tapAudit=await ev(`(async()=>{
  const cid='preview', nick='taphist', now=Math.floor(Date.now()/1000);
  addMessage(cid,nick,{ts:now-7200,from:nick,text:'two hours ago',kind:'privmsg',id:7101});
  setActive(cid,nick);
  _enterHistoryView(cid,nick);   // as an earlier tap or search leaves it
  jumpToMessage(cid,nick,now,nick,undefined,{live:true});
  await new Promise(r=>setTimeout(r,300));
  const live=!_historyView;
  setActive(cid,'#dev');
  // a page you are not looking at leaves the record for the window the tap brought up
  const cache=await caches.open('cryptirc-notif-intent'), t=Date.now();
  await cache.put('/__notif_click__/'+t,new Response(JSON.stringify({type:'notification_click',conn_id:cid,target:'tapother',ts:now,from:'tapother',t}),{headers:{'Content-Type':'application/json'}}));
  const hf=document.hasFocus, tc=_touchOnly; document.hasFocus=()=>false;
  await _readNotifClickCacheOnce();
  const notTaken=active.target==='#dev'&&!!(await cache.match('/__notif_click__/'+t));
  document.hasFocus=hf; await cache.delete('/__notif_click__/'+t);
  // locking closes the message notifications already shown
  const closed=[]; const sr=swRegistration;
  swRegistration={getNotifications:async()=>[{tag:'cryptirc:'+cid+':bob',close(){closed.push(this.tag);}},{tag:'other',close(){closed.push('other');}}]};
  await _closeMessageNotifications(); swRegistration=sr;
  // a Search / Notices jump (not a tap) to a line inside the loaded range that is missing still
  // loads it from history
  const saved=_replaceHistoryWindow, sws=ws; let asked=false; _replaceHistoryWindow=(c,t,f)=>{asked=true;return true;}; ws={readyState:1,send(){}};
  addMessage(cid,'tapsearch',{ts:now-600,from:'tapsearch',text:'a',kind:'privmsg',id:7201});
  addMessage(cid,'tapsearch',{ts:now-60,from:'tapsearch',text:'b',kind:'privmsg',id:7202});
  jumpToMessage(cid,'tapsearch',now-300,'tapsearch');
  await new Promise(r=>setTimeout(r,800)); _replaceHistoryWindow=saved; ws=sws; setActive(cid,'#dev');
  // turning auto-lock on takes readable previews off and leaves "Unlock CryptIRC" alerts (unread)
  const closed2=[];
  swRegistration={getNotifications:async()=>[{tag:'cryptirc:'+cid+':bob',body:'hi there',close(){closed2.push('preview');}},
    {tag:'cryptirc:'+cid+':amy',body:'\u{1F512} Unlock CryptIRC to read this message',close(){closed2.push('locked');}},
    {tag:'cryptirc:'+cid+':cy',body:'Encrypted message',close(){closed2.push('encrypted');}},
    {tag:'cryptirc:'+cid+':dee',body:'x',data:{hasText:false},close(){closed2.push('marked');}}]};
  await _closeMessageNotifications(true);
  // a chat's alerts stay while it shows an older-history window; they go once it shows live
  const closed3=[];
  swRegistration={getNotifications:async()=>[{tag:'cryptirc:'+cid+':taphist2',data:{conn_id:cid,target:'taphist2'},close(){closed3.push('h');}}]};
  addMessage(cid,'taphist2',{ts:now-900,from:'taphist2',text:'x',kind:'privmsg',id:7301});
  const hf3=document.hasFocus; document.hasFocus=()=>true;
  setActive(cid,'taphist2'); _enterHistoryView(cid,'taphist2');
  await new Promise(r=>setTimeout(r,50)); closed3.length=0;   // (opening the chat live took it off: fine)
  await _clearChatNotifications(cid,'taphist2'); const whileHistory=closed3.length;
  _exitHistoryView(); await _clearChatNotifications(cid,'taphist2');
  // a computer left alone (idle): the chat's alerts stay for when you are back
  const closed4=[]; swRegistration={getNotifications:async()=>[{tag:'cryptirc:'+cid+':taphist2',data:{conn_id:cid,target:'taphist2'},close(){closed4.push('h');}}]};
  const wasIdle=_isIdle; _isIdle=true;   // (this headless browser is a computer: _touchOnly is false)
  await _clearChatNotifications(cid,'taphist2'); const idleKept=!_touchOnly&&closed4.length===0;
  _isIdle=wasIdle;
  document.hasFocus=hf3; swRegistration=sr; setActive(cid,'#dev');
  // the page's own notifications: marked by message type; a lock that came in by posting time counts
  const posted=[], origN=window.Notification, al=localStorage.getItem('cryptirc_vault_autolock');
  try{
    Object.defineProperty(window,'Notification',{value:{permission:'granted'},configurable:true,writable:true});
    swRegistration={showNotification:async(t,o)=>{posted.push(o);},getNotifications:async()=>[]};
    localStorage.setItem('cryptirc_vault_autolock','0');
    await _showChatNotification('DM from x','hello',{conn_id:cid,target:'x',ts:now,from:'x'});
    await _showChatNotification('DM from y','Encrypted message',{conn_id:cid,target:'y',ts:now,from:'y',enc:true});
    localStorage.setItem('cryptirc_vault_autolock','5');
    await _showChatNotification('DM from z','late text',{conn_id:cid,target:'z',ts:now,from:'z'});
  }finally{
    Object.defineProperty(window,'Notification',{value:origN,configurable:true,writable:true});
    if(al==null) localStorage.removeItem('cryptirc_vault_autolock'); else localStorage.setItem('cryptirc_vault_autolock',al);
    swRegistration=sr;
  }
  const marks=posted.map(o=>[o.body,o.data.hasText,'enc' in o.data]);
  // A tap waits while a window with unsaved work is open, then opens its chat once it closes;
  // a window with nothing to lose is closed by the tap.
  setActive(cid,'#dev');
  let safeClosed=false; _overlayOpen('notifModal',()=>{safeClosed=true;_overlayClose('notifModal');});
  _overlayOpen('notepad',()=>{});
  let ran=false; _closeCoveringPanels(); _afterCoverGone(()=>{ran=true;});
  const waited=!ran&&safeClosed;
  _overlayClose('notepad'); await new Promise(r=>setTimeout(r,450));   // (the tap runs a moment after: _runWaitingTap)
  const tapWait={waited,ranAfter:ran};
  // Alerts: the open chat shown as an older-history window, or behind the lock screen, still
  // alerts; "Notify me for" applies inside the app too.
  const seen=[]; const scn=_showChatNotification, np=_notifPrefs, hf4=document.hasFocus, cfgAp=localStorage.getItem('cryptirc_appearance');
  _showChatNotification=(t,b,m)=>{seen.push(m.target+':'+(b.startsWith('\u{1F512}')?'locked':'text'));};
  document.hasFocus=()=>true;
  const one=(tgt,dm,extra)=>_notifyChatMessage(cid,tgt,{ts:Math.floor(Date.now()/1000),from:'alertp',kind:'privmsg',text:'hi',id:1,...(extra||{})},dm);
  try{
    _notifPrefs={...(np||{}),trigger:'mentions_and_dms'};
    addMessage(cid,'alertp',{ts:now-900,from:'alertp',text:'old',kind:'privmsg',id:7401});
    setActive(cid,'alertp'); one('alertp',true);            // open and live: no alert
    _enterHistoryView(cid,'alertp'); one('alertp',true);    // open, older history: alert
    _exitHistoryView();
    _notifPrefs={...(np||{}),trigger:'mentions_only'}; setActive(cid,'#dev'); one('alertq',true);   // DM, not a mention: none
    _notifPrefs={...(np||{}),trigger:'all_messages'}; one('#other',false);                           // any channel line
  }finally{ _showChatNotification=scn; _notifPrefs=np; document.hasFocus=hf4; setActive(cid,'#dev'); }
  return {live,notTaken,closed,asked,closed2,whileHistory,closed3,marks,idleKept,tapWait,seen};
})()`);
ok('a tap newer than an older-history window opens the live chat',tapAudit.live);
ok('a window you are not looking at leaves a tap for the one the tap brought up',tapAudit.notTaken);
ok('locking takes message notifications off the screen (only CryptIRC chat ones)',JSON.stringify(tapAudit.closed)==='["cryptirc:preview:bob"]');
ok('a Search / Notices jump to a missing line inside the loaded range still loads it from history',tapAudit.asked);
ok('turning auto-lock on takes readable previews off and keeps the unread "Unlock" / "Encrypted message" alerts',JSON.stringify(tapAudit.closed2)==='["preview"]');
ok('a chat showing an older-history window keeps its alerts; showing live takes them off',tapAudit.whileHistory===0&&tapAudit.closed3.length===1);
ok('page notifications: text marked by message type; a lock by posting time leaves no text',JSON.stringify(tapAudit.marks)===JSON.stringify([['hello',true,false],['Encrypted message',false,false],['\u{1F512} Unlock CryptIRC to read this message',false,false]]));
ok('a computer left idle keeps the open chat\'s alerts for when you are back',tapAudit.idleKept);
ok('a tap closes a window with nothing to lose, waits behind one with unsaved work, then opens its chat',tapAudit.tapWait.waited&&tapAudit.tapWait.ranAfter);
ok('alerts: none for the open live chat; one when it shows older history; "Notify me for" applies in the app',JSON.stringify(tapAudit.seen)==='["alertp:text","#other:text"]');
if(checks.slice(-10).some(c=>!c.pass))console.error('TAPAUDIT',JSON.stringify(tapAudit));
// Ninth review: How to fix opens the lock menu instead of running /encrypt off; Stop does
// nothing if another identity was accepted while its question was open; a send to several
// targets blocked by the real nick "status" or a channel gets help about that one.
const round10=await ev(`(async()=>{
 const saved={state:E2E.state,policy:E2E.dmPolicy,ready:E2E.keyReady,id:E2E.identityReady,boot:E2E._bootPhase,kr:E2E._krReceived,
  wsend,cmd:handleEncryptCommand,confirm:customConfirm,trust:{...E2E.trustStore}};
 const cid=active.conn_id, ran=[];
 wsend=()=>true; handleEncryptCommand=async(a,c,t)=>{ran.push(a.join(' ')+' @'+t);};
 try{
  E2E.keyReady=true;E2E.identityReady=true;E2E._bootPhase='ready';E2E._krReceived=true;
  const st=E2E.state||{v:1,seq:1,idfp:'',trust:{},ch:{},dm:{}};
  E2E.state={...st,dm:{...(st.dm||{})},ch:st.ch||{},trust:st.trust||{}};
  const k=_e2eDmKey('fixpeer2',cid);
  E2E.state.dm[k]={x:1,n:1}; E2E.trustStore[k]={fingerprint:'fp-a'};
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[k],plain:[]});
  setActive(cid,'fixpeer2');
  e2eShowFix('peer',cid,'fixpeer2');
  await new Promise(r=>setTimeout(r,50));
  const dlg=document.getElementById('e2e-fix-dialog');
  const runs=[...(dlg?.querySelectorAll('.e2e-fix-cmd')||[])].map(l=>[l.querySelector('code')?.textContent||'',l.querySelector('.e2e-fix-run')?.textContent||'']);
  const offLine=[...(dlg?.querySelectorAll('.e2e-fix-cmd')||[])].find(l=>/^\\/encrypt off/.test(l.querySelector('code')?.textContent||''));
  offLine?.querySelector('.e2e-fix-run')?.click();
  await new Promise(r=>setTimeout(r,50));
  const opened=document.getElementById('encrypt-overlay').classList.contains('show');
  const ranAfterOpen=[...ran];
  closeEncryptPanel(); document.getElementById('e2e-fix-dialog')?.remove();
  // Stop with an identity swapped while asked.
  showEncryptPanel(); await new Promise(r=>setTimeout(r,30));
  ran.length=0;
  customConfirm=async()=>{ E2E.trustStore[k]={fingerprint:'fp-b'}; return true; };
  document.querySelector('#encrypt-panel-body .encrypt-stop [data-encrypt-cmd=off]')?.click(); await new Promise(r=>setTimeout(r,60));
  const swapped=ran.length;
  closeEncryptPanel();
  // Group-send help about the blocking target.
  setActive(cid,'#dev');
  _e2eBlockedWarn({e2eBlocked:true,reason:"Encryption is on for this chat but isn't set up. Use /encrypt on status to set it up."},{conn_id:cid,target:'#dev'},currentUser,null,'status');
  await new Promise(r=>setTimeout(r,30));
  const statusLine=getBuf(cid,'#dev').filter(m=>m._notSent).at(-1);
  return {runs,opened,ranAfterOpen,swapped,statusOn:statusLine?._notSent?.on||null};
 }finally{
  wsend=saved.wsend;handleEncryptCommand=saved.cmd;customConfirm=saved.confirm;E2E.trustStore=saved.trust;
  E2E.state=saved.state;E2E.dmPolicy=saved.policy;E2E.keyReady=saved.ready;E2E.identityReady=saved.id;E2E._bootPhase=saved.boot;E2E._krReceived=saved.kr;
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}
  closeEncryptPanel();document.getElementById('e2e-fix-dialog')?.remove();setActive('preview','#dev');
 }
})()`);
ok('How to fix: a step that turns encryption off opens the lock menu instead of running it',
 round10.runs.some(([c,b])=>/^\/encrypt off/.test(c)&&b==='Open lock menu')&&round10.opened&&round10.ranAfterOpen.length===0);
ok('Stop encrypting does nothing when another identity was accepted while its question was open',round10.swapped===0);
ok('a send to several targets blocked by the real nick "status": its help is about "status"',JSON.stringify(round10.statusOn)==='["on","status"]');
if(checks.slice(-3).some(c=>!c.pass))console.error('ROUND10',JSON.stringify(round10));
// Tenth review: the "status" help from the server window, and one navigation per notification
// tap (the service worker's message and the cache bridge carry the same click id).
const round11=await ev(`(async()=>{
 const cid=active.conn_id;
 setActive(cid,'status');
 _e2eBlockedWarn({e2eBlocked:true,reason:"Encryption is on for this chat but isn't set up. Use /encrypt on status to set it up."},{conn_id:cid,target:'status'},currentUser,null,'status');
 await new Promise(r=>setTimeout(r,30));
 const line=getBuf(cid,'status').filter(m=>m._notSent).at(-1);
 // One tap, delivered both ways.
 setActive(cid,'#dev');
 let navs=0; const orig=jumpToMessage; jumpToMessage=(...a)=>{navs++;return orig(...a);};
 const t=Date.now(), payload={type:'notification_click',conn_id:cid,target:'tapdup',ts:Math.floor(t/1000),from:'tapdup',t};
 const cache=await caches.open('cryptirc-notif-intent');
 await cache.put('/__notif_click__',new Response(JSON.stringify(payload),{headers:{'Content-Type':'application/json'}}));
 await Promise.all([_readNotifClickCache(),_readNotifClickCache()]);
 navigator.serviceWorker.dispatchEvent(new MessageEvent('message',{data:payload}));
 await new Promise(r=>setTimeout(r,300));
 jumpToMessage=orig;
 const at=active.target; setActive('preview','#dev');
 return {statusOn:line?._notSent?.on||null,navs,at};
})()`);
ok('a refusal about the real nick "status" shown in the server window keeps its help',JSON.stringify(round11.statusOn)==='["on","status"]');
ok('one notification tap navigates once (cache read twice and the service worker message)',round11.navs===1&&round11.at==='tapdup');
if(checks.slice(-2).some(c=>!c.pass))console.error('ROUND11',JSON.stringify(round11));
// Eleventh review: a "Not sent" line takes over only a help line about the same person; an
// older tap's record read late does not jump back.
const round12=await ev(`(async()=>{
 const cid=active.conn_id;
 setActive(cid,'bobfold');
 sysMsg(cid,'bobfold','🔧 Bob help.','system',{e2eFixCode:'renamed',e2eFixConn:cid,e2eFixTarget:'bobfold'});
 _notSentNotice(cid,'bobfold','Nothing was sent to carolfold.',null,'carolfold');
 await new Promise(r=>setTimeout(r,30));
 const buf=getBuf(cid,'bobfold');
 const bobHelpKept=buf.some(m=>m.e2eFixCode==='renamed'&&!m._notSent);
 const carolLine=buf.filter(m=>m._notSent).at(-1);
 // Two taps: the newer one followed first (worker message), the older one's record read late.
 setActive(cid,'#dev');
 const t=Date.now();
 navigator.serviceWorker.dispatchEvent(new MessageEvent('message',{data:{type:'notification_click',conn_id:cid,target:'newertap',ts:Math.floor(t/1000),from:'newertap',t:t+5}}));
 await new Promise(r=>setTimeout(r,100));
 const cache=await caches.open('cryptirc-notif-intent');
 await cache.put('/__notif_click__',new Response(JSON.stringify({type:'notification_click',conn_id:cid,target:'oldertap',ts:Math.floor(t/1000),from:'oldertap',t}),{headers:{'Content-Type':'application/json'}}));
 await _readNotifClickCache();
 await new Promise(r=>setTimeout(r,200));
 const at=active.target; setActive('preview','#dev');
 return {bobHelpKept,carolFix:carolLine?.e2eFixCode||null,at};
})()`);
ok('a "Not sent" line about someone else does not take over another person\'s help line',round12.bobHelpKept&&round12.carolFix===null);
ok('an older notification tap read late does not jump back',round12.at==='newertap');
if(checks.slice(-2).some(c=>!c.pass))console.error('ROUND12',JSON.stringify(round12));
// Twelfth review: two refused /msg to different people from one chat keep both lines; each
// notification tap has its own record, and a newer one written during a read is not lost.
const round13=await ev(`(async()=>{
 const cid=active.conn_id;
 setActive(cid,'twolines');
 _notSentNotice(cid,'twolines','Nothing was sent to annaline.',null,'annaline');
 _notSentNotice(cid,'twolines','Nothing was sent to benline.',null,'benline');
 _notSentNotice(cid,'twolines','Nothing was sent to benline again.',null,'benline');
 await new Promise(r=>setTimeout(r,30));
 const lines=getBuf(cid,'twolines').filter(m=>m._notSent).map(m=>m._notSent.about);
 // Per-tap records: an older one and a newer one; the newer is followed, both are taken.
 setActive(cid,'#dev');
 const cache=await caches.open('cryptirc-notif-intent'), t=Date.now();
 for(const [tt,tg] of [[t,'olderrec'],[t+7,'newerrec']])
   await cache.put('/__notif_click__/'+tt,new Response(JSON.stringify({type:'notification_click',conn_id:cid,target:tg,ts:Math.floor(t/1000),from:tg,t:tt}),{headers:{'Content-Type':'application/json'}}));
 await _readNotifClickCache();
 await new Promise(r=>setTimeout(r,200));
 const left=(await cache.keys()).filter(r=>new URL(r.url).pathname.startsWith('/__notif_click__')).length;
 const at=active.target; setActive('preview','#dev');
 return {lines,at,left};
})()`);
ok('two refused /msg to different people from one chat keep a line each (a retry replaces only its own)',JSON.stringify(round13.lines)==='["annaline","benline"]');
ok('per-tap notification records: the newest is followed and every record read is removed',round13.at==='newerrec'&&round13.left===0);
if(checks.slice(-2).some(c=>!c.pass))console.error('ROUND13',JSON.stringify(round13));
// "Fix encryption": every problem text maps to a kind with next steps; the first time it
// hits the open chat a pop-up shows them (Run / Copy), the chat gets a How to fix button,
// and when the other person has to act their steps are sent to them once (fixed notice).
const fix=await ev(`(async()=>{
 const samples={
  locked:'🔐 [encrypted — E2E is locked on this device: /encrypt unlock]',
  identity:'🔐 [message under a CHANGED identity key for bob — not decrypted. Verify it, then /encrypt accept bob]',
  session:'🔐 [not decrypted — Signal session with bob is out of step: /encrypt restart bob]',
  session2:'🔐 Signal message could not be authenticated. To reconnect, use Restart Signal Session in this chat’s encryption menu.',
  session3:'🔐 [decryption failed: OperationError]',
  peer:'bob needs to set up encryption. Send your message when they’re ready.',
  signalOff:'🔐 Signal is off for bob. Run /encrypt on bob if you want to resume encrypted messages.',
  channelKey:'The encryption key for #sec was removed on another device or by the server — run /encrypt off to send unencrypted, or re-add the key',
  update:'🔐 This shared-key message uses an older format and was not opened; the displayed sender is unverified.',
  passing:'E2E keys are still loading — try again in a moment'};
 const kinds=Object.fromEntries(Object.entries(samples).map(([k,t])=>[k,e2eClassifyProblem(t)]));
 const saved={wsend,hec:handleEncryptCommand,unlock:e2ePromptDeviceUnlock,confirm:_e2eKeyCmdConfirm,view:active,copy:copyTextToClipboard};
 const sent=[],ran=[],copied=[];
 wsend=f=>{sent.push(f);return true;};
 handleEncryptCommand=async(args,cid,t)=>{ran.push(args.join(' ')+'@'+t);};
 e2ePromptDeviceUnlock=async()=>{ran.push('unlock');};
 copyTextToClipboard=async t=>{copied.push(t);return true;};
 let confirmAnswer=false;_e2eKeyCmdConfirm=async()=>confirmAnswer;
 localStorage.removeItem(_e2eFixSeenKey());localStorage.removeItem(_e2eFixSentKey());_e2eFixRows.clear();
 const cid=active.conn_id, me=getNick(cid), peer='fixpeer';
 networks.find(n=>n.config.id===cid).connected=true;
 try{
  setActive(cid,peer);await new Promise(r=>setTimeout(r,50));
  e2eReportProblem({cid,target:peer,text:samples.session});
  const d=document.getElementById('e2e-fix-dialog');
  const popup={open:!!d,title:d?.querySelector('.modal-title')?.textContent,
   labels:[...(d?.querySelectorAll('.e2e-fix-label')||[])].map(e=>e.textContent),
   cmds:[...(d?.querySelectorAll('.e2e-fix-cmd code')||[])].map(e=>e.textContent),
   runs:d?.querySelectorAll('.e2e-fix-run').length,focus:document.activeElement?.className,
   sentNote:d?.querySelector('.e2e-fix-sent')?.textContent};
  const notice=sent.filter(f=>f.type==='e2e_send_help');
  d.querySelectorAll('.e2e-fix-copy')[1].click();await new Promise(r=>setTimeout(r,20));
  d.querySelector('.e2e-fix-run').click();await new Promise(r=>setTimeout(r,20));
  const afterRun={closed:!document.getElementById('e2e-fix-dialog'),ran:ran.slice()};
  // The same problem again: no second pop-up, no second notice, no second row (10 min).
  const rowsBefore=getBuf(cid,peer).filter(m=>m.e2eFixCode).length;
  e2eReportProblem({cid,target:peer,text:samples.session2});
  const again={popup:!!document.getElementById('e2e-fix-dialog'),notices:sent.filter(f=>f.type==='e2e_send_help').length,
   rows:getBuf(cid,peer).filter(m=>m.e2eFixCode).length-rowsBefore};
  // The row's How to fix button opens it any time.
  renderChat();await new Promise(r=>setTimeout(r,30));
  const btn=[...document.querySelectorAll('#chat-area .e2e-fix-button')].at(-1);
  btn?.click();
  const reopened=!!document.getElementById('e2e-fix-dialog');
  document.querySelector('#e2e-fix-dialog .btn-save')?.click();
  // A risky step asks first; declining runs nothing.
  e2eShowFix('identity',cid,peer);
  const idCmds=[...document.querySelectorAll('#e2e-fix-dialog .e2e-fix-cmd code')].map(e=>e.textContent);
  ran.length=0;
  document.querySelectorAll('#e2e-fix-dialog .e2e-fix-run')[1].click();await new Promise(r=>setTimeout(r,20));
  const declined={ran:ran.length,open:!!document.getElementById('e2e-fix-dialog')};
  confirmAnswer=true;
  document.querySelectorAll('#e2e-fix-dialog .e2e-fix-run')[1].click();await new Promise(r=>setTimeout(r,20));
  const accepted=ran.slice();
  // Server confirmation shows in the chat.
  e2eOnHelpSent({conn_id:cid,nick:peer,code:'restart',sent:true});
  const sentLine=getBuf(cid,peer).some(m=>m.text===\`📨 Sent \${peer} the steps to fix this on their side.\`);
  // A problem in a chat you are not looking at: a row, no pop-up; a channel never notifies anyone.
  sent.length=0;
  e2eReportProblem({cid,target:'#fixroom',text:samples.channelKey});
  const elsewhere={popup:!!document.getElementById('e2e-fix-dialog'),row:getBuf(cid,'#fixroom').some(m=>m.e2eFixCode==='channel-key'),notices:sent.length};
  // A chat that is not encrypted (you keep encryption off) never gets help pop-ups, lines or notices.
  const savedPolicy=E2E.dmPolicy;
  try{
   E2E.dmPolicy={user:_e2eUser(),enabled:false,asked:true,explicit:[],plain:[]};
   sent.length=0;
   e2eReportProblem({cid,target:'offpeer',text:samples.locked});
   var offPeer={rows:getBuf(cid,'offpeer').filter(m=>m.e2eFixCode).length,popup:!!document.getElementById('e2e-fix-dialog'),notices:sent.length};
  }finally{E2E.dmPolicy=savedPolicy;}
  // Passing states and unknown text do nothing.
  const quiet=getBuf(cid,peer).length;
  e2eReportProblem({cid,target:peer,text:samples.passing});e2eReportProblem({cid,target:peer,text:'hello'});
  const ignored=getBuf(cid,peer).length===quiet;
  return {kinds,popup,notice,copied,afterRun,again,reopened,idCmds,declined,accepted,sentLine,elsewhere,ignored,offPeer,me};
 }finally{
  document.getElementById('e2e-fix-dialog')?.remove();
  wsend=saved.wsend;handleEncryptCommand=saved.hec;e2ePromptDeviceUnlock=saved.unlock;_e2eKeyCmdConfirm=saved.confirm;copyTextToClipboard=saved.copy;
  if(saved.view)setActive(saved.view.conn_id,saved.view.target);
 }
})()`);
ok('encryption problems are sorted into kinds (passing states are not problems)',
 JSON.stringify(fix.kinds)==='{"locked":"locked","identity":"identity","session":"session","session2":"session","session3":"session","peer":"peer","signalOff":"signal-off","channelKey":"channel-key","update":"update","passing":null}');
ok('the first time a problem hits the open chat, a pop-up shows what you do and what they do (Got it focused, so Enter never runs a step)',
 fix.popup.open&&fix.popup.title==='🔧 The encrypted chat with fixpeer needs a restart'&&
 fix.popup.labels.join('|')==='What you do|What fixpeer does'&&
 fix.popup.cmds.join('|')===`/encrypt restart fixpeer|/encrypt restart ${fix.me}`&&fix.popup.runs===1&&fix.popup.focus==='btn-save');
ok('the other person gets their steps automatically, once, as a fixed server notice',
 fix.notice.length===1&&JSON.stringify(fix.notice[0])===JSON.stringify({type:'e2e_send_help',conn_id:fix.notice[0].conn_id,nick:'fixpeer',code:'restart'}));
ok('Copy copies the command; Run runs yours in that chat and closes the pop-up',
 fix.copied.join()===`/encrypt restart ${fix.me}`&&fix.afterRun.closed&&fix.afterRun.ran.join()==='restart fixpeer@fixpeer');
ok('the same problem again does not pop up, notify or add another line; How to fix reopens it',
 !fix.again.popup&&fix.again.notices===1&&fix.again.rows===0&&fix.reopened);
ok('an identity change lists verify, accept and reject; accepting asks first',
 fix.idCmds.join('|')===`/encrypt verify fixpeer|/encrypt accept fixpeer|/encrypt reject fixpeer|/encrypt verify ${fix.me}`&&
 fix.declined.ran===0&&fix.declined.open&&fix.accepted.join()==='accept fixpeer@fixpeer');
ok('a sent notice is confirmed in the chat',fix.sentLine);
ok('a problem in another chat leaves a How to fix line without a pop-up, and channels never notify anyone',
 !fix.elsewhere.popup&&fix.elsewhere.row&&fix.elsewhere.notices===0);
ok('passing states and ordinary text add nothing',fix.ignored);
ok('with encryption kept off, a chat never shows encryption help (no pop-up, line or notice)',
 fix.offPeer.rows===0&&!fix.offPeer.popup&&fix.offPeer.notices===0);
if(checks.slice(-10).some(c=>!c.pass))console.error('FIX',JSON.stringify(fix));
// Both people must accept encryption: the server's "plain" list (they keep it off) makes a
// chat ordinary IRC unless it is encrypted on purpose; an undelivered encrypted message is
// resent normally; your account setting is resent until the server confirms it.
const pair=await ev(`(async()=>{
 const cid=active.conn_id;
 const saved={policy:E2E.dmPolicy,send:_e2eSendToTargets,wsend,ws:typeof ws==='undefined'?undefined:ws,ready:E2E.keyReady,kr:E2E._krReceived,state:E2E.state};
 const resends=[],frames=[];
 _e2eSendToTargets=async(c,verb,to,text)=>{resends.push([verb,to,text]);return true;};
 wsend=f=>{frames.push(f);return true;};
 try{
  E2E._krReceived=true;E2E.keyReady=false;
  const k=_e2eDmKey('pairpeer',cid);
  E2E.state={...(E2E.state||{}),dm:{...(E2E.state?.dm||{}),[k]:{on:1,n:1}},ch:E2E.state?.ch||{}};
  const hints=localStorage.getItem(_e2eHintKey());_e2eLsSet(_e2eHintKey(),{dm:[k],ch:[]});
  saved.hints=hints;
  const pol=(o)=>e2eOnDmPolicy({enabled:true,asked:true,explicit:[],plain:[],...o});
  pol({});
  const bothOn=e2eTargetState('pairpeer',{conn_id:cid}).mode;
  pol({plain:['@'+cid.toLowerCase()+':pairpeer']});
  // C-NEW-1: a chat with encrypted history stays encrypted on the server's word alone…
  const theyOff=e2eTargetState('pairpeer',{conn_id:cid}).mode;
  // …a first contact (no encrypted history) is ordinary IRC.
  pol({plain:['@'+cid.toLowerCase()+':pairnew']});
  const theyOffNew=e2eTargetState('pairnew',{conn_id:cid}).mode;
  pol({plain:['pairpeer'],explicit:[k]});
  const onPurpose=e2eTargetState('pairpeer',{conn_id:cid}).mode;
  // An encrypted message the server did not deliver because they keep encryption off.
  pol({plain:['pairpeer']});
  const dm=_dmTarget('pairpeer'),row={ts:Date.now()/1000|0,from:getNick(cid),text:'hello there',kind:'privmsg',encrypted:true};
  getBuf(cid,dm).push(row);(window._sentMsgs||=[]).push({t:Date.now(),conn:cid,target:dm,text:'[e2edm2]WIRE1',row});
  e2eOnPeerPlain({conn_id:cid,nick:'pairpeer',unsent_wire:'[e2edm2]WIRE1',explicit:false});
  await new Promise(r=>setTimeout(r,20));
  // With encrypted history: held and asked ("send normally" is the user's choice), not resent.
  const resent={gone:!getBuf(cid,dm).includes(row),calls:JSON.stringify(resends),state:row.sendState,
   asked:getBuf(cid,dm).some(m=>m.e2eFixCode==='peer-off')};
  document.getElementById('e2e-fix-dialog')?.remove();
  // First contact: later messages go out normally (a short note says so). The encrypted
  // message itself is NOT sent again in clear by the page (FBL-9-1 / FBL-9-9: the server
  // names the line and the nick): it is marked not sent, and the user sends it again.
  pol({plain:['pairnew']});resends.length=0;
  const dmNew=_dmTarget('pairnew'),rowNew={ts:Date.now()/1000|0,from:getNick(cid),text:'hello new',kind:'privmsg',encrypted:true};
  getBuf(cid,dmNew).push(rowNew);window._sentMsgs.push({t:Date.now(),conn:cid,target:dmNew,text:'[e2edm2]WIRE0',row:rowNew});
  e2eOnPeerPlain({conn_id:cid,nick:'pairnew',unsent_wire:'[e2edm2]WIRE0',explicit:false});
  await new Promise(r=>setTimeout(r,20));
  const resentNew={gone:!getBuf(cid,dmNew).includes(rowNew),calls:JSON.stringify(resends),state:rowNew.sendState,
   info:getBuf(cid,dmNew).some(m=>m.text==='pairnew keeps encryption off, so your messages to pairnew are sent normally.'),
   how:getBuf(cid,dmNew).some(m=>String(m.text||'').includes('was encrypted, so it was not sent')&&String(m.text||'').includes('Restore draft'))};
  // Encrypted on purpose: marked not sent and explained, never resent in the clear.
  const row2={ts:Date.now()/1000|0,from:getNick(cid),text:'secret',kind:'privmsg',encrypted:true};
  getBuf(cid,dm).push(row2);window._sentMsgs.push({t:Date.now(),conn:cid,target:dm,text:'[e2edm2]WIRE2',row:row2});
  resends.length=0;
  pol({plain:['pairpeer'],explicit:[k]});
  e2eOnPeerPlain({conn_id:cid,nick:'pairpeer',unsent_wire:'[e2edm2]WIRE2',explicit:true});
  const purposeful={resends:resends.length,state:row2.sendState,line:getBuf(cid,dm).some(m=>m.e2eFixCode==='peer')};
  document.getElementById('e2e-fix-dialog')?.remove();
  // A chat with a saved session: plain only with proof that the nick's holder has the same
  // identity; a different identity is held and warned about; no proof asks the user.
  const sess={theirIdentityPub:'DHKEY',theirSignPub:'SIGNKEY'};
  pol({plain:[]});E2E.dmSessions[k]=sess;
  const row3={ts:Date.now()/1000|0,from:getNick(cid),text:'proof',kind:'privmsg',encrypted:true};
  getBuf(cid,dm).push(row3);window._sentMsgs.push({t:Date.now(),conn:cid,target:dm,text:'[e2edm2]WIRE3',row:row3});
  resends.length=0;frames.length=0;
  e2eOnPeerPlain({conn_id:cid,nick:'pairpeer',unsent_wire:'[e2edm2]WIRE3',explicit:false,session:true,identity:['DHKEY','SIGNKEY']});
  await new Promise(r=>setTimeout(r,30));
  const proven={plainAdd:frames.some(f=>f.type==='e2e_set_dm_policy'&&(f.plain_add||[]).includes(k)),resent:resends.length,
   asked:getBuf(cid,dm).filter(m=>m.e2eFixCode==='peer-off').length,state:row3.sendState};
  document.getElementById('e2e-fix-dialog')?.remove();
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}   // the server never answers here
  const row4={ts:Date.now()/1000|0,from:getNick(cid),text:'other holder',kind:'privmsg',encrypted:true};
  getBuf(cid,dm).push(row4);window._sentMsgs.push({t:Date.now(),conn:cid,target:dm,text:'[e2edm2]WIRE4',row:row4});
  pol({plain:[]});resends.length=0;
  e2eOnPeerPlain({conn_id:cid,nick:'pairpeer',unsent_wire:'[e2edm2]WIRE4',explicit:false,session:true,identity:['OTHERDH','OTHERSIGN']});
  await new Promise(r=>setTimeout(r,30));
  const impostor={resent:resends.length,state:row4.sendState,line:getBuf(cid,dm).some(m=>m.e2eFixCode==='impostor')};
  document.getElementById('e2e-fix-dialog')?.remove();
  e2eOnPeerPlain({conn_id:cid,nick:'pairpeer',explicit:false,session:true});
  await new Promise(r=>setTimeout(r,30));
  const unproven={line:getBuf(cid,dm).some(m=>m.e2eFixCode==='peer-off'),plain:E2E.dmPolicy.plain.length};
  document.getElementById('e2e-fix-dialog')?.remove();
  delete E2E.dmSessions[k];
  // Saving the account setting: resent after a reconnect until the server has it.
  frames.length=0;
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}   // earlier tests' unconfirmed changes
  pol({enabled:false});
  e2eSetDmPolicy({enabled:true});
  const firstSend=frames.filter(f=>f.type==='e2e_set_dm_policy').length;
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});          // the server's older copy, same connection
  const noDuplicate=frames.filter(f=>f.type==='e2e_set_dm_policy').length===1&&E2E._dmPolicyPending!==null;
  if(typeof ws!=='undefined') ws={readyState:1,fake:true};                // a new connection
  e2eOnDmPolicy({enabled:false,asked:true,explicit:[],plain:[]});          // its login copy still says off
  const resentAfterReconnect=frames.filter(f=>f.type==='e2e_set_dm_policy'&&f.enabled===true).length===2;
  const beforeConfirm={pending:JSON.stringify(E2E._dmPolicyPending&&E2E._dmPolicyPending.change)};
  e2eOnDmPolicy({enabled:true,asked:true,explicit:[],plain:[]});
  const confirmed=E2E._dmPolicyPending===null&&E2E.dmPolicy.enabled===true;
  const dbg=confirmed?null:{beforeConfirm,pending:!!E2E._dmPolicyPending,enabled:E2E.dmPolicy.enabled,user:E2E._dmPolicyPending?.user,me:_e2eUser()};
  return {bothOn,theyOff,theyOffNew,onPurpose,resent,resentNew,purposeful,proven,impostor,unproven,firstSend,noDuplicate,resentAfterReconnect,confirmed,dbg};
 }finally{
  _e2eSendToTargets=saved.send;wsend=saved.wsend;if(saved.ws!==undefined)ws=saved.ws;
  E2E.dmPolicy=saved.policy;E2E.keyReady=saved.ready;E2E._krReceived=saved.kr;E2E.state=saved.state;
  if(saved.hints===null)localStorage.removeItem(_e2eHintKey());else if(saved.hints!==undefined)localStorage.setItem(_e2eHintKey(),saved.hints);
  if(E2E._dmPolicyPending){clearTimeout(E2E._dmPolicyPending.timer);E2E._dmPolicyPending=null;}
 }
})()`);
ok('a private chat encrypts only when both accept it: "they keep it off" makes a first contact ordinary IRC, encrypting on purpose overrides',
 pair.bothOn==='blocked'&&pair.theyOffNew==='none'&&pair.onPurpose==='blocked');
ok('"they keep it off" from the server alone does not make a chat with encrypted history plain (C-NEW-1)',pair.theyOff==='blocked');
ok('an encrypted message the server could not deliver (they keep encryption off) is marked not sent and explained, never resent in clear by itself (first contact too)',
 !pair.resentNew.gone&&pair.resentNew.calls==='[]'&&pair.resentNew.state==='failed'&&pair.resentNew.info&&pair.resentNew.how);
ok('in a chat with encrypted history it is held and the user is asked, never resent in the clear by itself',
 !pair.resent.gone&&pair.resent.calls==='[]'&&pair.resent.state==='failed'&&pair.resent.asked);
ok('in a chat encrypted on purpose it is marked not sent and explained, never resent in the clear',
 pair.purposeful.resends===0&&pair.purposeful.state==='failed'&&pair.purposeful.line);
ok('a chat with a saved session never drops to plain by itself: the same identity asks you, another identity is held and warned, no proof asks you',
 !pair.proven.plainAdd&&pair.proven.resent===0&&pair.proven.asked>0&&pair.proven.state==='failed'&&
 pair.impostor.resent===0&&pair.impostor.state==='failed'&&pair.impostor.line&&pair.unproven.line&&pair.unproven.plain===0);
ok('your encryption setting is resent after a reconnect until the server confirms it',
 pair.firstSend===1&&pair.noDuplicate&&pair.resentAfterReconnect&&pair.confirmed);
if(checks.slice(-5).some(c=>!c.pass))console.error('PAIR',JSON.stringify(pair));
const notepad=await ev(`(async()=>{
 const originalSend=wsend;
 const saves=[];
 let connected=true;
 wsend=frame=>{
  if(frame.type==='save_notepad') saves.push({content:frame.content,connected});
  return connected;
 };
 const open=()=>{showNotepad();return document.getElementById('notepad-area');};
 const load=content=>handleEvent({type:'notepad',content});
 const edit=(ta,value)=>{ta.value=value;ta.dispatchEvent(new Event('input'));};
 try{
  let ta=open();
  const waitsForLoad=ta.readOnly;
  load('A saved note');
  const loaded=!ta.readOnly&&ta.value==='A saved note';
  closeNotepad();
  const noWriteOnClose=saves.length===0;
  saves.length=0;
  ta=open();load('A saved note');
  edit(ta,'');
  load('An earlier snapshot');
  const keepsEdit=ta.value==='';
  closeNotepad();
  const savesClear=saves.length===1&&saves[0].content==='';
  saves.length=0;
  ta=open();load('A saved note');
  connected=false;
  edit(ta,'An offline edit');
  await new Promise(resolve=>setTimeout(resolve,1100));
  const showsFailure=!document.getElementById('notepad-status').textContent.includes('Saved');
  connected=true;
  closeNotepad();
  const retriesOnClose=saves.length===2&&saves[1].connected&&saves[1].content==='An offline edit';
  return {waitsForLoad,loaded,noWriteOnClose,keepsEdit,savesClear,showsFailure,retriesOnClose};
 }finally{closeNotepad();wsend=originalSend;}
})()`);
ok('notepad waits for the initial load before enabling edits',notepad.waitsForLoad&&notepad.loaded);
ok('closing an untouched notepad does not write its loaded snapshot',notepad.noWriteOnClose);
ok('a broadcast snapshot cannot replace an unsaved edit, including clearing the note',notepad.keepsEdit&&notepad.savesClear);
ok('notepad marks a refused socket send and retries the edit on close',notepad.showsFailure&&notepad.retriesOnClose);
const passwordSave=await ev(`(()=>{
 const originalSend=wsend;
 const stored={items:_pwSafe,base:_pwSafeBase,loaded:_pwSafeLoaded,dirty:_pwSafeDirty,user:_pwSafeUser};
 const writes=[];
 let accepted=false;
 wsend=frame=>{
  if(frame.type==='save_passwords'){writes.push(frame);return accepted;}
  return true;
 };
 try{
  _pwSafeUser=currentUser;
  _pwSafe=[{id:'fixture',name:'Fixture',user:'alice',pass:'fixture secret'}];
  _pwSafeBase=null;
  _pwSafeDirty=true;
  handlePasswordSafeData('[]');
  const stillDirty=_pwSafeDirty;
  accepted=true;
  handlePasswordSafeData('[]');
  return {stillDirty,retried:writes.length===2&&writes[0].data===writes[1].data&&!_pwSafeDirty};
 }finally{
  wsend=originalSend;
  _pwSafe=stored.items;_pwSafeBase=stored.base;_pwSafeLoaded=stored.loaded;
  _pwSafeDirty=stored.dirty;_pwSafeUser=stored.user;
 }
})()`);
ok('password safe keeps a rejected socket write dirty and retries the same change',passwordSave.stillDirty&&passwordSave.retried);
ok('fallback news distinguishes Signal encryption from the server-readable unlocked vault',
 (await ev(`NEWS_DEFAULT.posts.some(post=>post.body.some(line=>line.includes('end-to-end encrypted')&&line.includes('server can read while it is unlocked')))`))===true);
// Encrypted reactions made while every browser was away come with history as hidden rows: the
// page asks for them, takes them out of the answer before anything reads it (never a chat row,
// never unread), opens them (here a shared-key one; the crypto is stubbed) and keeps the result
// for the account's other browsers; a result it cannot open lets the reaction itself be opened.
const sealedAway=await ev(`(async()=>{
 const saved={target:e2eTargetState,decrypt:e2eDecryptIncoming,ingress:_e2eCapturePskIngress,attempt:_e2eCapturePskAttempt,
   ws,user:currentUser,authed:_wsAuthed,ready:E2E.keyReady,key:E2E.e2eEncKey};
 const chat='SealedAwayFixture',ref='e'.repeat(32),frames=[],now=Math.floor(Date.now()/1000);
 // (A shared-key reaction's wire as it is shaped: nonce, ciphertext, the time sealed in, scope.)
 const wire='e2r1p:'+'A'.repeat(16)+'.'+'B'.repeat(40)+'.'+(now-20)+'.0', resultKeyPlaceholder={};
 try{
  currentUser='sealed-away-'+crypto.randomUUID(); _wsAuthed=true; E2E.keyReady=true;
  E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(9),'AES-GCM',false,['encrypt','decrypt']);
  reactionSupport('preview',true);
  e2eTargetState=(t,o)=>t===chat?{mode:'psk'}:saved.target(t,o);
  _e2eCapturePskIngress=()=>({}); _e2eCapturePskAttempt=()=>({slots:['fixture-away-slot']});
  E2E.channelKeys['fixture-away-slot']=resultKeyPlaceholder;
  e2eDecryptIncoming=async(from,target,text,opts)=>opts?.reaction&&text===wire?
   {encrypted:true,plaintext:JSON.stringify({v:1,ref,emoji:1,remove:0,s:1}),reactionId:'fixture-away',reactionTime:now-20}:saved.decrypt(from,target,text,opts);
  // (No server here: the chat's shared record is kept in memory.)
  saved.put=sealedRecordPut; saved.load=sealedRecordLoad; window.__recordRows=[];
  sealedRecordPut=async(c,t,entries,rows=[])=>{window.__recordRows.push(...rows);return true;}; sealedRecordLoad=async()=>null;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  setActive('preview',chat);
  addMessage('preview',chat,{id:880001,kind:'privmsg',from:'FixturePeer',text:'away fixture',ts:now-60,encrypted:true,reactionRef:ref});
  wsend({type:'get_logs',conn_id:'preview',target:chat,limit:200});
  const asked=frames.at(-1);
  const unreadBefore=unread.get(bk('preview',chat))||0;
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[
   {id:880002,ts:now-30,from:'FixturePeer',text:'plain after',kind:'privmsg'},
   {id:880003,ts:now-20,from:'FixturePeer',text:wire,kind:'sealed-reaction'},
   {id:880004,ts:now-10,from:'',text:'880003:e2e3.'+'QUJD'.repeat(10),kind:'sealed-result'}],covered:880005});
  const chip=()=>[...document.querySelectorAll('#chat-area .reaction-count')].map(c=>c.textContent);
  const kept=()=>window.__recordRows.includes(880003);
  for(let i=0;i<60&&!(chip().includes('👍 1')&&kept());i++) await new Promise(r=>setTimeout(r,50));
  wsend({type:'sync',conn_id:'preview',target:chat,after_id:_lastMsgId[bk('preview',chat)]});
  return {asked:asked?.sealed===true,rows:getBuf('preview',chat).map(r=>r.text),chips:chip(),
   hiddenInDom:document.getElementById('chat-area').textContent.includes('e2r1p')||document.getElementById('chat-area').textContent.includes('e2e3.'),
   unreadSame:(unread.get(bk('preview',chat))||0)===unreadBefore,lastId:_lastMsgId[bk('preview',chat)],
   result:kept(),syncAfter:frames.filter(f=>f.type==='sync').at(-1)};
 }finally{
  e2eTargetState=saved.target;e2eDecryptIncoming=saved.decrypt;_e2eCapturePskIngress=saved.ingress;_e2eCapturePskAttempt=saved.attempt;
  ws=saved.ws;currentUser=saved.user;_wsAuthed=saved.authed;E2E.keyReady=saved.ready;E2E.e2eEncKey=saved.key;
  if(saved.put){ sealedRecordPut=saved.put; sealedRecordLoad=saved.load; }
  delete E2E.channelKeys['fixture-away-slot'];
 }
})()`);
ok('history requests ask for encrypted reactions kept while away',sealedAway.asked);
ok('hidden rows of a history answer never become chat rows, unread or visible text',
 JSON.stringify(sealedAway.rows)===JSON.stringify(['away fixture','plain after'])&&!sealedAway.hiddenInDom&&sealedAway.unreadSame&&sealedAway.lastId===880002);
const olderGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const chat='OlderStretchFixture',frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='older-stretch-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  setActive('preview',chat);
  addMessage('preview',chat,{id:890010,kind:'privmsg',from:'FixturePeer',text:'newest',ts:now-5});
  loadOlderMessages();
  const asks=()=>frames.filter(f=>f.type==='get_logs'&&f.target===chat);
  const first=asks().length;
  // The older page held encrypted reactions only: the server says where the next one starts.
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[{id:890005,ts:now-50,from:'FixturePeer',text:'e2r1:x',kind:'sealed-reaction'}],older:[now-50,890005]});
  for(let i=0;i<40&&asks().length<=first;i++) await new Promise(r=>setTimeout(r,50));
  const next=asks().length>first?asks().at(-1):null;
  return {next:next&&{before:next.before,before_id:next.before_id},want:now-50,rows:getBuf('preview',chat).map(r=>r.text)};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('an older history page of encrypted reactions only goes on from where the server says it starts (codex-rx8)',
 olderGo.next&&olderGo.next.before===olderGo.want&&olderGo.next.before_id===890005&&JSON.stringify(olderGo.rows)===JSON.stringify(['newest']));
const clearGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const chat='ClearMarkFixture',frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='clear-mark-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  setActive('preview',chat);
  addMessage('preview',chat,{id:891001,kind:'privmsg',from:'FixturePeer',text:'before the clear',ts:now-50});
  addMessage('preview',chat,{id:891005,kind:'privmsg',from:'FixturePeer',text:'after the clear',ts:now-10});
  // The clear's mark: what came after it stays.
  handleEvent({type:'target_cleared',conn_id:'preview',target:chat,mark:891003});
  const afterClear=getBuf('preview',chat).map(m=>m.text);
  // A history answer read before the clear, delivered after it, brings nothing of it back.
  wsend({type:'get_logs',conn_id:'preview',target:chat,limit:200});
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[{id:891001,ts:now-50,from:'FixturePeer',text:'before the clear',kind:'privmsg'},
   {id:891006,ts:now-5,from:'FixturePeer',text:'newer still',kind:'privmsg'}]});
  for(let i=0;i<40&&!getBuf('preview',chat).some(m=>m.text==='newer still');i++) await new Promise(r=>setTimeout(r,50));
  return {afterClear,rows:getBuf('preview',chat).map(m=>m.text)};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('Clear History keeps what came after its mark, and a late history answer brings nothing it cleared back (codex-rx10)',
 JSON.stringify(clearGo.afterClear)===JSON.stringify(['after the clear'])&&!clearGo.rows.includes('before the clear')&&clearGo.rows.includes('newer still'));
const previewGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,stage:stageLogSignalRecovery};
 const chat='PreviewPeer',frames=[],now=Math.floor(Date.now()/1000);
 let staged=0;
 try{
  currentUser='preview-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  stageLogSignalRecovery=(...a)=>{ staged++; return saved.stage(...a); };
  // The Messages inbox asks for a chat's newest line…
  if(wsend({type:'get_logs',conn_id:'preview',target:chat,limit:1})&&typeof _msgsPreviewInFlight!=='undefined') _msgsPreviewInFlight.add('preview/'+chat);
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[{id:892001,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  for(let i=0;i<40&&!getBuf('preview',chat).length;i++) await new Promise(r=>setTimeout(r,25));
  const stagedForPreview=staged;
  // …then the chat is opened: its newest page, not a catch-up after the preview.
  frames.length=0;
  setActive('preview',chat);
  const asked=frames.find(f=>f.target===chat&&(f.type==='get_logs'||f.type==='sync'));
  return {stagedForPreview,asked:asked&&asked.type,preview:getBuf('preview',chat).every(m=>m._msgsPreview)};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; stageLogSignalRecovery=saved.stage; }
})()`);
ok('an inbox preview is opened as in 0.5.49, and opening the chat loads its newest page',
 previewGo.stagedForPreview===1&&previewGo.asked==='get_logs'&&previewGo.preview);
const openGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const chat='OpenRacePeer',live='LiveFirstPeer',frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='open-race-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  // The inbox asks for a preview; the chat is opened before its answer.
  if(wsend({type:'get_logs',conn_id:'preview',target:chat,limit:1})&&typeof _msgsPreviewInFlight!=='undefined') _msgsPreviewInFlight.add('preview/'+chat);
  setActive('preview',chat);
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[{id:893003,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,lines:[{id:893001,ts:now-50,from:chat,text:'older',kind:'privmsg'},{id:893003,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  for(let i=0;i<40&&!getBuf('preview',chat).some(m=>m.text==='older');i++) await new Promise(r=>setTimeout(r,25));
  // A chat with only a live line since this page connected: its first open loads the newest page.
  addMessage('preview',live,{id:893100,kind:'privmsg',from:live,text:'live one',ts:now,encrypted:true});
  frames.length=0;
  setActive('preview',live);
  const asked=frames.find(f=>f.target===live&&(f.type==='get_logs'||f.type==='sync'));
  return {full:getBuf('preview',chat).map(m=>m.text),asked:asked&&asked.type};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('opening a chat while its inbox preview loads still loads its full history; a first open after only live lines loads the newest page (codex-rx12)',
 openGo.full.includes('older')&&openGo.full.includes('newest')&&openGo.asked==='get_logs');
const wakeGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const chat='WakePeer'+Math.floor(Math.random()*1e6),frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='wake-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  // One live encrypted line, then a background catch-up after it (the app waking): the chat's
  // newest page is still not in this page.
  addMessage('preview',chat,{id:898100,kind:'privmsg',from:chat,text:'live one',ts:now,encrypted:true});
  handleEvent({type:'sync_lines',conn_id:'preview',target:chat,lines:[{id:898101,ts:now,from:chat,text:'after it',kind:'privmsg'}]});
  await new Promise(r=>setTimeout(r,100));
  frames.length=0;
  setActive('preview',chat);
  const asked=frames.find(f=>f.target===chat&&(f.type==='get_logs'||f.type==='sync'));
  return {asked:asked&&asked.type,before:asked?.before};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('a first open after a live line and a background catch-up still loads the chat’s newest page (codex-rx18)',
 wakeGo.asked==='get_logs'&&wakeGo.before==null);
const plainFirstGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,state:e2eTargetState,hints:E2E._serverHints};
 const enc='PlainLineEnc'+Math.floor(Math.random()*1e6),plain='PlainLineOnly'+Math.floor(Math.random()*1e6),hinted='#PlainLineHinted'+Math.floor(Math.random()*1e6),frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='plainfirst-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  e2eTargetState=(t,o)=>t===enc?{mode:'dm'}:saved.state(t,o);
  // A newer plain IRC line in an encrypted chat before its first open: its newest page (the
  // encrypted messages and reactions before that line come with it).
  addMessage('preview',enc,{id:898200,kind:'privmsg',from:enc,text:'plain line',ts:now}); trackMsgId('preview',enc,898200);
  frames.length=0;
  setActive('preview',enc);
  const encAsked=frames.find(f=>f.target===enc&&(f.type==='get_logs'||f.type==='sync'));
  // A chat that is not encrypted: a catch-up after its line, as in 0.5.49.
  addMessage('preview',plain,{id:898300,kind:'privmsg',from:plain,text:'plain line',ts:now}); trackMsgId('preview',plain,898300);
  frames.length=0;
  setActive('preview',plain);
  const plainAsked=frames.find(f=>f.target===plain&&(f.type==='get_logs'||f.type==='sync'));
  // The encrypted chat with the user named "status" (its own window), and one this account's
  // hints name as encrypted while encrypted chats are locked or loading (codex-rx23).
  e2eTargetState=(t,o)=>t==='status'?{mode:'dm'}:{mode:'none'};
  _historyLoaded.delete(bk('preview',_STATUS_NICK_Q));
  addMessage('preview',_STATUS_NICK_Q,{id:898400,kind:'privmsg',from:'status',text:'plain line',ts:now}); trackMsgId('preview',_STATUS_NICK_Q,898400);
  frames.length=0;
  setActive('preview',_STATUS_NICK_Q);
  // (Its requests go out as "status" with the query view: wsend.)
  const statusAsked=frames.find(f=>(f.target===_STATUS_NICK_Q||(f.target==='status'&&f.status_view==='query'))&&(f.type==='get_logs'||f.type==='sync'));
  E2E._serverHints={peers:[],channels:[hinted.toLowerCase()]};
  addMessage('preview',hinted,{id:898500,kind:'privmsg',from:hinted,text:'plain line',ts:now}); trackMsgId('preview',hinted,898500);
  frames.length=0;
  setActive('preview',hinted);
  const hintedAsked=frames.find(f=>f.target===hinted&&(f.type==='get_logs'||f.type==='sync'));
  return {enc:encAsked&&encAsked.type,plain:plainAsked&&plainAsked.type,status:statusAsked&&statusAsked.type,hinted:hintedAsked&&hintedAsked.type};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; e2eTargetState=saved.state; E2E._serverHints=saved.hints; }
})()`);
ok('a first open of an encrypted chat after a plain IRC line loads its newest page; a plain chat catches up after its line, as in 0.5.49 (codex-rx22)',
 plainFirstGo.enc==='get_logs'&&plainFirstGo.plain==='sync');
ok('a first open after a plain line loads the newest page also for the user named status and for a chat known encrypted only from hints (codex-rx23)',
 plainFirstGo.status==='get_logs'&&plainFirstGo.hinted==='get_logs');
const lateEncGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,state:e2eTargetState,hints:E2E._serverHints};
 const chan='#LateEnc'+Math.floor(Math.random()*1e6),frames=[],now=Math.floor(Date.now()/1000);
 const wants=()=>typeof _firstOpenWantsNewest==='function'&&_firstOpenWantsNewest('preview',chan);
 try{
  currentUser='lateenc-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  e2eTargetState=()=>({mode:'none'}); E2E._serverHints={peers:[],channels:[]};
  // A shared-key channel opened after a plain line, before its encryption is known: a catch-up.
  addMessage('preview',chan,{id:898600,kind:'privmsg',from:'someone',text:'plain line',ts:now}); trackMsgId('preview',chan,898600);
  frames.length=0;
  setActive('preview',chan);
  const first=frames.find(f=>f.target===chan&&(f.type==='get_logs'||f.type==='sync'));
  const before=wants();
  // Encrypted chats are ready: it is known encrypted now, and its history is still not loaded here.
  E2E._serverHints={peers:[],channels:[chan.toLowerCase()]};
  const after=wants();
  frames.length=0;
  if(after) _askNewestPage('preview',chan);
  const asked=frames.find(f=>f.target===chan&&f.type==='get_logs');
  return {first:first&&first.type,before,after,asked:!!asked&&asked.before==null};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; e2eTargetState=saved.state; E2E._serverHints=saved.hints; }
})()`);
const e2eBootSrc=await fs.readFile(path.join(staticRoot,'e2e.js'),'utf8');
ok('a chat whose encryption is known only after its first open (a shared-key channel, the chat with the user named status) gets its newest page once it is (codex-rx24)',
 lateEncGo.first==='sync'&&!lateEncGo.before&&lateEncGo.after&&lateEncGo.asked&&e2eBootSrc.includes('_firstOpenWantsNewest(active.conn_id,active.target)'));
ok('encryption settings reloaded after a reconnect run the same first-page check for the open chat as startup (codex-rx25)',
 /re-synced after the reconnect[\s\S]{0,240}_e2eActiveFirstPage\(\)/.test(e2eBootSrc)&&/else _e2eActiveFirstPage\(\)/.test(e2eBootSrc));
const discardGo=await ev(`(async()=>{
 const chat='DiscardPeer'+Math.floor(Math.random()*1e6),now=Math.floor(Date.now()/1000),out={};
 for(const [name,fn] of [['sync',appendSyncLines],['page',prependLogs]]){
  addMessage('preview',chat,{id:899500,kind:'privmsg',from:chat,text:'shown',ts:now-10});
  // Message expiry replaces the chat's buffer while the answer is decrypted.
  const pending=fn('preview',chat,[{id:899501,ts:now,from:chat,text:'an answer',kind:'privmsg'}]);
  buffers[bk('preview',chat)]=[...getBuf('preview',chat)];
  let error=null; try{ await pending; }catch(e){ error=e; }
  out[name]=!!error?.discarded&&!getBuf('preview',chat).some(m=>m.id===899501);
  delete buffers[bk('preview',chat)];
 }
 return out;
})()`);
ok('a history answer set aside because its buffer was replaced meanwhile (message expiry) is said so, never counted as in the page (codex-rx27)',
 discardGo.sync===true&&discardGo.page===true);
const frozenSyncGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,view:_historyView};
 const chat='FrozenPeer'+Math.floor(Math.random()*1e6),now=Math.floor(Date.now()/1000);
 try{
  currentUser='frozen-'+crypto.randomUUID(); _wsAuthed=true; ws={readyState:1,send:()=>{}};
  addMessage('preview',chat,{id:899001,kind:'privmsg',from:chat,text:'old',ts:now-100});
  _historyView={bk:bk('preview',chat)};
  _pendingSyncs.add('preview/'+chat);
  handleEvent({type:'sync_lines',conn_id:'preview',target:chat,lines:[{id:899050,ts:now,from:chat,text:'e2r1:'+'A'.repeat(87)+'.0.3.'+'B'.repeat(40),kind:'sealed-reaction'},{id:899051,ts:now,from:chat,text:'new',kind:'privmsg'}]});
  await new Promise(r=>setTimeout(r,50));
  return {rows:typeof sealedRows!=='undefined'?(sealedRows.get(reactionLogKey('preview',chat))?.size||0):0,pending:_pendingSyncs.has('preview/'+chat),
   shown:getBuf('preview',chat).map(m=>m.text)};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; _historyView=saved.view; }
})()`);
ok('a catch-up for a chat showing a window of its past is dropped with its reactions (codex-rx19)',
 frozenSyncGo.rows===0&&!frozenSyncGo.pending&&JSON.stringify(frozenSyncGo.shown)===JSON.stringify(['old']));
const caseClearGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='case-clear-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  // Two windows of one RFC1459 chat ({bob} and [bob]), and two ASCII channels (#a{b} and #a[b]).
  addMessage('preview','[Bob]',{id:894001,kind:'privmsg',from:'[Bob]',text:'old in [Bob]',ts:now-50});
  addMessage('preview','{bob}',{id:894002,kind:'privmsg',from:'{bob}',text:'old in {bob}',ts:now-40});
  addMessage('preview','[Bob]',{id:894009,kind:'privmsg',from:'[Bob]',text:'after the clear',ts:now-5});
  addMessage('preview','#a[b]',{id:894003,kind:'privmsg',from:'carol',text:'in #a[b]',ts:now-30});
  addMessage('preview','#a{b}',{id:894004,kind:'privmsg',from:'carol',text:'in #a{b}',ts:now-30});
  handleEvent({type:'target_cleared',conn_id:'preview',target:'{bob}',mark:894005,casemapping:'rfc1459'});
  handleEvent({type:'target_cleared',conn_id:'preview',target:'#a{b}',mark:894005,casemapping:'ascii'});
  const bob=getBuf('preview','[Bob]').map(m=>m.text), brace=getBuf('preview','{bob}').map(m=>m.text);
  const ascii=[getBuf('preview','#a[b]').map(m=>m.text),getBuf('preview','#a{b}').map(m=>m.text)];
  // A late answer for the other window, read before the clear: nothing cleared comes back.
  wsend({type:'get_logs',conn_id:'preview',target:'[Bob]',limit:200});
  const req=frames.filter(f=>f.type==='get_logs').pop()?.req;
  handleEvent({type:'log_lines',conn_id:'preview',target:'[Bob]',req,lines:[{id:894001,ts:now-50,from:'[Bob]',text:'old in [Bob]',kind:'privmsg'},
   {id:894010,ts:now-2,from:'[Bob]',text:'newer still',kind:'privmsg'}]});
  for(let i=0;i<40&&!getBuf('preview','[Bob]').some(m=>m.text==='newer still');i++) await new Promise(r=>setTimeout(r,50));
  return {bob,brace,ascii,late:getBuf('preview','[Bob]').map(m=>m.text),req};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('Clear History of {bob} on an RFC1459 network clears the [Bob] window too, late answers included; on an ASCII network #a[b] stays (codex-rx13)',
 JSON.stringify(caseClearGo.bob)===JSON.stringify(['after the clear'])&&caseClearGo.brace.length===0&&
 caseClearGo.ascii[0].length===1&&caseClearGo.ascii[1].length===0&&typeof caseClearGo.req==='string'&&
 !caseClearGo.late.includes('old in [Bob]')&&caseClearGo.late.includes('newer still'));
const reqGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed};
 const chat='ReqPeer',frames=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='req-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  // The inbox asks for this chat's preview, and the chat is opened while it loads.
  const preq='p'+(++_logsReqSeq);
  if(wsend({type:'get_logs',conn_id:'preview',target:chat,limit:1,req:preq})){ _msgsPreviewInFlight.add('preview/'+chat); _logsReqs.set(preq,{key:'preview/'+chat,preview:true,superseded:false}); }
  setActive('preview',chat);
  const full=frames.filter(f=>f.type==='get_logs'&&f.target===chat&&f.limit===200).pop()?.req;
  // Another browser's preview answer (its own id): not this page's.
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:'p999999',lines:[{id:895003,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  const stillPending=_pendingLogs.has('preview/'+chat);
  // The full answer, then this page's own preview answer (late): the full history stays.
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:full,lines:[{id:895001,ts:now-50,from:chat,text:'older',kind:'privmsg'},{id:895003,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  for(let i=0;i<40&&!getBuf('preview',chat).some(m=>m.text==='older');i++) await new Promise(r=>setTimeout(r,25));
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:preq,lines:[{id:895003,ts:now-5,from:chat,text:'newest',kind:'privmsg'}]});
  await new Promise(r=>setTimeout(r,100));
  return {distinct:typeof full==='string'&&full!==preq,stillPending,rows:getBuf('preview',chat).map(m=>m.text),
   previews:getBuf('preview',chat).filter(m=>m._msgsPreview).length,loaded:_historyLoaded.has(bk('preview',chat)),
   settled:!_pendingLogs.has('preview/'+chat)&&![..._logsReqs.values()].some(r=>r.key==='preview/'+chat)};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; }
})()`);
ok('each history request has its own id: another browser’s preview answer is ignored, and a late preview never replaces the chat’s full history (codex-rx13)',
 reqGo.distinct&&reqGo.stillPending&&reqGo.rows.includes('older')&&reqGo.rows.includes('newest')&&reqGo.previews===0&&reqGo.loaded&&reqGo.settled);
// codex-rx32: every catch-up names its request; a catch-up or newest page whose reactions' read
// was cut off (the vault locked during it, on another device: nothing covered) leaves the chat to
// be asked again; a skipped-key catch-up ends only with the answer to its own request.
const rx32Go=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,ready:E2E.keyReady,load:typeof sealedRecordLoad==='function'?sealedRecordLoad:null};
 const chat='Rx32Peer'+Math.floor(Math.random()*1e6),frames=[],now=Math.floor(Date.now()/1000);
 const wait=async test=>{ for(let i=0;i<40&&!test();i++) await new Promise(r=>setTimeout(r,25)); };
 try{
  currentUser='rx32-'+crypto.randomUUID(); _wsAuthed=true; E2E.keyReady=true;
  if(saved.load) sealedRecordLoad=async()=>null;
  reactionSupport('preview',true);
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  addMessage('preview',chat,{id:896001,kind:'privmsg',from:chat,text:'one',ts:now-60});
  // (Cut off: the chat no longer counts as caught up here — codex-rx34: its reactions come with
  // a later catch-up.)
  const live=()=>sealedLive.set(reactionLogKey('preview',chat),ws);
  const cut=()=>sealedLive.get(reactionLogKey('preview',chat))!==ws;
  // A catch-up answered with nothing covered.
  live();
  wsend({type:'sync',conn_id:'preview',target:chat,after_id:896001});
  const sync=frames.filter(f=>f.type==='sync'&&f.target===chat).at(-1);
  handleEvent({type:'sync_lines',conn_id:'preview',target:chat,req:sync?.req,lines:[]});
  await wait(cut);
  const syncCut=cut();
  // A newest page answered with its messages and nothing covered.
  live();
  wsend({type:'get_logs',conn_id:'preview',target:chat,limit:200});
  const newest=frames.filter(f=>f.type==='get_logs'&&f.target===chat).at(-1);
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:newest.req,lines:[{id:896002,ts:now-30,from:chat,text:'two',kind:'privmsg'}]});
  await wait(cut);
  const pageCut=cut();
  // A skipped-key catch-up of a chat with no reactions in the page yet: its newest page.
  sealedInstalled.delete(reactionLogKey('preview',chat));
  const before=frames.length;
  sealedCatchUpSkipped('preview',chat);
  await wait(()=>frames.slice(before).some(f=>f.type==='get_logs'&&f.target===chat));
  const own=frames.slice(before).find(f=>f.type==='get_logs'&&f.target===chat);
  const pending=()=>sealedSkipPending.has(bk('preview',chat));
  // A newest page of another request (asked before it; it came late): not its answer.
  wsend({type:'get_logs',conn_id:'preview',target:chat,limit:200});
  const other=frames.filter(f=>f.type==='get_logs'&&f.target===chat).at(-1);
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:other.req,covered:896010,
   lines:[{id:896002,ts:now-30,from:chat,text:'two',kind:'privmsg'}]});
  await wait(()=>!_logsReqs.has(other.req)&&!_processingLogs.has('preview/'+chat));
  await new Promise(r=>setTimeout(r,100));
  const afterOther=pending();
  handleEvent({type:'log_lines',conn_id:'preview',target:chat,req:own?.req,covered:896011,
   lines:[{id:896002,ts:now-30,from:chat,text:'two',kind:'privmsg'}]});
  await wait(()=>!pending());
  return {syncReq:typeof sync?.req==='string',syncCut,pageCut,ownReq:typeof own?.req==='string'&&own.req!==other.req,afterOther,afterOwn:pending()};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; E2E.keyReady=saved.ready; if(saved.load) sealedRecordLoad=saved.load; }
})()`);
ok('every catch-up names its request; one whose reactions’ read was cut off (nothing covered), and a newest page cut off, leave the chat not caught up; a skipped-key catch-up ends only with its own answer (codex-rx32/34)',
 rx32Go.syncReq&&rx32Go.syncCut&&rx32Go.pageCut&&rx32Go.ownReq&&rx32Go.afterOther===true&&rx32Go.afterOwn===false);
if(!(rx32Go.syncCut&&rx32Go.afterOther===true&&rx32Go.afterOwn===false)) console.error('rx32:',JSON.stringify(rx32Go));
// codex-rx33 / rule 0 (codex-rxfinal2): an answer the server read across a vault lock
// (`interrupted`) holds its messages as that read gave them — used as 0.5.49 used them — and none
// of its reactions (it covers nothing of them); nothing is asked again by itself, and the chat's
// next catch-up asks as 0.5.49 does, from its newest line.
const rx33Go=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,locked:_vaultNeedsUnlock};
 const chat='Rx33Peer'+Math.floor(Math.random()*1e6),frames=[],now=Math.floor(Date.now()/1000);
 const wait=async(test,n=60)=>{ for(let i=0;i<n&&!test();i++) await new Promise(r=>setTimeout(r,25)); };
 try{
  currentUser='rx33-'+crypto.randomUUID(); _wsAuthed=true; _vaultNeedsUnlock=false;
  reactionSupport('preview',true);
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  addMessage('preview',chat,{id:897001,kind:'privmsg',from:chat,text:'one',ts:now-60});
  wsend({type:'sync',conn_id:'preview',target:chat,after_id:897001});
  const first=frames.filter(f=>f.type==='sync'&&f.target===chat).at(-1);
  const before=frames.length;
  handleEvent({type:'sync_lines',conn_id:'preview',target:chat,req:first.req,interrupted:true,lines:[{id:897005,ts:now-5,from:chat,text:'as read',kind:'privmsg'}]});
  await wait(()=>getBuf('preview',chat).some(m=>m.text==='as read'));
  const used=getBuf('preview',chat).some(m=>m.text==='as read');
  await new Promise(r=>setTimeout(r,900));
  const askedAgain=frames.slice(before).some(f=>(f.type==='sync'||f.type==='get_logs')&&f.target===chat);
  wsend({type:'sync',conn_id:'preview',target:chat,after_id:897005});
  const next=frames.filter(f=>f.type==='sync'&&f.target===chat).at(-1);
  return {used,askedAgain,next:next?.after_id};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; _vaultNeedsUnlock=saved.locked; }
})()`);
ok('an answer read across a vault lock is used as 0.5.49 used it (its messages as read), covers none of its reactions, and the next catch-up asks as 0.5.49 (codex-rx33 / rule 0)',
 rx33Go.used&&rx33Go.askedAgain===false&&rx33Go.next===897005);
if(!(rx33Go.used&&rx33Go.askedAgain===false&&rx33Go.next===897005)) console.error('rx33:',JSON.stringify(rx33Go));
const clearRaceGo=await ev(`(async()=>{
 const saved={ws,user:currentUser,authed:_wsAuthed,notify:_notifyChatMessage,decrypt:e2eDecryptIncoming};
 const peer='RacePeer'+Math.floor(Math.random()*1e6),frames=[],notes=[],now=Math.floor(Date.now()/1000);
 try{
  currentUser='race-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  let release; const opened=new Promise(r=>release=r);
  e2eDecryptIncoming=async()=>{ await opened; return {plaintext:'opened after the clear',encrypted:true,reactionReady:true}; };
  _notifyChatMessage=(c,t,m,dm)=>{ if(t===peer) notes.push(m.text); };
  handleEvent({type:'irc_message',conn_id:'preview',target:peer,from:peer,prefix:peer+'!u@h.example',kind:'Privmsg',text:'[e2edm2]x',msg_id:897001,ts:now});
  await new Promise(r=>setTimeout(r,30));
  // The clear finishes while the line is being opened.
  handleEvent({type:'target_cleared',conn_id:'preview',target:peer,mark:897005});
  release();
  await new Promise(r=>setTimeout(r,200));
  return {rows:getBuf('preview',peer).map(m=>m.text),notes};
 }finally{ ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; _notifyChatMessage=saved.notify; e2eDecryptIncoming=saved.decrypt; }
})()`);
ok('a live line being opened when Clear History of its chat finishes is not shown or alerted (codex-rx17)',
 clearRaceGo.rows.length===0&&clearRaceGo.notes.length===0);
const liveGo=await ev(`(async()=>{
 const net=networks.find(n=>n.config.id==='preview');
 const saved={ws,user:currentUser,authed:_wsAuthed,notify:_notifyChatMessage,mention:checkMention,decrypt:e2eDecryptIncoming,
  ready:window.e2eSealedPassReady,enabled:net.reactions,stage:e2eStageSealedReactions,keyReady:E2E.keyReady};
 const peer='LivePeer'+Math.floor(Math.random()*1e6),frames=[],notes=[],mentions=[],now=Math.floor(Date.now()/1000);
 const wire='[e2edm2]'+btoa(JSON.stringify({v:2,h:{d:'x',n:0,p:0},c:'x'}));
 const k=bk('preview',peer);
 try{
  currentUser='live-'+crypto.randomUUID(); _wsAuthed=true;
  ws={readyState:1,send:s=>frames.push(JSON.parse(s))};
  E2E.keyReady=true;
  // (A trusted Signal chat whose catch-up on this connection is not in the page yet: an earlier
  // build held its live messages for it; window.e2eSealedPassReady is that build's own check.)
  window.e2eSealedPassReady=()=>true; net.reactions=true; e2eStageSealedReactions=()=>{};
  e2eDecryptIncoming=async()=>({plaintext:'the real words',encrypted:true,reactionReady:true});
  _notifyChatMessage=(c,t,m,dm)=>{ if(t===peer) notes.push(m.text); };
  checkMention=(c,t,f,text,...rest)=>{ if(t===peer) mentions.push(text); return saved.mention(c,t,f,text,...rest); };
  handleEvent({type:'irc_message',conn_id:'preview',target:peer,from:peer,prefix:peer+'!u@h.example',kind:'Privmsg',text:wire,msg_id:896001,ts:now});
  for(let i=0;i<40&&!getBuf('preview',peer).length;i++) await new Promise(r=>setTimeout(r,25));
  await new Promise(r=>setTimeout(r,100));
  return {rows:getBuf('preview',peer).map(m=>m.text),notes,mentions,unread:unread.get(k)||0};
 }finally{
  ws=saved.ws; currentUser=saved.user; _wsAuthed=saved.authed; _notifyChatMessage=saved.notify; checkMention=saved.mention;
  e2eDecryptIncoming=saved.decrypt; if(saved.ready===undefined) delete window.e2eSealedPassReady; else window.e2eSealedPassReady=saved.ready;
  net.reactions=saved.enabled; e2eStageSealedReactions=saved.stage; E2E.keyReady=saved.keyReady;
 }
})()`);
{const pass=JSON.stringify(liveGo.rows)===JSON.stringify(['the real words'])&&JSON.stringify(liveGo.notes)===JSON.stringify(['the real words'])&&
  JSON.stringify(liveGo.mentions)===JSON.stringify(['the real words'])&&liveGo.unread===1;
 if(!pass) console.error('live message:',JSON.stringify(liveGo));
 ok('a live Signal message opens at once with its words, alert and count, as in 0.5.49 — never held for the chat’s catch-up',pass);}
ok('an encrypted reaction made while away is shown on return and its result kept for the other browsers',
 sealedAway.chips.includes('👍 1')&&sealedAway.result);
ok('the next catch-up names where the answer ended for hidden rows, apart from its messages',sealedAway.syncAfter?.type==='sync'&&
 sealedAway.syncAfter.after_id===880002&&sealedAway.syncAfter.hidden_after===880005&&sealedAway.syncAfter.sealed===true);
// The message box's emoji button: computers only by default; the big picker puts the emoji
// where the cursor is (also at the very start), replaces a selection, and gives the box its
// cursor back on Escape; it is off while the box can't take a message.
await load(1280,800,false);
const emojiBtn=await ev(`(async()=>{
 const b=document.getElementById('emoji-btn'), inp=document.getElementById('msg-input');
 const wait=async f=>{for(let i=0;i<60&&!f();i++) await new Promise(r=>setTimeout(r,50));};
 const shown=!!b&&getComputedStyle(b).display!=='none';
 const left=!!b&&b.getBoundingClientRect().right<=inp.getBoundingClientRect().left+1;
 const named=b?.getAttribute('aria-label')==='Add an emoji';
 updateInputPlaceholder(); const enabled=!b.disabled;
 inp.value='hello'; inp.focus(); inp.setSelectionRange(0,0);
 b.click(); await wait(()=>document.querySelector('#reaction-picker .rp-emoji'));
 const picker=document.getElementById('reaction-picker');
 const title=picker?.querySelector('.rp-title')?.textContent||'';
 const pick=picker?.querySelector('.rp-emoji'), e=pick?.dataset.e||'';
 const usedBefore=(JSON.parse(localStorage.getItem(REACTION_RECENT_PREF)||'{}')[e]||[0])[0];
 pick?.click();
 const counted=(JSON.parse(localStorage.getItem(REACTION_RECENT_PREF)||'{}')[e]||[0])[0]===usedBefore+1;
 const atStart=!!e&&inp.value===e+'hello'&&inp.selectionStart===e.length&&document.activeElement===inp&&!document.getElementById('reaction-picker');
 inp.value='abc def'; inp.setSelectionRange(4,7); insertEmoji('\u{1F642}');
 const replaced=inp.value==='abc \u{1F642}'&&inp.selectionStart===inp.value.length;
 // Opened with the mouse while the box had the cursor: Escape gives the box its cursor back.
 inp.focus(); b.dispatchEvent(new MouseEvent('click',{detail:1,bubbles:true,cancelable:true})); await wait(()=>document.querySelector('#reaction-picker .rp-search'));
 let search=document.querySelector('#reaction-picker .rp-search');
 search?.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));
 const escBox=!document.getElementById('reaction-picker')&&document.activeElement===inp;
 // Opened from the keyboard (a click with no pointer): Escape goes back to the emoji button, so the
 // next Enter opens the picker again instead of sending the message.
 b.focus(); b.click(); await wait(()=>document.querySelector('#reaction-picker .rp-search'));
 search=document.querySelector('#reaction-picker .rp-search');
 search?.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));
 const escBack=escBox&&!document.getElementById('reaction-picker')&&document.activeElement===b;
 const net=networks.find(n=>n.config.id===active.conn_id); net.connected=false; updateInputPlaceholder();
 const offWhenDown=b.disabled===true; b.click(); await new Promise(r=>setTimeout(r,50));
 const noPicker=!document.getElementById('reaction-picker');
 net.connected=true; updateInputPlaceholder(); inp.value='';
 return {shown,left,named,enabled,title,atStart,replaced,escBack,offWhenDown,noPicker,back:!b.disabled,
  counted, defaults:APPEAR_DEFAULTS.barEmojiD===true&&APPEAR_DEFAULTS.barEmojiM===false};
})()`);
ok('emoji button: shown on a computer, left of the message box, with a spoken name',emojiBtn.shown&&emojiBtn.left&&emojiBtn.named&&emojiBtn.enabled);
ok('emoji button: opens the big picker to add an emoji; the emoji goes where the cursor is, even at the start',emojiBtn.title==='Add an emoji'&&emojiBtn.atStart);
ok('emoji button: replaces selected text; Escape returns to the box (mouse) or to the button (keyboard)',emojiBtn.replaced&&emojiBtn.escBack);
ok('emoji button: an emoji put in a message counts towards Frequently Used',emojiBtn.counted);
ok('emoji button: off while the box cannot take a message, on again after',emojiBtn.offWhenDown&&emojiBtn.noPicker&&emojiBtn.back);
await load(390,844,true);
const emojiPhone=await ev(`(async()=>{
 const b=document.getElementById('emoji-btn'), inp=document.getElementById('msg-input');
 const hidden=getComputedStyle(b).display==='none';
 _applyBarButtons({...loadAppearance(),barEmojiM:true}); const canShow=getComputedStyle(b).display!=='none';
 // Turned on: closing the picker does not put the cursor in the box (it would bring up the
 // phone's keyboard) when the box did not have it.
 inp.blur(); updateInputPlaceholder(); b.dispatchEvent(new MouseEvent('click',{bubbles:true,detail:1}));
 for(let i=0;i<40&&!document.querySelector('#reaction-picker .rp-close');i++) await new Promise(r=>setTimeout(r,50));
 document.querySelector('#reaction-picker .rp-close')?.click();
 let noKeyboard=!document.getElementById('reaction-picker')&&document.activeElement!==inp;
 // Choosing an emoji puts it in the box without bringing up the keyboard either.
 inp.value='hi'; inp.blur(); b.dispatchEvent(new MouseEvent('click',{bubbles:true,detail:1}));
 for(let i=0;i<40&&!document.querySelector('#reaction-picker .rp-emoji');i++) await new Promise(r=>setTimeout(r,50));
 const pick=document.querySelector('#reaction-picker .rp-emoji'), e=pick?.dataset.e||'';
 pick?.click();
 noKeyboard=noKeyboard&&!!e&&inp.value.includes(e)&&document.activeElement!==inp; inp.value='';
 _applyBarButtons(); return {hidden,canShow,noKeyboard,defaults:APPEAR_DEFAULTS.barEmojiD===true&&APPEAR_DEFAULTS.barEmojiM===false};
})()`);
ok('emoji button: hidden on phones unless turned on in Chat Bar Buttons',emojiPhone.hidden&&emojiPhone.canShow&&emojiPhone.defaults);
ok('emoji button on a phone: closing the picker does not bring up the keyboard',emojiPhone.noKeyboard);
// A phone turned sideways (wider than 768px) is still a phone: no emoji button by default.
await load(844,390,true);
ok('emoji button: hidden on a phone in landscape too',await ev(`getComputedStyle(document.getElementById('emoji-btn')).display==='none'`));
if(checks.slice(-7).some(c=>!c.pass))console.error('EMOJIBTN',JSON.stringify({emojiBtn,emojiPhone}));
// A tapped notification scrolls to its message and highlights it, like a Notices click, also
// when the app comes back from the background: the tap can be followed while the page is
// still hidden (then it is done again when the page shows), the message can arrive late (the
// app connects and catches up first: up to a minute), and scrolling yourself stops the wait.
await load(390,844,true);
const tapShow=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 const where=id=>{const row=document.querySelector('#chat-area .msg-row[data-msg-id="'+id+'"]');if(!row)return null;const a=area.getBoundingClientRect(),b=row.getBoundingClientRect();
  return {inView:b.top>=a.top-2&&b.bottom<=a.bottom+2,flash:row.classList.contains('flash'),atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10};};
 const fill=(chan,base,n,at,text)=>{for(let i=0;i<n;i++) addMessage('preview',chan,{ts:now-900+i*5,from:i===at?'alex':'river',text:i===at?text:'line '+i,kind:'privmsg',id:base+i});};
 const out={};
 // 1. hidden while followed: highlighted again once shown
 fill('#lounge',7100,60,5,'ghost: hidden tap'); setActive('preview','#dev'); await wait(200);
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#lounge',now-900+25,'alex',{id:7105},{live:true}); await wait(5600); out.hiddenGone=!where(7105)?.flash; }
 finally{ delete document.hidden; }
 document.dispatchEvent(new Event('visibilitychange')); await wait(400);
 out.shown=where(7105);
 // 2. the message arrives 13 s after the tap (the old limit was 12 s)
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#music',now-900+25,'alex',{id:7205},{live:true}); await wait(13000);
 fill('#music',7200,60,5,'ghost: late tap'); await wait(600);
 out.late=where(7205);
 // 3. scrolling the chat yourself while it waits: no jump when it arrives
 setActive('preview','#dev'); await wait(200);
 addMessage('preview','#tapq',{ts:now-2000,from:'river',text:'older',kind:'privmsg',id:7299});
 jumpToMessage('preview','#tapq',now-900+25,'alex',{id:7305},{live:true}); await wait(500);
 // (a touch that scrolls: down, then moved 100 px)
 const t=y=>new Touch({identifier:1,target:area,clientX:50,clientY:y});
 area.dispatchEvent(new TouchEvent('touchstart',{touches:[t(300)],bubbles:true}));
 area.dispatchEvent(new TouchEvent('touchmove',{touches:[t(200)],bubbles:true})); await wait(300);
 fill('#tapq',7300,60,5,'ghost: not followed'); await wait(800);
 out.left=where(7305);
 // 4. a plain tap on the chat while it waits (no scroll): the jump still happens
 setActive('preview','#dev'); await wait(200);
 addMessage('preview','#tapr',{ts:now-2000,from:'river',text:'older',kind:'privmsg',id:7399});
 jumpToMessage('preview','#tapr',now-900+25,'alex',{id:7405},{live:true}); await wait(500);
 area.dispatchEvent(new TouchEvent('touchstart',{touches:[t(300)],bubbles:true})); await wait(300);
 fill('#tapr',7400,60,5,'ghost: tap followed'); await wait(800);
 out.tapped=where(7405);
 return out;
})()`);
ok('a tap followed while the app is hidden scrolls to the message and highlights it once the app shows',tapShow.hiddenGone&&tapShow.shown?.inView&&tapShow.shown?.flash&&!tapShow.shown?.atBottom);
ok('a tap whose message arrives 13 s later (catch-up after waking) still scrolls to it and highlights it',tapShow.late?.inView&&tapShow.late?.flash);
ok('scrolling the chat yourself while a tap waits for its message: the view is not moved',tapShow.left&&!tapShow.left.flash);
ok('a plain tap on the chat while a notification waits does not cancel its jump',tapShow.tapped?.inView&&tapShow.tapped?.flash);
if(checks.slice(-3).some(c=>!c.pass))console.error('TAPSHOW',JSON.stringify(tapShow));
// After a tap's jump the line stays where it was put while the chat settles around it: content
// above it growing (pictures, link cards) or shrinking, a redraw (catch-up, decrypting), a plain
// tap on the chat. Scrolling yourself, sending, or the hold's time running out lets it go.
// (Chromium keeps the view in place by itself — "scroll anchoring" — which iPhone Safari does not
// do reliably: it is turned off here so the page's own hold is what is tested.)
await load(390,844,true);
const tapHold=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000), out={};
 area.style.overflowAnchor='none';
 const rowOf=id=>document.querySelector('#chat-area .msg-row[data-msg-id="'+id+'"]');
 const top=id=>{const r=rowOf(id);return r?Math.round(r.getBoundingClientRect().top-area.getBoundingClientRect().top):null;};
 const inView=id=>{const r=rowOf(id);if(!r)return false;const a=area.getBoundingClientRect(),b=r.getBoundingClientRect();return b.top>=a.top-2&&b.bottom<=a.bottom+2;};
 const grow=(id,px)=>{const r=rowOf(id);if(r)r.style.paddingTop=px+'px';};
 const t=y=>new Touch({identifier:1,target:area,clientX:50,clientY:y});
 const jump=async(chan,base,at)=>{
  for(let i=0;i<60;i++) addMessage('preview',chan,{ts:now-900+i*5,from:i===at?'alex':'river',text:i===at?'ghost: held line':'line '+i,kind:'privmsg',id:base+i});
  setActive('preview','#dev'); await wait(200);
  jumpToMessage('preview',chan,now-900+at*5,'alex',{id:base+at},{live:true}); await wait(700);
  return top(base+at);
 };
 // 1. a picture above it finishes loading (the rows above grow): the line stays put
 let at=await jump('#hold1',8000,30); out.start1=at;
 for(const id of [8010,8020,8028]) grow(id,250); await wait(200);
 out.grown={top:top(8030),inView:inView(8030),start:at};
 // 2. rows above get shorter (decrypted text shorter than its ciphertext)
 for(const id of [8010,8020,8028]) grow(id,0); await wait(200);
 out.shrunk={top:top(8030),inView:inView(8030),start:at};
 // 3. a redraw with taller rows above (catch-up / decrypting draws the chat again)
 getBuf('preview','#hold1').forEach(m=>{ if(m.id>=8001&&m.id<=8029) m.text='a much longer line that wraps across several lines on a phone-sized chat '.repeat(3); });
 renderChat(); await wait(200);
 out.redrawn={top:top(8030),inView:inView(8030),start:at};
 // 4. a plain tap on the chat (no scroll), then more growth above: still held
 area.dispatchEvent(new TouchEvent('touchstart',{touches:[t(300)],bubbles:true}));
 area.dispatchEvent(new TouchEvent('touchend',{touches:[],bubbles:true}));
 grow(8015,300); await wait(200);
 out.tapped={top:top(8030),inView:inView(8030),start:at,held:(typeof _jumpHoldLive==='function'&&!!_jumpHoldLive())};
 // 5. a touch that scrolls lets go: later growth above is not followed
 area.dispatchEvent(new TouchEvent('touchstart',{touches:[t(300)],bubbles:true}));
 area.dispatchEvent(new TouchEvent('touchmove',{touches:[t(200)],bubbles:true}));
 const before=top(8030); grow(8016,300); await wait(200);
 out.scrolled={held:(typeof _jumpHoldLive==='function'&&!!_jumpHoldLive()),anchor:_jumpAnchor,moved:top(8030)-before};
 // 6. the hold runs out
 const saved=typeof JUMP_HOLD_MS==='number'?JUMP_HOLD_MS:10000; window.JUMP_HOLD_MS=600;
 try{ at=await jump('#hold2',8100,30); await wait(700); const b=top(8130); grow(8120,300); await wait(200); out.expired={held:(typeof _jumpHoldLive==='function'&&!!_jumpHoldLive()),moved:top(8130)-b}; }
 finally{ window.JUMP_HOLD_MS=saved; }
 // 7. sending a message goes to the bottom and ends the hold
 at=await jump('#hold3',8200,30);
 addMessage('preview','#hold3',{ts:now,from:(networks.find(n=>n.config.id==='preview')||{}).nick||'me',text:'my reply',kind:'privmsg',id:8299,own:true});
 await wait(400);
 out.sent={held:(typeof _jumpHoldLive==='function'&&!!_jumpHoldLive()),atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10};
 // 8. another chat opened: the hold ends
 at=await jump('#hold4',8300,30); setActive('preview','#dev'); await wait(100);
 out.switched={held:(typeof _jumpHoldLive==='function'&&!!_jumpHoldLive())};
 area.style.overflowAnchor='';
 return out;
})()`);
const near=(o)=>o&&o.inView&&Math.abs(o.top-o.start)<=3;
ok('after a tap\'s jump, pictures loading above the line do not push it out of view',near(tapHold.grown));
ok('after a tap\'s jump, rows above getting shorter do not pull the line out of view',near(tapHold.shrunk));
ok('after a tap\'s jump, a redraw of the chat keeps the line where it was',near(tapHold.redrawn));
ok('after a tap\'s jump, a plain tap on the chat keeps the line held',near(tapHold.tapped)&&tapHold.tapped.held);
ok('after a tap\'s jump, scrolling the chat yourself lets the line go',tapHold.scrolled&&!tapHold.scrolled.held&&!tapHold.scrolled.anchor&&tapHold.scrolled.moved>=250);
ok('a jump\'s hold ends after its time',tapHold.expired&&!tapHold.expired.held&&tapHold.expired.moved>=250);
ok('sending a message after a jump goes to the bottom and ends the hold',tapHold.sent&&!tapHold.sent.held&&tapHold.sent.atBottom);
ok('opening another chat ends a jump\'s hold',tapHold.switched&&!tapHold.switched.held);
if(checks.slice(-8).some(c=>!c.pass))console.error('TAPHOLD',JSON.stringify(tapHold));
// More of the hold: a redraw keeps the line where it was held even when it could not be centred
// (near the start of the chat) and older lines come in above it; a hold that runs out at the
// bottom follows new lines again; a real swipe, and a scroll the page did not make (a desktop
// middle-click autoscroll, a scrollbar dragged), end it and the view stays where it was put; a
// send while the app is coming back cancels the jump being done again as it shows.
const holdSetup=async(chan,base,at,n=60)=>ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 area.style.overflowAnchor='none';
 for(let i=0;i<${n};i++) addMessage('preview','${chan}',{ts:now-900+i*5,from:i===${at}?'alex':'river',text:i===${at}?'ghost: held line':'line '+i,kind:'privmsg',id:${base}+i});
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','${chan}',now-900+${at}*5,'alex',{id:${base}+${at}},{live:true}); await wait(700);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="'+(${base}+${at})+'"]');
 return r?Math.round(r.getBoundingClientRect().top-area.getBoundingClientRect().top):null;
})()`);
const holdTop=id=>ev(`(()=>{const area=document.getElementById('chat-area'),r=document.querySelector('#chat-area .msg-row[data-msg-id="${id}"]');if(!r)return null;const a=area.getBoundingClientRect(),b=r.getBoundingClientRect();return {top:Math.round(b.top-a.top),inView:b.top>=a.top-2&&b.bottom<=a.bottom+2,held:typeof _jumpHoldLive==='function'&&!!_jumpHoldLive(),scrollTop:Math.round(area.scrollTop),atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10};})()`);
const hold2={};
await load(390,844,true);
// a. near the start: not centred; older lines arrive above it and the chat is drawn again
hold2.nearStart=await holdSetup('#hold5',8400,1);
await ev(`(async()=>{const now=Math.floor(Date.now()/1000),buf=getBuf('preview','#hold5');
 for(let i=0;i<30;i++) buf.unshift({ts:now-3000+i,from:'river',text:'older '+i,kind:'privmsg',id:8370+i});
 renderChat(); await new Promise(r=>setTimeout(r,300));})()`);
hold2.afterOlder=await holdTop(8401);
// b. the hold runs out with the chat at its bottom: a new line is followed
await ev(`window._savedHold=typeof JUMP_HOLD_MS==='number'?JUMP_HOLD_MS:10000; window.JUMP_HOLD_MS=1600;`);
try{ await holdSetup('#hold6',8500,59);
 hold2.beforeExpiry=await ev(`({held:typeof _jumpHoldLive==='function'&&!!_jumpHoldLive(),anchor:_jumpAnchor,atBottom:(a=>a.scrollHeight-a.scrollTop-a.clientHeight<10)(document.getElementById('chat-area'))})`);
 await sleep(1300);
 await ev(`addMessage('preview','#hold6',{ts:Math.floor(Date.now()/1000),from:'river',text:'after the hold',kind:'privmsg',id:8599});`); await sleep(500);
 hold2.followed=await holdTop(8599);
}finally{ await ev(`window.JUMP_HOLD_MS=window._savedHold;`); }
// c. a real swipe during the hold: it ends, and later growth above is not undone
await holdSetup('#hold7',8600,30);
const beforeSwipe=await holdTop(8630);
await swipe(200,600,200);
hold2.swiped=await holdTop(8630); hold2.swiped.scrolledBy=hold2.swiped.scrollTop-beforeSwipe.scrollTop;
await ev(`(()=>{const r=document.querySelector('#chat-area .msg-row[data-msg-id="8615"]');if(r)r.style.paddingTop='300px';})()`); await sleep(300);
hold2.swipedLater=await holdTop(8630);
// d. a scroll the page did not make (no touch, wheel or key): it ends, the view stays put
await holdSetup('#hold8',8700,30);
await ev(`(()=>{const a=document.getElementById('chat-area');a.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:1,bubbles:true}));a.scrollTop-=200;})()`); await sleep(300);
hold2.autoscroll=await holdTop(8730);
await ev(`renderChat()`); await sleep(300);
hold2.autoscrollRedrawn=await holdTop(8730);
// a finger's real tap on the held line (it also sends a mouse event) keeps the hold
await holdSetup('#hold10',8900,30);
{ const p=await ev(`(()=>{const r=document.querySelector('#chat-area .msg-row[data-msg-id="8930"]').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
  await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p]}); await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]}); await sleep(200);
  const b=await holdTop(8930);
  await ev(`(()=>{const r=document.querySelector('#chat-area .msg-row[data-msg-id="8915"]');if(r)r.style.paddingTop='300px';})()`); await sleep(300);
  hold2.fingerTap={...(await holdTop(8930)),start:b.top}; }
// a link card growing in the first row on screen (its own layout keeping) does not move the held line
await holdSetup('#hold11',9000,30);
{ const b=await holdTop(9030);
  await ev(`(()=>{const area=document.getElementById('chat-area'),top=area.getBoundingClientRect().top;
   const first=[...area.querySelectorAll('.msg-row')].find(r=>r.getBoundingClientRect().bottom>top);
   const tgt=()=>document.querySelector('#chat-area .msg-row[data-msg-id="9030"]'), start=tgt().getBoundingClientRect().top;
   withTweetLayoutChange(()=>{ first.style.paddingBottom='300px'; });
   return (async()=>{ const off=[]; for(let f=0;f<12;f++){ await new Promise(r=>requestAnimationFrame(r)); off.push(Math.round(tgt().getBoundingClientRect().top-start)); } window._cardOff=off; })();})()`); await sleep(200);
  hold2.card={...(await holdTop(9030)),start:b.top,frames:await ev(`window._cardOff`)}; }
// (and a card growing ABOVE the first row on screen, which the card's own layout keeping corrects
// for: in no frame does the held line move — the two corrections are not both applied)
await holdSetup('#hold15',9400,30);
hold2.cardFrames=await ev(`(async()=>{const area=document.getElementById('chat-area'),top=area.getBoundingClientRect().top;
 const tgt=()=>document.querySelector('#chat-area .msg-row[data-msg-id="9430"]');
 const start=tgt().getBoundingClientRect().top;
 const rows=[...area.querySelectorAll('.msg-row')], i=rows.findIndex(r=>r.getBoundingClientRect().bottom>top);
 const above=rows[Math.max(0,i-2)];
 withTweetLayoutChange(()=>{ above.style.paddingTop='300px'; });
 const off=[]; for(let f=0;f<12;f++){ await new Promise(r=>requestAnimationFrame(r)); off.push(Math.round(tgt().getBoundingClientRect().top-start)); }
 return off;})()`);
// a line taller than the chat, redrawn much shorter, stays on screen
await holdSetup('#hold12',9100,30);
await ev(`(async()=>{const m=getBuf('preview','#hold12').find(x=>x.id===9130); m.text='ghost: '+'tall line '.repeat(600); renderChat(); await new Promise(r=>setTimeout(r,300));
 jumpToMessage('preview','#hold12',m.ts,'alex',{id:9130},{live:true}); await new Promise(r=>setTimeout(r,700));
 m.text='ghost: short now'; renderChat(); await new Promise(r=>setTimeout(r,300));})()`);
hold2.shrunkTall=await holdTop(9130);
// e. the app comes back from the background and you send at once: no jump back to the line
hold2.replay=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 for(let i=0;i<60;i++) addMessage('preview','#hold9',{ts:now-900+i*5,from:i===30?'alex':'river',text:i===30?'ghost: held line':'line '+i,kind:'privmsg',id:8800+i});
 setActive('preview','#dev'); await wait(200);
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#hold9',now-900+150,'alex',{id:8830},{live:true}); await wait(700); }finally{ delete document.hidden; }
 const queued=!!_jumpOnVisible;
 document.dispatchEvent(new Event('visibilitychange'));
 { const inp=document.getElementById('msg-input'), hi=handleInput;
   try{ handleInput=async()=>{ addMessage('preview','#hold9',{ts:now,from:(networks.find(n=>n.config.id==='preview')||{}).nick||'me',text:'my reply',kind:'privmsg',id:8899,own:true}); };
     inp.value='my reply'; await doSend({focus:false}); }finally{ handleInput=hi; inp.value=''; } }
 await wait(800);
 const sent={queued,atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10,held:typeof _jumpHoldLive==='function'&&!!_jumpHoldLive()};
 // (control: the same without a send is jumped to again as the app shows)
 for(let i=0;i<60;i++) addMessage('preview','#hold13',{ts:now-900+i*5,from:i===30?'alex':'river',text:i===30?'ghost: held line':'line '+i,kind:'privmsg',id:9200+i});
 setActive('preview','#dev'); await wait(200);
 // (its first hold runs out while hidden, and the page's own go-to-bottom of a redraw follows:
 // neither is you, so the jump is still done again as it shows, with a hold of its own)
 const savedMs=JUMP_HOLD_MS; JUMP_HOLD_MS=300;
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#hold13',now-900+150,'alex',{id:9230},{live:true}); await wait(700); }finally{ delete document.hidden; JUMP_HOLD_MS=savedMs; }
 const queued2=!!_jumpOnVisible, expired=!_jumpHoldLive(); _jumpAnchor=false; scrollForce(); await wait(100);
 const wentDown=area.scrollHeight-area.scrollTop-area.clientHeight<10;
 document.dispatchEvent(new Event('visibilitychange')); await wait(500);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="9230"]'), a=area.getBoundingClientRect(), b=r?.getBoundingClientRect();
 sent.control={queued:queued2,expired,wentDown,held:!!_jumpHoldLive(),inView:!!b&&b.top>=a.top-2&&b.bottom<=a.bottom+2};
 return sent;
})()`);
await ev(`document.getElementById('chat-area').style.overflowAnchor='';`);
ok('a redraw with older lines above a held line near the start keeps it where it was',hold2.afterOlder&&hold2.afterOlder.inView&&Math.abs(hold2.afterOlder.top-hold2.nearStart)<=3);
ok('a hold that runs out at the bottom of the chat follows new lines again',hold2.beforeExpiry?.held&&hold2.beforeExpiry?.anchor&&hold2.beforeExpiry?.atBottom&&hold2.followed&&hold2.followed.inView&&hold2.followed.atBottom);
ok('a real swipe during a hold ends it, and the view is not pulled back afterwards',hold2.swiped&&Math.abs(hold2.swiped.scrolledBy)>=100&&!hold2.swiped.held&&hold2.swipedLater&&hold2.swipedLater.top-hold2.swiped.top>=250);
ok('a middle-click autoscroll ends a hold and the view stays where it went, also after a redraw',hold2.autoscroll&&!hold2.autoscroll.held&&hold2.autoscroll.top>=300&&hold2.autoscrollRedrawn&&Math.abs(hold2.autoscrollRedrawn.top-hold2.autoscroll.top)<=3);
ok('a finger\'s real tap on the held line keeps the hold',hold2.fingerTap&&hold2.fingerTap.held&&hold2.fingerTap.inView&&Math.abs(hold2.fingerTap.top-hold2.fingerTap.start)<=3);
ok('a link card growing above the held line does not move it',hold2.card&&hold2.card.held&&Math.abs(hold2.card.top-hold2.card.start)<=3&&Array.isArray(hold2.card.frames)&&hold2.card.frames.every(d=>Math.abs(d)<=3)&&Array.isArray(hold2.cardFrames)&&hold2.cardFrames.every(d=>Math.abs(d)<=3));
ok('a held line redrawn much shorter stays on screen',hold2.shrunkTall&&hold2.shrunkTall.inView);
ok('sending as the app comes back cancels the jump being done again',hold2.replay&&hold2.replay.queued&&hold2.replay.atBottom&&!hold2.replay.held&&hold2.replay.control?.queued&&hold2.replay.control?.expired&&hold2.replay.control?.wentDown&&hold2.replay.control?.held&&hold2.replay.control?.inView);
if(checks.slice(-8).some(c=>!c.pass))console.error('TAPHOLD2',JSON.stringify(hold2));
// A left mouse press during a hold (an overlay scrollbar dragged) lets go of the jump: a redraw
// afterwards does not bring the line back. A held join/part line folded up again by a redraw is
// opened again (the chat does not run off to its top). A held line taller than the chat stays
// centred, not top-aligned, when the keyboard shortens the chat.
const hold3={};
await holdSetup('#hold16',9500,30);
await ev(`(()=>{const a=document.getElementById('chat-area');a.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:0,bubbles:true}));a.scrollTop-=200;})()`); await sleep(300);
hold3.left=await holdTop(9530); await ev(`renderChat()`); await sleep(300); hold3.leftRedrawn=await holdTop(9530);
hold3.folded=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 area.style.overflowAnchor='none';
 for(let i=0;i<30;i++) addMessage('preview','#hold17',{ts:now-900+i,from:'river',text:'line '+i,kind:'privmsg',id:9600+i});
 for(let i=0;i<3;i++) addMessage('preview','#hold17',{ts:now-800+i,from:'joiner'+i,text:'',kind:'join'});
 for(let i=0;i<30;i++) addMessage('preview','#hold17',{ts:now-700+i,from:'river',text:'after '+i,kind:'privmsg',id:9640+i});
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#hold17',now-799,'joiner1'); await wait(800);
 const shown=()=>{const r=[...area.querySelectorAll('.msg-row')].find(x=>Number(x.dataset.ts)===now-799&&x.dataset.from==='joiner1');if(!r)return null;const a=area.getBoundingClientRect(),b=r.getBoundingClientRect();return {inView:b.height>0&&b.top>=a.top-2&&b.bottom<=a.bottom+2,top:Math.round(b.top-a.top)};};
 const before=shown(); renderChat(); await wait(300);
 const out={before,after:shown(),scrollTop:Math.round(area.scrollTop),held:!!_jumpHoldLive()};
 area.style.overflowAnchor=''; return out;
})()`);
await holdSetup('#hold18',9700,30);
hold3.tall=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area');
 const m=getBuf('preview','#hold18').find(x=>x.id===9730); m.text='ghost: '+'tall line '.repeat(600); renderChat(); await wait(300);
 jumpToMessage('preview','#hold18',m.ts,'alex',{id:9730},{live:true}); await wait(700);
 const h0=area.clientHeight; area.style.flex='none'; area.style.height=(h0-300)+'px'; await wait(300);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="9730"]'), a=area.getBoundingClientRect(), b=r.getBoundingClientRect(), mid=a.top+a.height/2;
 const out={covers:b.top<mid&&b.bottom>mid,topAligned:Math.abs(b.top-a.top)<=3,centred:Math.abs((b.top+b.bottom)/2-mid)<=3,held:!!_jumpHoldLive()};
 area.style.flex=''; area.style.height=''; return out;
})()`);
await ev(`document.getElementById('chat-area').style.overflowAnchor='';`);
ok('a left mouse press during a hold lets go of the jump: a redraw does not bring the line back',hold3.left&&!hold3.left.held&&hold3.leftRedrawn&&Math.abs(hold3.leftRedrawn.top-hold3.left.top)<=3);
ok('a held join/part line folded up again by a redraw is opened again and stays in view',hold3.folded?.before?.inView&&hold3.folded?.after?.inView&&hold3.folded.scrollTop>0);
ok('a held line taller than the chat stays centred when the chat gets shorter',hold3.tall&&hold3.tall.covers&&hold3.tall.centred&&!hold3.tall.topAligned&&hold3.tall.held);
if(checks.slice(-3).some(c=>!c.pass))console.error('TAPHOLD3',JSON.stringify(hold3));
// A swipe that starts on a line a redraw then takes out of the chat is still seen as a swipe. A
// mouse press after a line arrived below a jump at the bottom does not turn following back on.
// A redraw that crosses the hold's deadline puts the line back before the hold ends. A mouse
// press while the jump waits to be done again as the app shows cancels it; the app rejoining
// the channel by itself does not. A held line dropped from the chat lets go of the jump. A
// join/part group you fold up stays folded.
const hold4={};
await holdSetup('#hold19',9800,30);
hold4.detached=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), row=document.querySelector('#chat-area .msg-row[data-msg-id="9830"]');
 const t=y=>new Touch({identifier:1,target:row,clientX:50,clientY:y});
 row.dispatchEvent(new TouchEvent('touchstart',{touches:[t(400)],bubbles:true}));
 renderChat(); await wait(50);
 const gone=!row.isConnected;
 row.dispatchEvent(new TouchEvent('touchmove',{touches:[t(300)],bubbles:true}));
 row.dispatchEvent(new TouchEvent('touchend',{touches:[],bubbles:true}));
 return {gone,held:!!_jumpHoldLive(),anchor:_jumpAnchor};})()`);
await holdSetup('#hold20',9900,59);
hold4.below=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 addMessage('preview','#hold20',{ts:now,from:'river',text:'a tall one '.repeat(300),kind:'privmsg',id:9960}); await wait(200);
 area.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:0,bubbles:true})); await wait(50);
 const st=area.scrollTop;
 addMessage('preview','#hold20',{ts:now+1,from:'river',text:'and another',kind:'privmsg',id:9961}); await wait(400);
 return {anchor:_jumpAnchor,away:_userScrolledAway,stayed:Math.abs(area.scrollTop-st)<=3};})()`);
hold4.deadline=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 area.style.overflowAnchor='none';
 for(let i=0;i<30;i++) addMessage('preview','#hold21',{ts:now-900+i,from:'river',text:'tall above '.repeat(60),kind:'privmsg',id:10000+i});
 addMessage('preview','#hold21',{ts:now-800,from:'alex',text:'ghost: held line',kind:'privmsg',id:10030});
 for(let i=0;i<100;i++) addMessage('preview','#hold21',{ts:now-700+i,from:'river',text:'below '+i,kind:'privmsg',id:10031+i});
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#hold21',now-800,'alex',{id:10030},{live:true}); await wait(700);
 const topOf=()=>{const r=document.querySelector('#chat-area .msg-row[data-msg-id="10030"]');return r?Math.round(r.getBoundingClientRect().top-area.getBoundingClientRect().top):null;};
 const start=topOf();
 _jumpHold.until=Date.now()-1;   // (the hold's time runs out just as this redraw comes)
 getBuf('preview','#hold21').forEach(m=>{ if(m.id<10030) m.text='short'; }); renderChat();
 _restoreMessageJump();   // (a history page restores once more after its redraw: see prependLogs)
 await wait(200);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="10030"]'), a=area.getBoundingClientRect(), b=r?.getBoundingClientRect();
 const out={start,top:topOf(),inView:!!b&&b.top>=a.top-2&&b.bottom<=a.bottom+2,held:!!_jumpHoldLive()};
 // (and when that redraw also drops the line, the jump is let go of)
 jumpToMessage('preview','#hold21',now-800,'alex',{id:10030},{live:true}); await wait(700);
 _jumpHold.until=Date.now()-1;
 const buf=getBuf('preview','#hold21'); buf.splice(buf.findIndex(m=>m.id===10030),1); renderChat(); await wait(200);
 out.droppedAnchor=_jumpAnchor; out.droppedHeld=!!_jumpHoldLive();
 area.style.overflowAnchor='';
 return out;})()`);
const replayCase=(chan,base,between)=>ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 for(let i=0;i<60;i++) addMessage('preview','${chan}',{ts:now-900+i*5,from:i===30?'alex':'river',text:i===30?'ghost: held line':'line '+i,kind:'privmsg',id:${base}+i});
 setActive('preview','#dev'); await wait(200);
 const savedMs=JUMP_HOLD_MS; JUMP_HOLD_MS=300;
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','${chan}',now-900+150,'alex',{id:${base}+30},{live:true}); await wait(700); }finally{ delete document.hidden; JUMP_HOLD_MS=savedMs; }
 _jumpAnchor=false; area.scrollTop=area.scrollHeight; await wait(100);
 document.dispatchEvent(new Event('visibilitychange'));
 ${between}
 await wait(600);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="'+(${base}+30)+'"]'), a=area.getBoundingClientRect(), b=r?.getBoundingClientRect();
 return {inView:!!b&&b.top>=a.top-2&&b.bottom<=a.bottom+2,atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10};})()`);
hold4.mouseReplay=await replayCase('#hold22',10200,`area.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:0,bubbles:true}));`);
hold4.rejoinReplay=await replayCase('#hold23',10300,`addMessage('preview','#hold23',{ts:now,from:(networks.find(n=>n.config.id==='preview')||{}).nick||'me',text:'',kind:'join'});`);
await holdSetup('#hold24',10400,30);
hold4.dropped=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area');
 const buf=getBuf('preview','#hold24'); buf.splice(buf.findIndex(m=>m.id===10430),1);
 renderChat(); await wait(300);
 return {held:!!_jumpHoldLive(),anchor:_jumpAnchor};})()`);
hold4.fold=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 for(let i=0;i<30;i++) addMessage('preview','#hold25',{ts:now-900+i,from:'river',text:'line '+i,kind:'privmsg',id:10500+i});
 for(let i=0;i<3;i++) addMessage('preview','#hold25',{ts:now-800+i,from:'joiner'+i,text:'',kind:'join'});
 for(let i=0;i<30;i++) addMessage('preview','#hold25',{ts:now-700+i,from:'river',text:'after '+i,kind:'privmsg',id:10540+i});
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#hold25',now-799,'joiner1'); await wait(800);
 const g=[...area.querySelectorAll('.status-condensed')].find(x=>x.classList.contains('expanded'));
 const wasOpen=!!g; g?.querySelector('.sc-summary')?.click();
 const atOnce={held:!!_jumpHold,anchor:_jumpAnchor};
 _restoreMessageJump(); await wait(300);
 return {wasOpen,atOnce,folded:!!g&&!g.classList.contains('expanded'),held:!!_jumpHoldLive()};})()`);
ok('a swipe that starts on a line a redraw takes out of the chat still ends the hold',hold4.detached?.gone&&!hold4.detached.held&&!hold4.detached.anchor);
ok('a mouse press after a line arrived below a jump at the bottom does not turn following back on',hold4.below&&!hold4.below.anchor&&hold4.below.away&&hold4.below.stayed);
ok('a redraw crossing the hold\'s deadline puts the line back where it was held, and the hold ends',hold4.deadline?.inView&&Math.abs(hold4.deadline.top-hold4.deadline.start)<=3&&!hold4.deadline.held&&!hold4.deadline.droppedAnchor&&!hold4.deadline.droppedHeld);
ok('a mouse press as the app shows cancels the jump being done again',hold4.mouseReplay&&!hold4.mouseReplay.inView&&hold4.mouseReplay.atBottom);
ok('the app rejoining the channel by itself does not cancel the jump being done again',hold4.rejoinReplay?.inView);
ok('a held line dropped from the chat lets go of the jump',hold4.dropped&&!hold4.dropped.held&&!hold4.dropped.anchor);
ok('a held join/part group you fold up stays folded',hold4.fold?.wasOpen&&!hold4.fold.atOnce?.held&&!hold4.fold.atOnce?.anchor&&hold4.fold.folded&&!hold4.fold.held);
if(checks.slice(-7).some(c=>!c.pass))console.error('TAPHOLD4',JSON.stringify(hold4));
// A middle-click after a line arrived below a jump at the bottom does not turn following back
// on. Leaving a history window by itself (an automatic rejoin) does not cancel a jump being done
// again as the app shows; "Jump to present" does. Tab to a link off the held view lets go of the
// jump. Real mouse input: a scrollbar dragged and a middle-click end the hold, and the dragged-to
// place survives the next frames and a redraw.
const hold5={};
await holdSetup('#hold26',11000,59);
hold5.middle=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 addMessage('preview','#hold26',{ts:now,from:'river',text:'a tall one '.repeat(300),kind:'privmsg',id:11060}); await wait(200);
 area.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:1,bubbles:true})); await wait(50);
 const st=area.scrollTop;
 addMessage('preview','#hold26',{ts:now+1,from:'river',text:'and another',kind:'privmsg',id:11061}); await wait(400);
 return {anchor:_jumpAnchor,away:_userScrolledAway,stayed:Math.abs(area.scrollTop-st)<=3};})()`);
hold5.history=await ev(`(()=>{
 const before=_jumpEndedAt; _enterHistoryView('preview','#hold27'); _exitHistoryView(); return {stamped:_jumpEndedAt!==before};})()`);
await holdSetup('#hold28',11100,30);
hold5.tab=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area');
 const row=document.querySelector('#chat-area .msg-row[data-msg-id="11158"]'), b=document.createElement('button'); b.textContent='link'; row.appendChild(b);
 document.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true})); b.focus(); await wait(300);
 const a=area.getBoundingClientRect(), r=b.getBoundingClientRect();
 const out={held:!!_jumpHoldLive(),anchor:_jumpAnchor,inView:r.top>=a.top-2&&r.bottom<=a.bottom+2,focused:document.activeElement===b};
 b.remove(); return out;})()`);
await load(1280,800,false);
await holdSetup('#hold29',11200,30);
{ const g=await ev(`(()=>{const a=document.getElementById('chat-area').getBoundingClientRect();return {x:Math.round(a.right-4),y:Math.round(a.top+a.height/2),h:Math.round(a.height)};})()`);
  const st0=(await holdTop(11230)).scrollTop;
  await send('Input.dispatchMouseEvent',{type:'mousePressed',x:g.x,y:g.y,button:'left',clickCount:1});
  for(let i=1;i<=8;i++){ await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:g.x,y:g.y-i*15,button:'left'}); await sleep(16); }
  await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:g.x,y:g.y-120,button:'left',clickCount:1}); await sleep(300);
  hold5.drag=await holdTop(11230); hold5.drag.moved=hold5.drag.scrollTop-st0;
  await ev(`renderChat()`); await sleep(300);
  hold5.dragRedrawn=await holdTop(11230); }
await holdSetup('#hold30',11300,30);
{ const g=await ev(`(()=>{const a=document.getElementById('chat-area').getBoundingClientRect();return {x:Math.round(a.left+a.width/2),y:Math.round(a.top+a.height/2)};})()`);
  await send('Input.dispatchMouseEvent',{type:'mousePressed',x:g.x,y:g.y,button:'middle',clickCount:1});
  await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:g.x,y:g.y,button:'middle',clickCount:1}); await sleep(200);
  hold5.realMiddle=await ev(`({held:!!_jumpHoldLive(),anchor:_jumpAnchor})`); }
await ev(`document.getElementById('chat-area').style.overflowAnchor='';`);
ok('a middle-click after a line arrived below a jump at the bottom does not turn following back on',hold5.middle&&!hold5.middle.anchor&&hold5.middle.away&&hold5.middle.stayed);
ok('leaving a history window by itself does not cancel a jump being done again as the app shows',hold5.history&&!hold5.history.stamped);
ok('Tab to a link in the chat during a hold lets go of the jump; the link stays in view',hold5.tab&&!hold5.tab.held&&!hold5.tab.anchor&&hold5.tab.inView&&hold5.tab.focused);
ok('a real scrollbar drag ends a hold and the dragged-to place survives a redraw',hold5.drag&&Math.abs(hold5.drag.moved)>=50&&!hold5.drag.held&&hold5.dragRedrawn&&Math.abs(hold5.dragRedrawn.scrollTop-hold5.drag.scrollTop)<=3);
ok('a real middle-click ends a hold and lets go of the jump',hold5.realMiddle&&!hold5.realMiddle.held&&!hold5.realMiddle.anchor);
if(checks.slice(-5).some(c=>!c.pass))console.error('TAPHOLD5',JSON.stringify(hold5));
// Catch-up that drops the held line leaves the chat where it is (no pull to the bottom). A swipe
// toward newer lines after a tall line arrived below a jump at the bottom does not turn following
// back on. A line dropped after its hold has run out lets go of the jump.
await load(390,844,true);
const hold6={};
await holdSetup('#hold31',11400,30);
hold6.sync=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 const buf=getBuf('preview','#hold31'); buf.splice(buf.findIndex(m=>m.id===11430),1);
 const st=area.scrollTop;
 try{ await appendSyncLines('preview','#hold31',[{id:11470,ts:now,from:'river',text:'caught up',kind:'privmsg'}]); }catch(e){ return {error:String(e)}; }
 await wait(400);
 return {anchor:_jumpAnchor,away:_userScrolledAway,atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10,moved:Math.round(area.scrollTop-st)};})()`);
await holdSetup('#hold32',11500,59);
hold6.swipeDown=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 addMessage('preview','#hold32',{ts:now,from:'river',text:'a tall one '.repeat(300),kind:'privmsg',id:11560}); await wait(200);
 const t=y=>new Touch({identifier:1,target:area,clientX:50,clientY:y});
 area.dispatchEvent(new TouchEvent('touchstart',{touches:[t(500)],bubbles:true}));
 area.dispatchEvent(new TouchEvent('touchmove',{touches:[t(400)],bubbles:true}));
 area.scrollTop+=100; await wait(50);
 area.dispatchEvent(new TouchEvent('touchend',{touches:[],bubbles:true})); await wait(500);
 const st=area.scrollTop;
 addMessage('preview','#hold32',{ts:now+1,from:'river',text:'and another',kind:'privmsg',id:11561}); await wait(400);
 return {anchor:_jumpAnchor,away:_userScrolledAway,stayed:Math.abs(area.scrollTop-st)<=3};})()`);
await holdSetup('#hold33',11600,30);
hold6.afterHold=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area');
 _jumpHold.until=Date.now()-1; await wait(150);
 const expired=!_jumpHold&&_jumpAnchor;
 const buf=getBuf('preview','#hold33'); buf.splice(buf.findIndex(m=>m.id===11630),1); renderChat(); await wait(200);
 return {expired,anchor:_jumpAnchor};})()`);
await ev(`document.getElementById('chat-area').style.overflowAnchor='';`);
ok('catch-up that drops the held line leaves the chat where it is',hold6.sync&&!hold6.sync.error&&!hold6.sync.anchor&&hold6.sync.away&&!hold6.sync.atBottom&&Math.abs(hold6.sync.moved)<=3);
ok('a swipe toward newer lines after a tall line arrived below a jump does not turn following back on',hold6.swipeDown&&!hold6.swipeDown.anchor&&hold6.swipeDown.away&&hold6.swipeDown.stayed);
ok('a line dropped after its hold has run out lets go of the jump',hold6.afterHold?.expired&&!hold6.afterHold.anchor);
if(checks.slice(-3).some(c=>!c.pass))console.error('TAPHOLD6',JSON.stringify(hold6));
// Catch-up after you let go of a jump above the bottom (a mouse press) leaves the chat where it
// is. A queued jump to be done again as the app shows: not cancelled by leaving a history window
// by itself; cancelled by Enter in the message box, by Tab to a control in the chat and by
// folding the jump's group. After a hold: a redraw that folds the jump's group up opens it
// again; the chat getting shorter keeps the line's last place (not the middle).
const hold7={};
await holdSetup('#hold36',11700,30);
hold7.syncAfterPress=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 area.dispatchEvent(new PointerEvent('pointerdown',{pointerType:'mouse',button:0,bubbles:true})); await wait(50);
 const st=area.scrollTop;
 try{ await appendSyncLines('preview','#hold36',[{id:11770,ts:now,from:'river',text:'caught up',kind:'privmsg'}]); }catch(e){ return {error:String(e)}; }
 await wait(400);
 return {atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10,moved:Math.round(area.scrollTop-st)};})()`);
hold7.history=await replayCase('#hold37',11800,`_enterHistoryView('preview','#hold38'); _exitHistoryView();`);
hold7.enter=await replayCase('#hold39',11900,`{ const inp=document.getElementById('msg-input'), hi=handleInput;
  handleInput=async()=>{ addMessage('preview','#hold39',{ts:now,from:(networks.find(n=>n.config.id==='preview')||{}).nick||'me',text:'my reply',kind:'privmsg',id:11999,own:true}); };
  try{ inp.value='my reply'; inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await wait(100); }finally{ handleInput=hi; inp.value=''; } }`);
hold7.tab=await replayCase('#hold40',12000,`{ const row=document.querySelector('#chat-area .msg-row[data-msg-id="12058"]'), b=document.createElement('button'); b.textContent='link'; row.appendChild(b);
  document.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true})); b.focus(); }`);
const foldCase=(chan,base,expire,between)=>ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 for(let i=0;i<30;i++) addMessage('preview','${chan}',{ts:now-900+i,from:'river',text:'line '+i,kind:'privmsg',id:${base}+i});
 for(let i=0;i<3;i++) addMessage('preview','${chan}',{ts:now-800+i,from:'joiner'+i,text:'',kind:'join'});
 for(let i=0;i<40;i++) addMessage('preview','${chan}',{ts:now-700+i,from:'river',text:'after '+i,kind:'privmsg',id:${base}+40+i});
 setActive('preview','#dev'); await wait(200);
 const shown=()=>{const r=[...area.querySelectorAll('.msg-row')].find(x=>Number(x.dataset.ts)===now-799&&x.dataset.from==='joiner1');if(!r)return {inView:false};const a=area.getBoundingClientRect(),b=r.getBoundingClientRect();return {inView:b.height>0&&b.top>=a.top-2&&b.bottom<=a.bottom+2,folded:!r.closest('.status-condensed')?.classList.contains('expanded')};};
 ${expire}
 ${between}
 await wait(600);
 return {...shown(),anchor:_jumpAnchor};})()`);
hold7.foldReplay=await foldCase('#hold41',12100,`
 const savedMs=JUMP_HOLD_MS; JUMP_HOLD_MS=300;
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#hold41',now-799,'joiner1'); await wait(800); }finally{ delete document.hidden; JUMP_HOLD_MS=savedMs; }
 document.dispatchEvent(new Event('visibilitychange'));`,
 `[...area.querySelectorAll('.status-condensed.expanded')].forEach(g=>g.querySelector('.sc-summary')?.click());`);
hold7.foldRedraw=await foldCase('#hold42',12200,`
 jumpToMessage('preview','#hold42',now-799,'joiner1'); await wait(800);
 _jumpHold.until=Date.now()-1; await wait(150);`,`renderChat();`);
await holdSetup('#hold43',12300,1);
hold7.resize=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area');
 const topOf=()=>{const r=document.querySelector('#chat-area .msg-row[data-msg-id="12301"]'),a=area.getBoundingClientRect(),b=r.getBoundingClientRect();return {top:Math.round(b.top-a.top),mid:Math.abs((b.top+b.bottom)/2-(a.top+a.height/2))<=3};};
 const start=topOf().top;
 _jumpHold.until=Date.now()-1; await wait(150);
 // (older lines come in above it too: it could be centred now)
 const now=Math.floor(Date.now()/1000), buf=getBuf('preview','#hold43');
 for(let i=0;i<30;i++) buf.unshift({ts:now-5000+i,from:'river',text:'older '+i,kind:'privmsg',id:12260+i});
 const h0=area.clientHeight; area.style.flex='none'; area.style.height=(h0-300)+'px'; await wait(100);
 renderChat(); await wait(200);
 const out={start,...topOf(),anchor:_jumpAnchor};
 area.style.flex=''; area.style.height=''; return out;})()`);
await ev(`document.getElementById('chat-area').style.overflowAnchor='';`);
ok('catch-up after you let go of a jump above the bottom leaves the chat where it is',hold7.syncAfterPress&&!hold7.syncAfterPress.error&&!hold7.syncAfterPress.atBottom&&Math.abs(hold7.syncAfterPress.moved)<=3);
ok('leaving a history window by itself does not cancel a queued jump being done again',hold7.history?.inView);
ok('Enter in the message box cancels a queued jump being done again',hold7.enter&&!hold7.enter.inView&&hold7.enter.atBottom);
ok('Tab to a control in the chat cancels a queued jump being done again',hold7.tab&&!hold7.tab.inView);
ok('folding the jump\'s group cancels a queued jump being done again',hold7.foldReplay&&hold7.foldReplay.folded&&!hold7.foldReplay.anchor);
ok('after a hold, a redraw that folds the jump\'s group up opens it again',hold7.foldRedraw?.inView);
ok('after a hold, a shorter chat keeps the line\'s last place, not the middle',hold7.resize&&Math.abs(hold7.resize.top-hold7.resize.start)<=3&&!hold7.resize.mid);
if(checks.slice(-7).some(c=>!c.pass))console.error('TAPHOLD7',JSON.stringify(hold7));
// A tap still waiting for its message (the app catching up) stops waiting once you send: the
// message arriving afterwards does not pull the chat up to it.
hold7.waitSend=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), area=document.getElementById('chat-area'), now=Math.floor(Date.now()/1000);
 setActive('preview','#dev'); await wait(200);
 addMessage('preview','#hold44',{ts:now-2000,from:'river',text:'older',kind:'privmsg',id:12399});
 jumpToMessage('preview','#hold44',now-900+25,'alex',{id:12405},{live:true}); await wait(500);
 { const inp=document.getElementById('msg-input'), hi=handleInput;
   handleInput=async()=>{ addMessage('preview','#hold44',{ts:now,from:(networks.find(n=>n.config.id==='preview')||{}).nick||'me',text:'my reply',kind:'privmsg',id:12499,own:true}); };
   try{ inp.value='my reply'; await doSend({focus:false}); }finally{ handleInput=hi; inp.value=''; } }
 for(let i=0;i<60;i++) addMessage('preview','#hold44',{ts:now-900+i*5,from:i===5?'alex':'river',text:i===5?'ghost: arrives late':'line '+i,kind:'privmsg',id:12400+i});
 await wait(800);
 const r=document.querySelector('#chat-area .msg-row[data-msg-id="12405"]'), a=area.getBoundingClientRect(), b=r?.getBoundingClientRect();
 return {jumped:!!b&&b.top>=a.top-2&&b.bottom<=a.bottom+2,flash:!!r?.classList.contains('flash')};})()`);
ok('a tap still waiting for its message stops waiting once you send',hold7.waitSend&&!hold7.waitSend.jumped&&!hold7.waitSend.flash);
// A tap with the line's id waits for that line (not another line of the same sender in the
// same second); "Jump to latest" and scroll keys end a tap's wait like a touch does; choosing
// an emoji with a mouse gives the message box its cursor back when it had it.
await load(1280,800,false);
const tapMore=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), now=Math.floor(Date.now()/1000), out={};
 const row=id=>document.querySelector('#chat-area .msg-row[data-msg-id="'+id+'"]');
 for(let i=0;i<40;i++) addMessage('preview','#same',{ts:i===5?now-600:now-900+i,from:i===5?'alex':'river',text:i===5?'first line':'x '+i,kind:'privmsg',id:7400+i});
 addMessage('preview','#same',{ts:now-600,from:'alex',text:'no id yet, same second',kind:'privmsg'});
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#same',now-600,'alex',{id:7450},{live:true}); await wait(800);
 out.notOther=!row(7405)?.classList.contains('flash')&&![...document.querySelectorAll('#chat-area .msg-row.flash')].length;
 addMessage('preview','#same',{ts:now-600,from:'alex',text:'second line, the tapped one',kind:'privmsg',id:7450});
 for(let i=0;i<30;i++) addMessage('preview','#same',{ts:now-500+i,from:'sam',text:'after '+i,kind:'privmsg',id:7460+i});
 await wait(800); out.exact=!!row(7450)?.classList.contains('flash');
 const area=document.getElementById('chat-area'), bottom=()=>area.scrollHeight-area.scrollTop-area.clientHeight<10;
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#later1',now-600,'alex',{id:7605},{live:true}); await wait(400);
 document.getElementById('scroll-bottom-btn').click(); await wait(200);
 for(let i=0;i<40;i++) addMessage('preview','#later1',{ts:now-625+i*5,from:i===5?'alex':'sam',text:'l '+i,kind:'privmsg',id:7600+i});
 await wait(700); out.latestStops=!row(7605)?.classList.contains('flash');
 setActive('preview','#dev'); await wait(200);
 jumpToMessage('preview','#later2',now-600,'alex',{id:7705},{live:true}); await wait(400);
 document.body.dispatchEvent(new KeyboardEvent('keydown',{key:'PageUp',bubbles:true})); await wait(200);
 for(let i=0;i<40;i++) addMessage('preview','#later2',{ts:now-625+i*5,from:i===5?'alex':'sam',text:'k '+i,kind:'privmsg',id:7700+i});
 await wait(700); out.keyStops=!row(7705)?.classList.contains('flash');
 setActive('preview','#dev'); await wait(200);
 const inp=document.getElementById('msg-input'), b=document.getElementById('emoji-btn');
 inp.value='hi'; inp.focus(); inp.setSelectionRange(2,2);
 b.dispatchEvent(new PointerEvent('pointerdown',{bubbles:true})); b.focus(); b.dispatchEvent(new MouseEvent('click',{bubbles:true,detail:1}));
 for(let i=0;i<40&&!document.querySelector('#reaction-picker .rp-emoji');i++) await wait(50);
 document.querySelector('#reaction-picker .rp-emoji')?.click();
 out.typing=document.activeElement===inp&&inp.value.length>2; inp.value='';
 return out;
})()`);
ok('a tap with the line id waits for that line, not another line of the sender in the same second',tapMore.notOther&&tapMore.exact);
ok('"Jump to latest" and scroll keys end a tap\'s wait for its message',tapMore.latestStops&&tapMore.keyStops);
ok('choosing an emoji with the mouse gives the message box its cursor back when it had it',tapMore.typing);
if(checks.slice(-3).some(c=>!c.pass))console.error('TAPMORE',JSON.stringify(tapMore));
// DeepSeek is offered for Translation and AI bots, with deepseek-v4-pro filled in.
ok('DeepSeek is an AI provider for Translation and bots, deepseek-v4-pro by default',await ev(`AI_PROVIDER_OPTIONS.some(([id,label])=>id==='deepseek'&&label==='DeepSeek')&&translationModel('deepseek')==='deepseek-v4-pro'&&_aiModelHint('deepseek')==='deepseek-v4-pro'`));
// DeepSeek's models as a list (V4 Pro, Flash, Other model…) in Translation and the AI bots;
// the box below is what is saved, and "Other model…" shows it for any other name.
const modelPick=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), out={};
 openTranslationPanel(); await wait(200);
 const f=translationFields();
 f.provider.value='deepseek'; populateTranslationProvider();
 out.trList=!f.modelChoice.hidden&&[...f.modelChoice.options].map(o=>o.value).join(',')==='deepseek-v4-pro,deepseek-flash,'&&f.modelChoice.value==='deepseek-v4-pro'&&f.model.hidden&&f.model.value==='deepseek-v4-pro'&&getComputedStyle(f.model).display==='none';
 f.modelChoice.value='deepseek-flash'; f.modelChoice.dispatchEvent(new Event('change',{bubbles:true}));
 out.trFlash=f.model.value==='deepseek-flash';
 f.modelChoice.value=''; f.modelChoice.dispatchEvent(new Event('change',{bubbles:true}));
 out.trOther=!f.model.hidden&&f.model.value===''&&getComputedStyle(f.model).display!=='none';
 // A typed Other name survives trying a preset and coming back.
 f.model.value='deepseek-mine'; f.modelChoice.value='deepseek-flash'; f.modelChoice.dispatchEvent(new Event('change',{bubbles:true}));
 f.modelChoice.value=''; f.modelChoice.dispatchEvent(new Event('change',{bubbles:true}));
 out.trOtherKept=f.model.value==='deepseek-mine'; f.model.value='';
 const lab=()=>document.querySelector('#translation-panel label[for="translation-model"],#translation-panel label[for="translation-model-choice"]');
 out.trLabel=lab()?.textContent==='Model'&&lab()?.htmlFor==='translation-model-choice';
 f.provider.value='openai'; populateTranslationProvider();
 out.trPlain=f.modelChoice.hidden&&!f.model.hidden&&lab()?.textContent==='Model ID'&&lab()?.htmlFor==='translation-model';
 // A model typed for DeepSeek (not saved) is kept while looking at another service.
 f.provider.value='deepseek'; populateTranslationProvider(); f.modelChoice.value=''; f.modelChoice.dispatchEvent(new Event('change',{bubbles:true}));
 f.model.value='deepseek-typed-x'; f.provider.value='openai'; populateTranslationProvider(); f.provider.value='deepseek'; populateTranslationProvider();
 out.trKeep=f.model.value==='deepseek-typed-x'&&!f.model.hidden&&f.modelChoice.value==='';
 try{ closeTranslationPanel(); }catch(_){}
 // AI bots card: a model of another provider becomes DeepSeek's first when DeepSeek is picked.
 const box=document.createElement('div'); box.innerHTML=_aiCard({provider:'openai',model:'gpt-4o-mini'}); document.body.appendChild(box);
 try{
  const sel=box.querySelector('[data-ai-modelchoice]'), inp=box.querySelector('[data-ai="model"]'), prov=box.querySelector('[data-ai="provider"]');
  _syncModelChoice(sel,inp,'openai'); out.botPlain=sel.hidden&&!inp.hidden&&inp.value==='gpt-4o-mini';
  prov.value='deepseek'; _syncModelChoice(sel,inp,'deepseek',{fresh:true});
  out.botList=!sel.hidden&&inp.hidden&&inp.value==='deepseek-v4-pro';
  sel.value='deepseek-flash'; _pickModelChoice(sel,inp); out.botFlash=inp.value==='deepseek-flash';
  // A saved custom DeepSeek model shows as "Other model…" with its name in the box.
  inp.value='deepseek-something-new'; _syncModelChoice(sel,inp,'deepseek'); out.botOther=sel.value===''&&!inp.hidden;
 }finally{ box.remove(); }
 // A bot card opened with DeepSeek and no model saved gets V4 Pro in its box (saved as such);
 // a key typed for one provider is cleared when another provider is picked.
 const card=document.createElement('div'); card.innerHTML=_aiCard({provider:'deepseek'}); document.body.appendChild(card);
 try{
  _aiProviderChange(); out.botDefault=card.querySelector('[data-ai="model"]').value==='deepseek-v4-pro';
  document.getElementById('ai-key-input').value='sk-test-dummy';
  card.querySelector('[data-ai="provider"]').value='openai'; _aiProviderChange(true);
  out.keyCleared=document.getElementById('ai-key-input').value==='';
  // Back and forth: each provider gets its own model again.
  const pv=card.querySelector('[data-ai="provider"]'), mv=card.querySelector('[data-ai="model"]');
  mv.value='gpt-4o-mini'; pv.value='deepseek'; _aiProviderChange(true);
  const ds=mv.value; pv.value='openai'; _aiProviderChange(true);
  out.modelBack=ds==='deepseek-v4-pro'&&mv.value==='gpt-4o-mini'&&!mv.hidden;
  // An "Other model…" DeepSeek model comes back too after switching away and back.
  pv.value='deepseek'; _aiProviderChange(true); mv.value='deepseek-custom-x';
  pv.value='openai'; _aiProviderChange(true); pv.value='deepseek'; _aiProviderChange(true);
  out.otherBack=mv.value==='deepseek-custom-x'&&!mv.hidden&&card.querySelector('[data-ai-modelchoice]').value==='';
  // "Other model…" chosen, model not typed yet, then a key saved: the server's key report leaves
  // the choice alone (it used to put V4 Pro back, which the next Save bots would have saved).
  const mc=card.querySelector('[data-ai-modelchoice]'); mc.value=''; _pickModelChoice(mc,mv); mv.value='';
  const ov=document.getElementById('bot-overlay'), wasShown=ov?.classList.contains('show');
  ov?.classList.add('show');
  try{ handleEvent({type:'ai_keys_set',providers:['deepseek']}); }catch(e){ out.keyErr=String(e); }
  if(!wasShown) ov?.classList.remove('show');
  out.keyState={choice:mc.value,model:mv.value,hidden:mv.hidden,status:document.getElementById('ai-key-status')?.textContent};
  out.keyLeavesOther=mc.value===''&&mv.value===''&&!mv.hidden&&document.getElementById('ai-key-status')?.textContent==='key saved ✓';
 }finally{ card.remove(); }
 return out;
})()`);
ok('DeepSeek in Translation: V4 Pro / Flash / Other model… list fills the model box; other providers keep the box',modelPick.trList&&modelPick.trFlash&&modelPick.trOther&&modelPick.trOtherKept&&modelPick.trLabel&&modelPick.trPlain&&modelPick.trKeep);
ok('DeepSeek in AI bots: the same list; another provider\'s model becomes V4 Pro; a saved other name shows as Other',modelPick.botPlain&&modelPick.botList&&modelPick.botFlash&&modelPick.botOther&&modelPick.botDefault&&modelPick.keyCleared&&modelPick.modelBack&&modelPick.otherBack);
ok('DeepSeek in AI bots: a saved key leaves "Other model…" (being typed) as it is',modelPick.keyLeavesOther);
if(checks.slice(-3).some(c=>!c.pass))console.error('MODELPICK',JSON.stringify(modelPick));
// The highlight done again when the app shows lasts its full time: the timer of the pass made
// while hidden (and a mention's own timer) do not take it off early.
await load(390,844,true);
const flashKeep=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), now=Math.floor(Date.now()/1000);
 for(let i=0;i<50;i++) addMessage('preview','#keep',{ts:now-900+i*5,from:i===5?'alex':'river',text:i===5?'ghost: keep it':'k '+i,kind:'privmsg',id:7800+i,mentioned:i===5});
 setActive('preview','#dev'); await wait(200);
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#keep',now-900+25,'alex',{id:7805},{live:true}); await wait(1000); }finally{ delete document.hidden; }
 document.dispatchEvent(new Event('visibilitychange'));
 await wait(4700);   // past the hidden pass's 5 s, within the shown pass's 5 s
 const row=document.querySelector('#chat-area .msg-row[data-msg-id="7805"]');
 const still=!!row?.classList.contains('flash');
 await wait(1200);
 return {still,gone:!row?.classList.contains('flash')};
})()`);
ok('the highlight done again when the app shows lasts its full 5 s, then goes',flashKeep.still&&flashKeep.gone);
if(!checks.at(-1).pass)console.error('FLASHKEEP',JSON.stringify(flashKeep));
// A channel mention the server marks as history (bouncer playback) is shown but raises no
// alert, Notices entry or unread, as its push is skipped; the same line live does.
const playbackQuiet=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), now=Math.floor(Date.now()/1000), seen=[];
 const scn=_showChatNotification, hf=document.hasFocus;
 _showChatNotification=(t,b,m)=>{seen.push(m.target);}; document.hasFocus=()=>false;
 try{
  setActive('preview','#dev'); await wait(100);
  const before=(unread.get('preview/#music')||0), notes=mentionsList.length;
  handleEvent({type:'irc_message',conn_id:'preview',from:'replayer',target:'#music',text:'ghost: from the bouncer',ts:now-20,kind:'Privmsg',msg_id:991001,history:true});
  await wait(400);
  const quiet={unread:(unread.get('preview/#music')||0)===before,notes:mentionsList.length===notes,alerts:seen.length===0,
   shown:getBuf('preview','#music').some(m=>m.text==='ghost: from the bouncer')};
  handleEvent({type:'irc_message',conn_id:'preview',from:'liveone',target:'#music',text:'ghost: live now',ts:now,kind:'Privmsg',msg_id:991002});
  await wait(400);
  return {quiet,liveAlert:seen.includes('#music'),liveUnread:(unread.get('preview/#music')||0)>before};
 }finally{ _showChatNotification=scn; document.hasFocus=hf; }
})()`);
ok('a channel mention marked as bouncer playback shows without alert, Notices entry or unread; a live one alerts',
 playbackQuiet.quiet.unread&&playbackQuiet.quiet.notes&&playbackQuiet.quiet.alerts&&playbackQuiet.quiet.shown&&playbackQuiet.liveAlert&&playbackQuiet.liveUnread);
if(!checks.at(-1).pass)console.error('PLAYBACKQUIET',JSON.stringify(playbackQuiet));
// A tapped notification waits behind Translation settings (an unsaved key or model choice is
// not thrown away), and runs once it is closed.
ok('a tap waits behind Translation settings until they are closed',await ev(`(async()=>{openTranslationPanel();await new Promise(r=>setTimeout(r,200));const b=_tapBlocked();closeTranslationPanel();await new Promise(r=>setTimeout(r,200));return b&&!_tapBlocked();})()`));
// Bots: an enabled AI chatbot with no model is not saved (it could not answer), with a message.
const botBlank=await ev(`(()=>{
 const body=document.createElement('div'); body.id='bot-body-test'; document.body.appendChild(body);
 const sent=[], ow=wsend, toasts=[], ot=showToast;
 wsend=f=>{sent.push(f);return true;}; showToast=t=>toasts.push(t);
 try{
  body.innerHTML='<button id="bot-master" class="on"></button>'+_aiCard({provider:'deepseek',enabled:true,model:''});
  _aiProviderChange(); const sel=body.querySelector('[data-ai-modelchoice]'), inp=body.querySelector('[data-ai="model"]');
  sel.value=''; _pickModelChoice(sel,inp); inp.value='';
  saveBotConfig();
  const refused=!sent.some(f=>f.type==='save_bot_config')&&toasts.some(t=>/needs a model/.test(t));
  inp.value='deepseek-flash'; saveBotConfig();
  return {refused,saved:sent.some(f=>f.type==='save_bot_config'&&JSON.parse(f.config).ai.model==='deepseek-flash')};
 }finally{ wsend=ow; showToast=ot; body.remove(); }
})()`);
ok('Bots: an enabled AI chatbot with no model is not saved; with one it is',botBlank.refused&&botBlank.saved);
if(!checks.at(-1).pass)console.error('BOTBLANK',JSON.stringify(botBlank));
// The exact-line rule also holds when the app shows again and on redraws: if the tapped row is
// gone, another line of the same sender and second is not highlighted instead.
await load(390,844,true);
const wakeExact=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), now=Math.floor(Date.now()/1000);
 for(let i=0;i<40;i++) addMessage('preview','#wx',{ts:i===5?now-600:now-900+i,from:i===5?'alex':'river',text:i===5?'the tapped line':'w '+i,kind:'privmsg',id:i===5?7905:7900+i});
 setActive('preview','#dev'); await wait(200);
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#wx',now-600,'alex',{id:7905},{live:true}); await wait(600); }finally{ delete document.hidden; }
 const buf=getBuf('preview','#wx'); const at=buf.findIndex(m=>m.id===7905);
 buf.splice(at,1,{ts:now-600,from:'alex',text:'another line, same second, no id',kind:'privmsg'}); renderChat(); await wait(100);
 document.dispatchEvent(new Event('visibilitychange')); await wait(500);
 return {wrong:[...document.querySelectorAll('#chat-area .msg-row.flash')].some(r=>/another line/.test(r.textContent))};
})()`);
ok('after waking, a tap never highlights another line of the same sender and second',!wakeExact.wrong);
// A tap waits behind the paste prompt and a text question (it doesn't switch chats beneath them).
ok('a tap waits behind the paste prompt and a text question',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)); _overlayOpen('smartPaste',()=>{}); const a=_tapBlocked(); _overlayClose('smartPaste'); await w(150);
 const p=customPrompt('q',''); await w(150); const b=_tapBlocked(); document.getElementById('custom-prompt-ok').click(); await p; await w(150);
 return a&&b&&!_tapBlocked();})()`));
// Waking up: the tapped line gone in a redraw comes back a second later — it is still scrolled
// to and highlighted (the wait covers the redraw).
await load(390,844,true);
const wakeLate=await ev(`(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms)), now=Math.floor(Date.now()/1000);
 for(let i=0;i<40;i++) addMessage('preview','#wl',{ts:now-900+i*5,from:i===5?'alex':'river',text:i===5?'late row':'l '+i,kind:'privmsg',id:7950+i});
 setActive('preview','#dev'); await wait(200);
 Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
 try{ jumpToMessage('preview','#wl',now-900+25,'alex',{id:7955},{live:true}); await wait(600); }finally{ delete document.hidden; }
 const buf=getBuf('preview','#wl'), at=buf.findIndex(m=>m.id===7955), kept=buf[at];
 buf.splice(at,1); renderChat(); await wait(50);
 document.dispatchEvent(new Event('visibilitychange')); await wait(1000);
 buf.splice(at,0,kept); renderChat(); await wait(600);
 const row=document.querySelector('#chat-area .msg-row[data-msg-id="7955"]');
 return {flash:!!row?.classList.contains('flash')};
})()`);
ok('waking: a tapped line that comes back after a redraw is still highlighted',wakeLate.flash);
// One question closing and the next opening at once (a passphrase change asks twice): a
// waiting tap does not run beneath the second one; it runs once that one is answered too.
ok('a waiting tap does not slip in between two questions asked one after the other',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)); let ran=false;
 const p1=customPrompt('first',''); await w(100); _afterCoverGone(()=>{ran=true;});
 document.getElementById('custom-prompt-ok').click(); await p1; const p2=customPrompt('second',''); await w(500);
 const under=ran; document.getElementById('custom-prompt-ok').click(); await p2; await w(500);
 return !under&&ran;})()`));
// A tap on a push from the user named "status" opens that person's chat, not the server window.
ok('a push from the user named status opens their chat, not the server window',await ev(`_tapTarget('status','status')===_dmTarget('status')&&_tapTarget('status','*')==='status'&&_tapTarget('#dev','status')==='#dev'`));
// Muting the private chat with the user named "status" mutes its pushes too (the IRC nick).
ok('muting the status chat sends the IRC nick to the push settings',await ev(`(()=>{
 const sent=[], op=_pushSettingsPut, np=_notifPrefs, st=sessionToken, m0=localStorage.getItem('cryptirc_muted');
 _pushSettingsPut=async p=>{sent.push(p);return true;}; _notifPrefs={enabled:true,muted_channels:[],muted_networks:[]}; sessionToken=sessionToken||'t';
 try{ const m=loadMuted(); m['preview/'+_STATUS_NICK_Q]=true; localStorage.setItem('cryptirc_muted',JSON.stringify(m)); _syncMutedChannelsToServer();
  const c=(sent[0]||{}).muted_channels||[];
  return c.includes('preview/status')&&!c.includes('preview/'+_STATUS_NICK_Q);
 }finally{ _pushSettingsPut=op; _notifPrefs=np; sessionToken=st; if(m0==null) localStorage.removeItem('cryptirc_muted'); else localStorage.setItem('cryptirc_muted',m0); }
})()`));
// A tap while a reply is being written waits (opening another chat would leave the reply's
// words ready to go there); it goes ahead once the reply is sent, cancelled or emptied.
await load(1280,800,false);
ok('a tap waits while a reply is written; cancelling the reply with its words still in the box keeps it waiting; an empty box lets it go',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input'); let ran=false;
 setActive('preview','#dev'); await w(100);
 _replyTo={nick:'Alex',text:'hi',conn_id:'preview',target:'#dev'}; inp.value='my private reply';
 _afterCoverGone(()=>{ran=true;},{conn_id:'preview',target:'#lounge'}); await w(500); const waited=!ran&&inp.value==='my private reply';
 cancelReply(); await w(500); const stillWaits=!ran;
 inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); await w(500);
 return waited&&stillWaits&&ran;})()`));
// A plain draft (no reply) holds a FIRST tap for another chat; a tap for the chat on screen goes
// at once; once a send empties the box, the held tap goes ahead. (The fixture has no network, so
// the IRC send itself is stubbed: the composer's own clearing after a send runs for real.)
ok('a draft holds a first tap for another chat; one for this chat goes; Send lets the held one go',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input');
 const saved={hi:handleInput}; const sent=[]; let here=false,there=false;
 try{
  handleInput=async(text)=>{sent.push(text);};
  setActive('preview','#dev'); await w(100); _replyTo=null; inp.value='draft for dev';
  _afterCoverGone(()=>{here=true;},{conn_id:'preview',target:'#dev'});
  _afterCoverGone(()=>{there=true;},{conn_id:'preview',target:'#lounge'}); await w(500);
  const held=here&&!there&&inp.value==='draft for dev';
  // Same chat only by the careful comparison: "#DEV" is #dev; "#Ä" is not "#ä" (a network can
  // keep them apart), so a tap for it is held too.
  const ascii=_tapHeldByText({conn_id:'preview',target:'#DEV'})===false;
  const was=active; active={conn_id:'preview',target:'#ä'};
  const uni=_tapHeldByText({conn_id:'preview',target:'#Ä'})===true; active=was;
  if(!ascii||!uni) return false;
  await doSend(); await w(800);
  return held&&sent.includes('draft for dev')&&inp.value===''&&there;
 }finally{ handleInput=saved.hi; inp.value=''; }
})()`));
// A tap while the app is still signing in (waking) waits for sign-in, then goes the way any tap
// goes: words typed meanwhile for the chat on screen hold it (they never move to the tapped chat).
ok('a tap waiting for sign-in keeps a draft typed meanwhile, checks sign-in again when it goes on, and a newer tap wins',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input');
 const saved={ws,authed:_wsAuthed};
 try{
  setActive('preview','#dev'); await w(100); _replyTo=null; inp.value='';
  ws={readyState:1,send(){},close(){}}; _wsAuthed=false;
  jumpToMessage('preview','#lounge',Date.now()/1000,'someone',undefined,{live:true});
  await w(300); const waited=active.target==='#dev';
  inp.value='private words for dev';
  _wsAuthed=true; await w(600);
  const stayed=active.target==='#dev'&&inp.value==='private words for dev';
  // Another reconnect while it waits for the draft: clearing the box then does not open the chat
  // before the new connection has signed in (the tap checks again, with its first deadline).
  _wsAuthed=false; inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); await w(600);
  const notBeforeSignIn=active.target==='#dev';
  _wsAuthed=true; await w(600);
  const opened=active.target==='#lounge';
  setActive('preview','#dev'); await w(100);
  // One tap at a time: an older tap still waiting for sign-in never pulls the app back to its
  // chat after a newer tap opened another.
  _wsAuthed=false;
  jumpToMessage('preview','#lounge',Date.now()/1000,'someone',undefined,{live:true}); await w(250);
  _wsAuthed=true; jumpToMessage('preview','#dev',Date.now()/1000,'someone',undefined,{live:true}); await w(600);
  const newestWins=active.target==='#dev';
  // A newer tap held by a draft, an older one still waiting for sign-in: when sign-in comes, the
  // older one does not take the newer one's place (clearing the box opens the newer chat).
  _wsAuthed=false;
  jumpToMessage('preview','#lounge',Date.now()/1000,'someone',undefined,{live:true}); await w(250);
  inp.value='words for dev';
  _afterCoverGone(()=>jumpToMessage('preview','#newer',Date.now()/1000,'someone',undefined,{live:true}),{conn_id:'preview',target:'#newer'});
  _wsAuthed=true; await w(500);
  inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); await w(600);
  const newerHeld=active.target==='#newer';
  setActive('preview','#dev'); await w(100);
  return waited&&stayed&&notBeforeSignIn&&opened&&newestWins&&newerHeld;
 }finally{ ws=saved.ws; _wsAuthed=saved.authed; inp.value=''; _tapWaiting=null; _tapWaitingFor=null; }
})()`));
// A tap kept through a lock keeps its number: a newer tap that came meanwhile (held by a draft) is
// the one that opens, not the older one when the app is unlocked.
ok('a tap kept through a lock does not replace a newer tap waiting for a draft',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input');
 try{
  setActive('preview','#dev'); await w(100); _replyTo=null; inp.value='draft for dev';
  _vaultNeedsUnlock=true;
  _afterCoverGone(()=>jumpToMessage('preview','#dev',Date.now()/1000,'someone',undefined,{live:true}),{conn_id:'preview',target:'#dev'});
  await w(100); const kept=!!_pendingNotifNav;
  _afterCoverGone(()=>jumpToMessage('preview','#lounge',Date.now()/1000,'someone',undefined,{live:true}),{conn_id:'preview',target:'#lounge'});
  await w(100);
  _vaultNeedsUnlock=false; _drainPendingNotifNav(); await w(500);
  const newerWaits=!!_tapWaiting&&active.target==='#dev';
  inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); await w(600);
  return kept&&newerWaits&&active.target==='#lounge';
 }finally{ _vaultNeedsUnlock=false; inp.value=''; _tapWaiting=null; _tapWaitingFor=null; setActive('preview','#dev'); }
})()`));
// /shorten: a slow answer puts the link in the box only while the box and the chat are as the
// command left them; newer words are never replaced (the link is in the note instead).
ok('/shorten never replaces words typed while it waited',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input'), f0=window.fetch;
 let release; const gate=new Promise(r=>release=r);
 const e2eWas={k:E2E.keyReady,b:E2E._bootPhase,r:E2E._resyncPending,kr:E2E._krReceived};
 try{
  E2E.keyReady=true; E2E._bootPhase='ready'; E2E._resyncPending=false; E2E._krReceived=true;   // (encryption state known: #dev is plain)
  setActive('preview','#dev'); await w(100);
  window.fetch=async(url,opt)=>{ if(String(url).endsWith('/s')){ await gate; return {json:async()=>({url:'https://x.example/abc'})}; } return f0(url,opt); };
  inp.value='/shorten https://example.com/long';
  const run=handleInput(inp.value); await w(100);
  inp.value='my newer words'; release(); await run; await w(100);
  const kept=inp.value==='my newer words';
  const noted=getBuf('preview','#dev').some(r=>String(r.text||'').includes('https://x.example/abc'));
  // Untouched: the link goes in the box as before.
  let release2; const gate2=new Promise(r=>release2=r);
  window.fetch=async(url,opt)=>{ if(String(url).endsWith('/s')){ await gate2; return {json:async()=>({url:'https://x.example/def'})}; } return f0(url,opt); };
  inp.value='/shorten https://example.com/other';
  const run2=handleInput(inp.value); await w(100); release2(); await run2; await w(100);
  const filled=inp.value==='https://x.example/def';
  return kept&&noted&&filled;
 }finally{ window.fetch=f0; inp.value=''; E2E.keyReady=e2eWas.k; E2E._bootPhase=e2eWas.b; E2E._resyncPending=e2eWas.r; E2E._krReceived=e2eWas.kr; }
})()`));
// GIF picker: Enter right after the search words changed sends none of the old results (it
// starts the new search); Enter on results of the words in the box sends the selected one.
ok('GIF picker: earlier words never sent; a draft from another chat asks first, is never searched, and a refused one is kept',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input');
 const saved={cfg:_gifCfg,ok:_gifCfgOk,fetch:giphyFetchList,has:_gifHasSource,send:wsend};
 const e2eWas={k:E2E.keyReady,b:E2E._bootPhase,r:E2E._resyncPending,kr:E2E._krReceived};
 const asked=[], sent=[];
 try{
  E2E.keyReady=true; E2E._bootPhase='ready'; E2E._resyncPending=false; E2E._krReceived=true;   // (#dev known to be plain)
  setActive('preview','#dev'); await w(100);
  _gifCfg={provider:'giphy',mode:'server',server_available:true}; _gifCfgOk=true; _gifHasSource=()=>true;
  giphyFetchList=async(q)=>{ asked.push(q); return [{id:q+'1',title:q+' gif',url:'https://media.example/'+q+'.gif',preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',width:1,height:1}]; };
  wsend=f=>{ sent.push(JSON.stringify(f)); return true; };
  // (Typing in the open chat: only text typed there since the box was empty is searched as it is
  // typed — the box's own record of it, which real key presses keep.)
  const type=v=>{ inp.value=v; _boxTyped=active?{conn_id:active.conn_id,target:active.target,value:v}:null; inp.dispatchEvent(new Event('input',{bubbles:true})); };
  type('/gif cats'); await w(700);
  const shown=asked.includes('cats');
  inp.focus(); inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})); await w(50);
  type('/gif dogs');
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(100);
  const noCat=!sent.some(f=>f.includes('cats'))&&inp.value==='/gif dogs';
  await w(500);
  // A click on a result of earlier words (words changed, new search not started) sends nothing.
  type('/gif birds');
  document.querySelector('#giphy-picker .giphy-cell')?.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true})); await w(100);
  const noStaleClick=!sent.some(f=>f.includes('dogs'))&&inp.value==='/gif birds';
  await w(600);
  // A /gif draft written in another chat asks before the GIF goes here; "Don't send" sends nothing.
  const cc=customConfirm; let asked2=0; customConfirm=async()=>{asked2++;return false;};
  _composerOrigin={conn_id:'preview',target:'alice'};
  inp.focus(); inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})); await w(50);
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(200);
  customConfirm=cc; _composerOrigin=null;
  const askedFirst=asked2===1&&!sent.some(f=>f.includes('birds'));
  // Approved, but the send is refused: the draft comes back with the chat it was written in.
  const sc=_sendChat; customConfirm=async()=>true; _sendChat=async()=>false;
  _composerOrigin={conn_id:'preview',target:'alice'};
  inp.focus(); inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})); await w(50);
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(300);
  const kept=inp.value==='/gif birds'&&_composerOrigin?.target==='alice';
  // Refused while a new draft was typed meanwhile: the refused words are kept with Up.
  customConfirm=cc; _composerOrigin=null;
  _sendChat=async()=>{ inp.value='my next words'; return false; };
  type('/gif birds'); await w(700);
  inp.focus(); inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})); await w(50);
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(300);
  const keptWithUp=inp.value==='my next words'&&_histDrafts.some(d=>d.value==='/gif birds'&&d.conv?.target==='#dev');
  _histDrafts=_histDrafts.filter(d=>d.value!=='/gif birds');
  // Refused after another chat was opened (box empty there): the search does not appear in that
  // chat; it is kept with Up, with its chat.
  _sendChat=async()=>{ setActive('preview','#lounge'); inp.value=''; return false; };
  setActive('preview','#dev'); await w(100); type('/gif birds'); await w(700);
  inp.focus(); inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})); await w(50);
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(300);
  const notMoved=active.target==='#lounge'&&inp.value===''&&_histDrafts.some(d=>d.value==='/gif birds'&&d.conv?.target==='#dev');
  _histDrafts=_histDrafts.filter(d=>d.value!=='/gif birds'); setActive('preview','#dev'); await w(100);
  customConfirm=cc; _sendChat=sc; _composerOrigin=null;
  // A draft written in another chat is never searched while it is edited here.
  const before2=asked.length; _composerOrigin={conn_id:'preview',target:'alice'};
  type('/gif private words'); await w(700);
  const noLeak=asked.length===before2&&!asked.includes('private words');
  _composerOrigin=null;
  // Undoing a quick edit back to the words shown makes their results choosable again.
  type('/gif owls'); await w(700); type('/gif owlsx'); await w(50); type('/gif owls'); await w(50);
  const undone=document.getElementById('giphy-grid')?.style.pointerEvents==='';
  // Lookups follow the chat on screen (the settled policy): in a plain chat a lookup does not ask,
  // whatever chat the words came from; in an encrypted one it asks, naming the service.
  const lp=_lookupProtected, ek=_e2eKnown; let lookupQ='';
  _lookupProtected=(c,t)=>t==='alice'; _e2eKnown=()=>true; customConfirm=async(m)=>{lookupQ=m;return false;};
  _composerOrigin={conn_id:'preview',target:'alice'};
  const allowed=await _lookupConfirmed('preview','#dev','Giphy');
  const askedThere=await _lookupConfirmed('preview','alice','Giphy');
  _lookupProtected=lp; _e2eKnown=ek; customConfirm=cc; _composerOrigin=null;
  const lookupAsks=allowed===true&&askedThere===false&&lookupQ.includes('Giphy');
  return shown&&noCat&&asked.includes('dogs')&&noStaleClick&&askedFirst&&kept&&keptWithUp&&notMoved&&noLeak&&undone&&lookupAsks;
 }finally{ _gifCfg=saved.cfg; _gifCfgOk=saved.ok; giphyFetchList=saved.fetch; _gifHasSource=saved.has; wsend=saved.send;
   E2E.keyReady=e2eWas.k; E2E._bootPhase=e2eWas.b; E2E._resyncPending=e2eWas.r; E2E._krReceived=e2eWas.kr;
   inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); }
})()`));
// A draft written in another chat (put back after an update reload) asks "Send here" first; refused,
// nothing is sent (no line, no lookup, no input history) and the draft stays. (The settled policy:
// words from an encrypted chat are recalled only there; a chat switch by the user carries the box.)
ok('a draft written in another chat asks before it is sent here; refused, nothing is sent',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input');
 const saved={hi:handleInput,cc:customConfirm,lp:_lookupProtected,ek:_e2eKnown}; const qs=[]; let ran=0;
 try{
  setActive('preview','#dev'); await w(100);
  _lookupProtected=(c,t)=>t==='alice'; _e2eKnown=()=>true;
  customConfirm=async(m)=>{ qs.push(m); return false; };
  handleInput=async()=>{ ran++; };
  inp.value='/gif secret plans'; _composerOrigin={conn_id:'preview',target:'alice'};
  const before=inputHistory.length;
  await doSend(); await w(300);
  const told=qs.length===1&&qs[0].includes('This draft was written in alice. Send it to #dev?');
  return told&&ran===0&&inp.value==='/gif secret plans'&&inputHistory.length===before;
 }finally{ handleInput=saved.hi; customConfirm=saved.cc; _lookupProtected=saved.lp; _e2eKnown=saved.ek; _composerOrigin=null; inp.value=''; }
})()`));
// A tap recovered while the app starts is numbered then: a newer tap that arrives before the
// network list loads stays the one that opens.
ok('a tap recovered at startup never overtakes a newer tap',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)); let newer=false;
 setActive('preview','#dev'); await w(100);
 _pendingNotifNav={conn_id:'preview',target:'#lounge',ts:Date.now()/1000,from:'x',live:true,_tapNo:++_liveTapSerial,_tapAt:Date.now(),_tapSameChat:false};
 _afterCoverGone(()=>{newer=true;},{conn_id:'preview',target:'#dev'});
 _drainPendingNotifNav(); await w(400);
 return newer&&active.target==='#dev';
})()`));
// A held Enter repeats: only the first press counts (a repeat would send a set-aside draft).
ok('a repeated Enter in the message box sends nothing; a fresh Enter sends',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)), inp=document.getElementById('msg-input'); const sent=[]; const hi=handleInput;
 try{
  handleInput=async(t)=>{ sent.push(t); };
  setActive('preview','#dev'); await w(100); inp.value='held key'; inp.focus();
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',repeat:true,bubbles:true,cancelable:true})); await w(300);
  const none=sent.length===0&&inp.value==='held key';
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true})); await w(400);
  return none&&sent.length===1&&sent[0]==='held key';
 }finally{ handleInput=hi; inp.value=''; }
})()`));
// A tap waits behind an informational alert (its highlight is not used up behind it).
ok('a tap waits behind an informational alert',await ev(`(async()=>{
 const w=ms=>new Promise(r=>setTimeout(r,ms)); let ran=false;
 const p=customAlert('notice'); await w(100); _afterCoverGone(()=>{ran=true;},null); await w(300); const waited=!ran;
 [...document.querySelectorAll('button')].reverse().find(b=>b.textContent==='OK'&&b.isConnected&&b.offsetParent)?.click();
 await p.catch(()=>{}); await w(600);
 return waited&&ran;})()`));
// The app's own chat notifications carry the tap link on an iPhone (iOS 18.4+ opens it itself
// when tapped), also the same alert shown again without its text when locking; on a desktop none.
const tapLinkOn=async ua=>{
 await send('Emulation.setUserAgentOverride',{userAgent:ua});
 await load(390,844,true);
 return ev(`(async()=>{
  const shown=[], reg={showNotification:async(t,o)=>{shown.push(JSON.parse(JSON.stringify(o)));},
   getNotifications:async()=>{ const up=new Map(); for(const o of shown) up.set(o.tag,o); return [...up.values()].map(o=>({...o,title:'t',close(){}})); }};
  const saved={sw:swRegistration,perm:Object.getOwnPropertyDescriptor(Notification,'permission'),locked:_previewsLockedNow};
  const inp=document.getElementById('msg-input');
  try{
   swRegistration=reg; Object.defineProperty(Notification,'permission',{configurable:true,get:()=>'granted'});
   _previewsLockedNow=()=>false;   // (unlocked: the first alert shows its text)
   const meta={conn_id:'preview',target:'#general',ts:1765950000,from:'eve',msg_id:4242};
   await _showChatNotification('eve in #general','gh0st: hi',meta);
   await _closeMessageNotifications(true);   // (locking: shown again without its text)
   const free=shown.map(o=>({link:o.navigate||null,locked:o.body===_LOCKED_NOTE}));
   // text in the message box: kept for the reload once stored (no link until then)
   const post=async id=>{ const before=shown.length; await _showChatNotification('eve in #general','gh0st: hi',{...meta,msg_id:id}); return shown[before]?.navigate||null; };
   setActive('preview','#dev'); await new Promise(r=>setTimeout(r,100));
   try{ sessionStorage.removeItem('cryptirc_reload_draft'); }catch(_){}
   inp.value='a draft';
   const held={notStored:await post(4243)};
   // (a protected chat's draft with encryption locked here cannot be stored: the link stays off)
   await _keepDraftForTap();
   held.lockedLink=await post(42430); held.lockedRec=sessionStorage.getItem('cryptirc_reload_draft');
   const prot=_reloadDraftProtected; _reloadDraftProtected=()=>false;
   // (with the account's key here: stored sealed — never in clear)
   const sealT0=_sealText; _sealText=async(kind,t)=>'SEALED:'+t;
   _draftKept.text='';
   await _keepDraftForTap();
   const rec=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null');
   held.stored=rec&&rec.c==='preview'&&rec.g==='#dev'&&rec.s==='SEALED:a draft'&&!('v' in rec);
   held.storedLink=await post(4244);
   // the box follows you to another chat: stored again for that chat
   setActive('preview','#lounge'); await new Promise(r=>setTimeout(r,100)); await _keepDraftForTap();
   held.moved=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null')?.g==='#lounge';
   // a reply being written, lines set aside with Up, a window with unsaved work: no link
   _replyTo={nick:'eve',text:'x',conn_id:'preview',target:'#lounge'}; held.reply=await post(4245); _replyTo=null;
   _histDrafts.push({user:currentUser,value:'set aside'}); held.aside=await post(4246); _histDrafts.pop();
   _overlayStack.push({name:'notepad',closeFn:()=>{}}); held.window=await post(4247); _overlayStack.pop();
   // the box cleared: the stored draft goes
   inp.value=''; await _keepDraftForTap();
   held.cleared=sessionStorage.getItem('cryptirc_reload_draft')===null;
   // a draft from before a reload not put back yet is never replaced
   sessionStorage.setItem('cryptirc_reload_draft',JSON.stringify({c:'preview',g:'#music',t:Date.now(),v:'old one'})); _reloadDraft={c:'preview',g:'#music',t:Date.now(),v:'old one'};
   inp.value='new text'; await _keepDraftForTap();
   held.kept=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null')?.v==='old one';
   held.pendingLink=await post(4248);
   // signing out: nothing is written back
   _reloadDraft=null; sessionStorage.removeItem('cryptirc_reload_draft'); _draftKept.text='';
   window._cryptircWiping=true; inp.value='after sign-out'; try{ await _keepDraftForTap(); }finally{ window._cryptircWiping=false; }
   held.wipe=sessionStorage.getItem('cryptirc_reload_draft')===null;
   // a draft stored sealed stays sealed when the box moves to a chat that would not need it
   const sealT=_sealText; let protNow=true;
   _sealText=async(kind,t)=>'SEALED:'+t.length; _reloadDraftProtected=()=>protNow; _draftKept.text=''; _draftKept.sealed=false;
   try{
    inp.value='secret words'; await _keepDraftForTap();
    const r1=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'{}');
    protNow=false; setActive('preview','status'); await new Promise(r=>setTimeout(r,100)); await _keepDraftForTap();
    const r2=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'{}');
    held.sticky=typeof r1.s==='string'&&!('v' in r1)&&typeof r2.s==='string'&&!('v' in r2)&&r2.g==='status';
    inp.value=''; await _keepDraftForTap(); held.unsealedAfter=!_draftKept.sealed;
   }finally{ _sealText=sealT; inp.value=''; sessionStorage.removeItem('cryptirc_reload_draft'); }
   // an alert first shown with its link keeps it when shown again on a lock, even with work started
   shown.length=0; await post(4250); _replyTo={nick:'eve',text:'x',conn_id:'preview',target:'#general'};
   await _closeMessageNotifications(true); _replyTo=null;
   held.keptOnLock=!!shown[0]?.navigate&&shown.length>=2&&shown.slice(1).every(o=>!!o.navigate&&o.body===_LOCKED_NOTE);
   // an alert an older version showed (no decision kept) gets no link when a lock shows it again
   shown.length=0; shown.push({body:'<eve> hi',tag:'cryptirc:preview:#music',data:{conn_id:'preview',target:'#music',from:'eve',ts:5,hasText:true}});
   await _closeMessageNotifications(true);
   const reOld=shown.slice(1).filter(o=>o.tag==='cryptirc:preview:#music');
   held.oldNoLink=reOld.length>=1&&reOld.every(o=>!o.navigate&&o.body===_LOCKED_NOTE);
   // a sealed draft put back after a reload is kept sealed (and its stored copy stays meanwhile)
   {
    const sealT=_sealText, unsealT=_unsealText, keyT=_sealKey;
    _sealText=async(kind,t)=>'SEALED:'+t; _unsealText=async(kind,t)=>String(t).replace(/^SEALED:/,''); _sealKey=()=>true; _reloadDraftProtected=()=>false;
    try{
     inp.value=''; _draftKept.text=''; _draftKept.sealed=false; _draftKept.wrote=false;
     const rec={c:'preview',g:'status',t:Date.now(),s:'SEALED:sealed words'};
     sessionStorage.setItem('cryptirc_reload_draft',JSON.stringify(rec)); _reloadDraft=rec;
     setActive('preview','#dev'); await new Promise(r=>setTimeout(r,100));
     setActive('preview','status'); await new Promise(r=>setTimeout(r,300));
     const put=inp.value;
     const kept=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null');
     await _keepDraftForTap(); await new Promise(r=>setTimeout(r,100));
     const after=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null');
     held.sealedBack=put==='sealed words'&&!!kept&&typeof after?.s==='string'&&!('v' in after)&&_draftKept.sealed;
     // the box emptied by a send: the kept copy goes at once
     inp.value=''; window._syncTapLink?.(); await new Promise(r=>setTimeout(r,200));
     held.sentCleared=sessionStorage.getItem('cryptirc_reload_draft')===null;
    }finally{ _sealText=sealT; _unsealText=unsealT; _sealKey=keyT; _reloadDraft=null; inp.value=''; sessionStorage.removeItem('cryptirc_reload_draft'); }
   }
   // a view without its own message box (Uploads) keeps what was stored before it
   inp.value='for #dev'; setActive('preview','#dev'); await new Promise(r=>setTimeout(r,100)); _draftKept.text=''; await _keepDraftForTap();
   const beforeUp=sessionStorage.getItem('cryptirc_reload_draft');
   try{ setActive(UPLOAD_CONN,UPLOAD_TARGET); await new Promise(r=>setTimeout(r,100)); _draftKept.text=''; await _keepDraftForTap(); }catch(_){}
   held.pseudoKept=!!beforeUp&&sessionStorage.getItem('cryptirc_reload_draft')===beforeUp;
   setActive('preview','#dev'); await new Promise(r=>setTimeout(r,100));
   // sign-out confirmed: nothing is stored any more
   sessionStorage.removeItem('cryptirc_reload_draft'); _draftKept.text=''; _draftKept.wrote=false;
   window._signingOut=true; inp.value='typed during sign-out'; try{ await _keepDraftForTap(); }finally{ window._signingOut=false; }
   held.signOut=sessionStorage.getItem('cryptirc_reload_draft')===null;
   // a real send empties the box: the kept copy goes at once
   inp.value='to send'; _draftKept.text=''; await _keepDraftForTap();
   const hadCopy=!!sessionStorage.getItem('cryptirc_reload_draft');
   { const hi=handleInput; try{ handleInput=async()=>{}; await doSend({focus:false}); }finally{ handleInput=hi; } }
   await new Promise(r=>setTimeout(r,300));
   held.realSend=hadCopy&&inp.value===''&&sessionStorage.getItem('cryptirc_reload_draft')===null;
   _sealText=sealT0;
   // a sealed draft being opened when a tap for another chat comes: the tap goes first
   {
    const unsealT=_unsealText, keyT=_sealKey; let release; const gate=new Promise(r=>{release=r;});
    _unsealText=async(kind,t)=>{ await gate; return 'slow words'; }; _sealKey=()=>true;
    try{
     inp.value=''; const rec={c:'preview',g:'#music',t:Date.now(),s:'SEALED:x'};
     sessionStorage.setItem('cryptirc_reload_draft',JSON.stringify(rec)); _reloadDraft=rec;
     setActive('preview','#music'); await new Promise(r=>setTimeout(r,100));
     _pendingNotifNav={conn_id:'preview',target:'#lounge',ts:null,from:null,live:true,_tapNo:++_liveTapSerial,_tapAt:Date.now(),_tapSameChat:false};
     release(); await new Promise(r=>setTimeout(r,200));
     held.tapFirst=inp.value==='';
    }finally{ _unsealText=unsealT; _sealKey=keyT; _pendingNotifNav=null; _reloadDraft=null; inp.value=''; }
   }
   _reloadDraft=null; sessionStorage.removeItem('cryptirc_reload_draft'); _reloadDraftProtected=prot;
   return {flag:_IOS_TAP_LINK,free,held};
  }finally{ inp.value=''; _replyTo=null; _previewsLockedNow=saved.locked; swRegistration=saved.sw; if(saved.perm) Object.defineProperty(Notification,'permission',saved.perm); else delete Notification.permission; }
 })()`);
};
const tapLinkPhone=await tapLinkOn('Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1');
const tapLinkDesk=await tapLinkOn('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36');
await send('Emulation.setUserAgentOverride',{userAgent:''});
const wantLink=l=>{try{const u=new URL(l);return u.pathname==='/cryptirc/'&&JSON.stringify(Object.fromEntries(u.searchParams))===JSON.stringify({conn:'preview',target:'#general',ts:'1765950000',from:'eve',mid:'4242'});}catch(_){return false;}};
ok('on an iPhone the app\'s chat notifications carry their tap link (also when shown again without text)',tapLinkPhone.flag&&tapLinkPhone.free.length===2&&!tapLinkPhone.free[0].locked&&tapLinkPhone.free[1].locked&&tapLinkPhone.free.every(f=>wantLink(f.link)));
ok('on an iPhone the message box\'s text is kept for a tap\'s reload (for its chat), and the link waits for that',tapLinkPhone.held.notStored===null&&tapLinkPhone.held.lockedLink===null&&tapLinkPhone.held.lockedRec===null&&tapLinkPhone.held.stored&&!!tapLinkPhone.held.storedLink&&tapLinkPhone.held.moved&&tapLinkPhone.held.cleared);
ok('on an iPhone a reply, lines set aside with Up, a window with unsaved work, or an earlier draft not put back yet hold the link off',tapLinkPhone.held.reply===null&&tapLinkPhone.held.aside===null&&tapLinkPhone.held.window===null&&tapLinkPhone.held.kept&&tapLinkPhone.held.pendingLink===null&&tapLinkPhone.held.wipe);
ok('on an iPhone a sealed draft stays sealed when the box moves to an unprotected chat; an alert keeps its first link decision on a lock',tapLinkPhone.held.sticky&&tapLinkPhone.held.unsealedAfter&&tapLinkPhone.held.keptOnLock);
ok('on an iPhone an older version\'s alert gets no link on a lock; a sealed draft put back stays sealed (its copy kept); a send clears the kept copy at once',tapLinkPhone.held.oldNoLink&&tapLinkPhone.held.sealedBack&&tapLinkPhone.held.sentCleared);
ok('on an iPhone the kept draft is never stored in clear; Uploads keeps the earlier copy; nothing after sign-out; a real send clears it; a tap for another chat beats a draft still being opened',tapLinkPhone.held.stored&&tapLinkPhone.held.pseudoKept&&tapLinkPhone.held.signOut&&tapLinkPhone.held.realSend&&tapLinkPhone.held.tapFirst);
ok('on a desktop the app\'s chat notifications carry no tap link',!tapLinkDesk.flag&&tapLinkDesk.free.length===2&&tapLinkDesk.free.every(f=>f.link===null));
if(checks.slice(-7).some(c=>!c.pass))console.error('TAPLINK',JSON.stringify({tapLinkPhone,tapLinkDesk}));
// Auto-lock across loads: a load is not activity. Reopened (iOS) or reloaded (a notification's
// link) past the limit, the device locks as the app shows; within it, the countdown goes on from
// the last activity, not from the load.
const lockAtLoad=async ageMin=>{
 await ev(`localStorage.setItem('cryptirc_vault_autolock','5');localStorage.setItem('cryptirc_vault_activity_ts',String(Date.now()-${ageMin}*60000));`);
 await load(390,844,true);
 return ev(`(()=>{ const due=!!window._vaultLockOnShow, idle=_vaultIdleMs(); let locked=0; const f=_deviceLockNow;
  try{ _deviceLockNow=()=>{locked++;}; const shown=window._appShown; window._appShown=true; _vaultLockIfDueOnShow(); window._appShown=shown; }finally{ _deviceLockNow=f; }
  localStorage.removeItem('cryptirc_vault_autolock'); localStorage.removeItem('cryptirc_vault_activity_ts');
  return {due,locked,idleMin:Math.round(idle/60000)}; })()`);
};
const lockPast=await lockAtLoad(30), lockWithin=await lockAtLoad(2);
// (the limit passing while signing in: the timer found no app shown and stopped; the state check
// still locks, from the last activity)
const lockLater=await ev(`(()=>{ localStorage.setItem('cryptirc_vault_autolock','5'); localStorage.setItem('cryptirc_vault_activity_ts',String(Date.now()-6*60000));
 _vaultLastActivity=Date.now()-6*60000; clearTimeout(_vaultAutoLockTimer); _vaultAutoLockTimer=null;
 let locked=0; const f=_deviceLockNow; try{ _deviceLockNow=()=>{locked++;}; window._appShown=true; _vaultLockIfDueOnShow(); }finally{ _deviceLockNow=f; }
 const lockedPast=locked;
 localStorage.setItem('cryptirc_vault_activity_ts',String(Date.now()-60000)); _vaultLastActivity=Date.now()-60000; clearTimeout(_vaultAutoLockTimer); _vaultAutoLockTimer=null;
 _vaultLockIfDueOnShow(); const rearmed=!!_vaultAutoLockTimer;
 clearTimeout(_vaultAutoLockTimer); _vaultAutoLockTimer=null; localStorage.removeItem('cryptirc_vault_autolock'); localStorage.removeItem('cryptirc_vault_activity_ts');
 return {lockedPast,rearmed}; })()`);
ok('auto-lock: a load past the limit locks the device as the app shows (the load is not activity)',lockPast.due&&lockPast.locked===1&&lockPast.idleMin>=29);
ok('auto-lock: a load within the limit goes on counting from the last activity',!lockWithin.due&&lockWithin.locked===0&&lockWithin.idleMin>=1);
ok('auto-lock: a limit passed while signing in still locks when the state comes; not due, the countdown is armed again',lockLater.lockedPast===1&&lockLater.rearmed);
if(checks.slice(-3).some(c=>!c.pass))console.error('LOCKLOAD',JSON.stringify({lockPast,lockWithin,lockLater}));
// Search panel (structured search): filters go to the server as a filter (not words), pages
// continue from the server's cursor, chips/suggestions edit the query, encrypted chats are
// searched on this device (and further back from history the device opens), Links / Media
// views, the nick menu, and a lock empties everything.
await load(1280,800,false);
const srch=await ev(`(async()=>{
 const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 const frames=[]; const origSend=wsend, origLocal=_searchLocalOnly;
 wsend=f=>{frames.push(JSON.parse(JSON.stringify(f)));return true;};
 const out={};
 const submit=()=>document.getElementById('search-submit').click();
 try{
  _searchLocalOnly=()=>'';   // (the harness has no encryption engine: every chat would be device-only)
  setActive('preview','#dev');
  const now=Math.floor(Date.now()/1000);
  toggleSearchPanel();
  const inp=document.getElementById('search-input');
  out.open=document.getElementById('search-panel').classList.contains('show');
  out.keyHelp=[...document.querySelectorAll('#search-suggest .search-sug-k')].map(e=>e.textContent).includes('from:');
  const sentBeforeDraft=frames.length;
  inp.value='from:Alex has:link'; inp.dispatchEvent(new Event('input')); await sleep(350);
  out.draftPrivate=!frames.slice(sentBeforeDraft).some(f=>f.type==='search_history');
  submit();
  const f1=frames.filter(f=>f.type==='search_history').pop();
  out.frame=f1&&JSON.stringify(f1.targets)==='[{"conn_id":"preview","target":"#dev"}]'&&JSON.stringify(f1.filter.from)==='["Alex"]'&&JSON.stringify(f1.filter.has)==='["link"]'&&!f1.oldest&&f1.cursor.length===0;
  out.noWordsLeak=!frames.some(f=>f.type==='search_logs');
  out.chips=[...document.querySelectorAll('#search-chips .search-chip')].map(c=>c.firstChild.textContent);
  // A stale page is dropped; the current one shows, and Load older asks with the cursor.
  handleEvent({type:'search_page',req:'stale',hits:[{t:0,line:{id:1,ts:now-50,from:'Alex',text:'old https://x.example/a',kind:'privmsg'}}]});
  const next=[{t:0,date:'2026-12-18',id:150}];
  handleEvent({type:'search_page',req:f1.req,hits:[
    {t:0,line:{id:160,ts:now-100,from:'Alex',text:'see https://github.com/a/b and https://i.example/p.png',kind:'privmsg'}},
    {t:0,line:{id:155,ts:now-200,from:'Alex',text:'again https://github.com/a/b',kind:'privmsg'}}],next,reached:now-300});
  await sleep(150);
  out.rows=document.querySelectorAll('#search-results .search-result').length;
  out.staleDropped=!document.getElementById('search-results').textContent.includes('x.example');
  const more=[...document.querySelectorAll('#search-results .search-more')].find(b=>/older/.test(b.textContent));
  out.moreBtn=!!more;
  // (a page with few matches already asked for the next one by itself)
  let f2=frames.filter(f=>f.type==='search_history').pop();
  out.autoNext=f2!==f1&&JSON.stringify(f2.cursor)===JSON.stringify(next);
  handleEvent({type:'search_page',req:f2.req,hits:[{t:0,line:{id:120,ts:now-900,from:'Alex',text:'https://youtu.be/xyz first',kind:'privmsg'}}]});
  await sleep(150);
  out.rows2=document.querySelectorAll('#search-results .search-result').length;
  out.done=/across all history/.test(document.querySelector('#search-results .search-count')?.textContent||'')&&!document.querySelector('#search-results .search-more');
  out.order=[...document.querySelectorAll('#search-results .search-result-text')].map(e=>e.textContent.slice(0,5)).join('|');
  // Links: each address once, shared count; Media: the picture and the video.
  document.querySelector('#search-tabs [data-tab="links"]').click(); await sleep(50);
  out.links=[...document.querySelectorAll('#search-results .search-link-url')].map(a=>a.getAttribute('href'));
  out.linkCount=/shared 2 times/.test(document.getElementById('search-results').textContent);
  document.querySelector('#search-tabs [data-tab="media"]').click(); await sleep(50);
  out.media=document.querySelectorAll('#search-results .search-tile').length;
  document.querySelector('#search-tabs [data-tab="messages"]').click();
  // Removing a chip edits the query and searches again.
  document.querySelector('#search-chips .search-chip-x').click(); await sleep(50);
  out.afterChip=inp.value;
  const f3=frames.filter(f=>f.type==='search_history').pop();
  out.chipSearch=f3&&!f3.filter.from.length&&JSON.stringify(f3.filter.has)==='["link"]';
  // Suggestions: nicks of the channel for from:, picked with the keyboard.
  inp.value='from:Ma'; inp.setSelectionRange(7,7); inp.dispatchEvent(new Event('input')); await sleep(30);
  out.sug=[...document.querySelectorAll('#search-suggest .search-sug-k')].map(e=>e.textContent);
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowDown',bubbles:true,cancelable:true}));
  inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
  out.picked=inp.value;
  // Highlight, errors, too short.
  inp.value='morning'; inp.dispatchEvent(new Event('input')); await sleep(400);
  submit();
  const f4=frames.filter(f=>f.type==='search_history').pop();
  handleEvent({type:'search_page',req:f4.req,hits:[{t:0,line:{id:101,ts:now-60,from:'Alex',text:'Morning everyone',kind:'privmsg'}}]});
  await sleep(100);
  out.mark=document.querySelector('#search-results mark')?.textContent;
  inp.value='before:soon'; inp.dispatchEvent(new Event('input')); await sleep(400);
  out.dateError=/needs a date/.test(document.getElementById('search-results').textContent);
  inp.value='a'; inp.dispatchEvent(new Event('input')); await sleep(400);
  out.short=/at least 2 characters/.test(document.getElementById('search-results').textContent);
  inp.value='zzz'; inp.dispatchEvent(new Event('input')); await sleep(400);
  submit();
  const f5=frames.filter(f=>f.type==='search_history').pop();
  handleEvent({type:'search_page',req:f5.req,hits:[],error:'Vault locked'});
  await sleep(50);
  out.lockedMsg=/Unlock the vault/.test(document.getElementById('search-results').textContent);
  // All chats: every channel of the list, one request.
  document.querySelector('#search-opts [data-scope="all"]').click(); await sleep(50);
  inp.value='hello'; inp.dispatchEvent(new Event('input')); await sleep(400);
  submit();
  const f6=frames.filter(f=>f.type==='search_history').pop();
  out.all=f6.targets.map(t=>t.target).join(',');
  inp.value='hello in:#lounge'; inp.dispatchEvent(new Event('input')); await sleep(350); submit();
  out.inChat=frames.filter(f=>f.type==='search_history').pop().targets.map(t=>t.target).join(',');
  document.querySelector('#search-opts [data-scope="chat"]').click(); await sleep(50);
  // Oldest first.
  document.querySelector('#search-opts [data-order="old"]').click(); await sleep(50);
  submit();
  out.oldest=frames.filter(f=>f.type==='search_history').pop().oldest===true;
  document.querySelector('#search-opts [data-order="new"]').click(); await sleep(50);
  // An end-to-end encrypted chat: searched here, never sent; further back loads + opens history.
  _searchLocalOnly=()=>'e2e';
  const before=frames.length;
  inp.value='morning'; inp.dispatchEvent(new Event('input')); await sleep(400);
  out.localNoSend=!frames.slice(before).some(f=>f.type==='search_history'||f.type==='search_logs');
  out.localRows=document.querySelectorAll('#search-results .search-result').length;
  out.localNote=/searched on this device only/i.test(document.getElementById('search-results').textContent);
  const back=[...document.querySelectorAll('#search-results .search-more')].find(b=>/further back/.test(b.textContent));
  out.backBtn=!!back;
  back.click(); await sleep(50);
  const g1=frames.filter(f=>f.type==='get_logs').pop();
  out.backFrame=!!g1&&g1.target==='#dev'&&g1.search_cursor.length===0&&g1.req.startsWith('sb-')&&!('query' in g1)&&!('filter' in g1);
  const localNext=[{t:0,date:'2026-12-17',id:50,files:'0123456789abcdef',offsets:[500]}];
  handleEvent({type:'log_lines',conn_id:'preview',target:'#dev',req:g1.req,search_next:localNext,lines:[{id:50,ts:now-90000,from:'river',text:'good morning from long ago',kind:'privmsg'}]});
  await sleep(150);
  const g2=frames.filter(f=>f.type==='get_logs').pop();
  out.backNext=g2!==g1&&JSON.stringify(g2.search_cursor)===JSON.stringify(localNext);
  handleEvent({type:'log_lines',conn_id:'preview',target:'#dev',req:g2.req,lines:[]});
  await sleep(150);
  out.backFound=document.getElementById('search-results').textContent.includes('good morning from long ago');
  out.backDone=![...document.querySelectorAll('#search-results .search-more')].some(b=>/further back/.test(b.textContent));
  out.notInChat=!getBuf('preview','#dev').some(m=>m.text==='good morning from long ago');
  const savedSend=wsend, realWs=ws, authed=_wsAuthed;
  wsend=f=>{
    if(f.type!=='get_logs') return savedSend(f);
    ws={readyState:1,send:wire=>frames.push(JSON.parse(wire))}; _wsAuthed=true;
    try{ return origSend(f); }finally{ ws=realWs; _wsAuthed=authed; }
  };
  _searchLocalOnly=t=>t==='#dev'||t===_STATUS_NICK_Q?'e2e':'';
  document.querySelector('#search-opts [data-scope="all"]').click();
  const mixedStart=frames.length;
  inp.value='private-draft'; inp.dispatchEvent(new Event('input')); submit();
  // Mixed: the encrypted chats stay on this device; only the others go to the server.
  const sentTargets=()=>{ const f=frames.filter(x=>x.type==='search_history').pop(); return f?f.targets.map(t=>t.target):[]; };
  out.mixedPrivate=_srch.local.some(L=>L.span.target==='#dev')&&!_srch.local.some(L=>L.span.target==='#lounge')&&frames.length===mixedStart+1
    &&sentTargets().includes('#lounge')&&!sentTargets().includes('#dev')&&!sentTargets().includes(_STATUS_NICK_Q)
    &&/searched on this device only; your search went to the server for the other chats only/.test(document.getElementById('search-results').textContent);
  inp.value='private-draft in:#dev in:#lounge'; inp.dispatchEvent(new Event('input')); submit();
  out.mixedInPrivate=_srch.local.length===1&&_srch.local[0].span.target==='#dev'&&frames.length===mixedStart+2&&JSON.stringify(sentTargets())==='["#lounge"]';
  document.querySelector('#search-opts [data-scope="chat"]').click();
  inp.value='morning'; inp.dispatchEvent(new Event('input')); submit();
  _srchFurtherBack(); await sleep(30);
  const abandoned=frames.filter(f=>f.type==='get_logs').pop();
  out.privateUntracked=!!abandoned&&!_logsReqs.has(abandoned.req)&&!('sealed' in abandoned);
  inp.value='another query'; inp.dispatchEvent(new Event('input'));
  handleEvent({type:'log_lines',conn_id:'preview',target:'#dev',req:abandoned.req,
    lines:[{id:123450,ts:now-90000,from:'river',text:'late private result',kind:'privmsg'}]});
  await sleep(30);
  out.latePrivateDropped=!getBuf('preview','#dev').some(m=>m.id===123450)&&_srchWaits.size===0&&_srch.results.length===0;
  wsend=savedSend;
  _searchLocalOnly=()=>'';
  inp.value='morning'; inp.dispatchEvent(new Event('input')); submit();
  const pending=frames.filter(f=>f.type==='search_history').pop(), pendingCount=frames.length;
  _searchLocalOnly=()=>'unknown';
  handleEvent({type:'search_page',req:pending.req,hits:[],next});
  out.becamePrivate=frames.length===pendingCount&&_srch.local.length===1;
  _searchLocalOnly=()=>'';
  inp.value='before:'; inp.setSelectionRange(7,7); inp.dispatchEvent(new Event('input'));
  [...document.querySelectorAll('#search-suggest .search-sug')].find(x=>x.textContent.includes('Choose a date')).click();
  const date=document.getElementById('search-date');
  out.dateFocus=date===document.activeElement;
  date.value='2026-12-18'; date.dispatchEvent(new Event('change'));
  out.datePicked=inp.value==='before:2026-12-18 '&&!document.getElementById('search-date');
  // Leading spaces: a chip still removes its own piece; colour codes are not shown.
  inp.value='   from:Alex  morning'; inp.dispatchEvent(new Event('input')); await sleep(350); submit();
  out.spacedChip=[...document.querySelectorAll('#search-chips .search-chip')].map(c=>c.firstChild.textContent).join('|');
  document.querySelector('#search-chips .search-chip-x').click(); await sleep(50);
  out.spacedAfter=inp.value;
  const f7=frames.filter(f=>f.type==='search_history').pop();
  handleEvent({type:'search_page',req:f7.req,hits:[{t:0,line:{id:102,ts:now-30,from:'Alex',text:'\x0304Morning\x0f in red <img src=x onerror=alert(1)>',kind:'privmsg'}}]});
  await sleep(100);
  out.noCodes=!!document.querySelector('#search-results .search-result-text')&&!document.querySelector('#search-results img')&&!/[\x00-\x1f]/.test(document.querySelector('#search-results .search-result-text')?.textContent||'x');
  // A chat list too long for one frame: cut, and said.
  _searchLocalOnly=()=>'';
  const chans=networks[0].channels;
  networks[0].channels=chans.concat(Array.from({length:400},(_,i)=>({name:'#'+'界'.repeat(62)+i,names:[]})));
  document.querySelector('#search-opts [data-scope="all"]').click(); await sleep(50);
  inp.value='hello'; inp.dispatchEvent(new Event('input')); await sleep(400);
  submit();
  const f8=frames.filter(f=>f.type==='search_history').pop();
  out.bigFrame=new TextEncoder().encode(JSON.stringify(f8)).length<=65536&&f8.targets.length<300&&/Searching the first/.test(document.getElementById('search-results').textContent);
  out.bigDiag={len:JSON.stringify(f8).length,n:f8.targets.length,text:document.getElementById('search-results').textContent.slice(0,200)};
  networks[0].channels=chans; _searchLocalOnly=origLocal;
  document.querySelector('#search-opts [data-scope="chat"]').click(); await sleep(50);
  // A lock empties the panel and what it held.
  _closeSecretPanels();
  out.lockEmpty=!document.getElementById('search-panel').classList.contains('show')&&_srch.results.length===0&&!document.querySelector('#search-results .search-result')&&!inp.value&&!document.querySelector('#search-chips .search-chip');
  // The nick menu searches for that person.
  const nick=document.createElement('span'); nick.dataset.nick='Maya'; document.getElementById('chat-area').appendChild(nick);
  showNickMenu(new MouseEvent('contextmenu',{bubbles:true,cancelable:true,clientX:200,clientY:200}),'Maya');
  const item=[...document.querySelectorAll('.nick-ctx-item')].find(e=>/Links they shared/.test(e.textContent));
  out.nickItem=!!item;
  item&&item.click(); await sleep(400);
  out.nickSearch=inp.value==='from:Maya has:link'&&_srch.tab==='links'&&document.getElementById('search-panel').classList.contains('show');
  nick.remove();
  closeSearchPanel();
 }finally{ wsend=origSend; _searchLocalOnly=origLocal; }
 return out;
})()`);
ok('search: the panel opens with the filters listed',srch.open&&srch.keyHelp);
ok('search: typed filters go to the server as a filter for this chat, never as plain words',srch.frame&&srch.noWordsLeak&&srch.draftPrivate);
ok('search: each filter typed shows as a chip',JSON.stringify(srch.chips)==='["from:Alex","has:link"]');
ok('search: a stale page is dropped; results show newest first',srch.staleDropped&&srch.rows===2&&srch.rows2===3&&srch.order.startsWith('see h'));
ok('search: a page with few matches asks for the next one from the server cursor',srch.autoNext);
ok('search: the end of history says so and offers no more',srch.done);
ok('search: Links lists each address once with how often it was shared',JSON.stringify(srch.links)==='["https://github.com/a/b","https://i.example/p.png","https://youtu.be/xyz"]'&&srch.linkCount);
ok('search: Media shows the picture and the video',srch.media===2);
ok('search: removing a chip takes the filter out and searches again',srch.afterChip==='has:link'&&srch.chipSearch);
ok('search: from: suggests the nicks of the chat and the keyboard picks one',srch.sug.includes('from:Maya')&&srch.picked==='from:Maya ');
ok('search: matches are highlighted',srch.mark==='Morning');
ok('search: a bad date, a one-letter search and a locked vault are explained',srch.dateError&&srch.short&&srch.lockedMsg);
ok('search: All chats searches every chat of the list in one request; in: narrows it',srch.all.startsWith('#dev,#lounge,#music,')&&srch.all.split(',').includes('alice')&&srch.inChat==='#lounge');
ok('search: Oldest asks the server for the oldest first',srch.oldest);
ok('search: an encrypted chat is searched on this device and nothing is sent',srch.localNoSend&&srch.localRows>=1&&srch.localNote);
ok('search: Search further back loads older history page by page, opens it here and searches it',srch.backBtn&&srch.backFrame&&srch.backNext&&srch.backFound&&srch.backDone&&srch.notInChat);
ok('search: a lock closes the panel and drops its results',srch.lockEmpty);
ok('search: with leading spaces a chip removes its own piece; colour codes are not shown',srch.spacedChip==='from:Alex'&&srch.spacedAfter==='morning'&&srch.noCodes);
ok('search: a chat list too long for one request is cut, and the panel says so',srch.bigFrame);
ok('search: mixed All chats and in: send only the unencrypted chats; a chat becoming encrypted stays local',srch.mixedPrivate&&srch.mixedInPrivate&&srch.becamePrivate);
ok('search: real private history request never registers chat work, and stale replies are isolated',srch.privateUntracked&&srch.latePrivateDropped);
ok('search: the date field has focus and replaces its token',srch.dateFocus&&srch.datePicked);
ok('search: the nick menu opens a search of what that person shared',srch.nickItem&&srch.nickSearch);
if(checks.slice(-20).some(c=>!c.pass))console.error('SEARCH',JSON.stringify(srch.bigDiag),JSON.stringify(srch).slice(-600));
ok('no runtime exceptions',errors.length===0);
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass),errors};console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
