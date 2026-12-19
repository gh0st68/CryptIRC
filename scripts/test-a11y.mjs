import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Keyboard and screen-reader checks against the real frontend in an isolated browser, with
// synthetic conversations. No login or live data. Every window and menu is opened and its
// accessibility tree scanned for unnamed controls; windows are checked for dialog roles, focus
// moving in, Tab staying inside and focus going back; Escape/Back close only the top window;
// the chat list's arrow keys, the Alt+arrow shortcuts, the live announcements of new messages
// and the keyboard-only focus outline are exercised with real key, mouse and touch input.
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=process.env.CRYPTIRC_TEST_STATIC||path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-a11y-'));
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
socket.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(m.error):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown') errors.push(m.params.exceptionDetails);
 // A page dialog (e.g. "leave the page?" on reload) must not block the run.
 if(m.method==='Page.javascriptDialogOpening') socket.send(JSON.stringify({id:++id,method:'Page.handleJavaScriptDialog',params:{accept:true}}));};
const send=(method,params={})=>new Promise((resolve,reject)=>{const n=++id;pending.set(n,{resolve,reject});socket.send(JSON.stringify({id:n,method,params}));});
const ev=async(expression)=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails).slice(0,600));return r.result.value;};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
await send('Runtime.enable');await send('Page.enable');await send('Network.enable');await send('DOM.enable');await send('Accessibility.enable');
await send('Network.setBypassServiceWorker',{bypass:true});
await send('Network.setBlockedURLs',{urls:['https://*','wss://*']});
const fixture=`(()=>{
 document.getElementById('auth-screen').style.display='none';
 ['boot-splash','vault-overlay'].forEach(id=>{const e=document.getElementById(id);if(e)e.remove();});
 document.getElementById('app').style.display='flex';
 currentUser='demo';
 window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};
 networks.length=0;networks.push({config:{id:'preview',label:'TwistedNET',host:'irc.example.test',port:6697,nickname:'ghost',auto_join:['#dev','#lounge','#music']},nick:'ghost',connected:true,registered:true,channels:[{name:'#dev',names:['@ghost','@Alex','+sushi','Maya','nipsey','river'],topic:'Development, ideas, and good company.'},{name:'#lounge',names:['Alex','river'],topic:'Take a seat.'},{name:'#music',names:['Maya'],topic:'What are you listening to?'},{name:'#zen',names:['Maya'],topic:'Calm'}]});
 applyThemeCSS({...loadAppearance(),theme:'arctic'});
 handleEvent({type:'appearance',settings:''});   // (the server's answer to the settings load: nothing saved)
 setActive('preview','#dev');
 const rows=[['Alex','Morning everyone'],['ghost','Hey! Working on a few finishing touches today.'],['sushi','The little details make a difference.'],['Maya','A little breathing room goes a long way.']];
 for(let i=0;i<12;i++){const [from,text]=rows[i%rows.length];addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000)-1440+i*60,from,text,kind:'privmsg',id:100+i});}
 _renderSidebarNow();
 document.getElementById('msg-input').disabled=false;
 scrollForce();return true;
})()`;
const load=async(width=1440,height=900,mobile=false,url='/cryptirc/')=>{
 await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile});
 await send('Emulation.setTouchEmulationEnabled',{enabled:mobile,maxTouchPoints:1});
 await send('Emulation.setEmulatedMedia',{features:[{name:'hover',value:mobile?'none':'hover'},{name:'pointer',value:mobile?'coarse':'fine'},{name:'any-pointer',value:mobile?'coarse':'fine'},{name:'prefers-reduced-motion',value:'reduce'}]});
 const previous=await ev('performance.timeOrigin');
 await send('Page.navigate',{url:'http://127.0.0.1:'+port+url});
 for(let i=0;i<80;i++){
  await sleep(100);
  try{
   if(await ev(`performance.timeOrigin!==${previous} && document.readyState==='complete' && document.getElementById('auth-screen')?.style.display==='flex'`)){
    await ev(fixture);await sleep(350);return;
   }
  }catch(error){ if(!/navigated|Cannot find context|destroyed/.test(error.message)) throw error; }
 }
 throw new Error('App did not finish its initial auth check');
};
const checks=[];const ok=(name,value,detail)=>{checks.push({name,pass:!!value});if(!value)console.error('FAIL:',name,detail!==undefined?JSON.stringify(detail).slice(0,700):'');else if(process.env.A11Y_VERBOSE)console.error('ok:',name);};
const KEYS={Tab:9,Enter:13,Escape:27,ArrowUp:38,ArrowDown:40,ArrowLeft:37,ArrowRight:39,Home:36,End:35,F10:121,' ':32,Shift:16,a:65,k:75,Backspace:8};
// Real key presses. modifiers: Alt=1, Ctrl=2, Meta=4, Shift=8.
const key=async(k,modifiers=0)=>{
 const code=k===' '?'Space':k.length===1?'Key'+k.toUpperCase():k;
 const text=k===' '?' ':k==='Enter'?'\r':(k.length===1&&!(modifiers&3))?k:undefined;
 await send('Input.dispatchKeyEvent',{type:text?'keyDown':'rawKeyDown',key:k,code,windowsVirtualKeyCode:KEYS[k]||0,modifiers,text});
 await send('Input.dispatchKeyEvent',{type:'keyUp',key:k,code,windowsVirtualKeyCode:KEYS[k]||0,modifiers});
 await sleep(40);
};
const click=async(selector)=>{
 const p=await ev(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
 await send('Input.dispatchMouseEvent',{type:'mouseMoved',...p});
 await send('Input.dispatchMouseEvent',{type:'mousePressed',...p,button:'left',clickCount:1});
 await send('Input.dispatchMouseEvent',{type:'mouseReleased',...p,button:'left',clickCount:1});
 await sleep(150);
};
const tap=async(selector)=>{
 const p=await ev(`(()=>{const r=document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
 await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[p]});
 await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});
 await sleep(200);
};
// Two presses of a key as fast as the browser takes them (no pause between them).
const keyTwice=async k=>{
 const p={key:k,code:k,windowsVirtualKeyCode:KEYS[k]||0};
 await Promise.all([send('Input.dispatchKeyEvent',{type:'rawKeyDown',...p}),send('Input.dispatchKeyEvent',{type:'keyUp',...p}),
  send('Input.dispatchKeyEvent',{type:'rawKeyDown',...p}),send('Input.dispatchKeyEvent',{type:'keyUp',...p})]);
};
// Every interactive node of the accessibility tree that has no name.
const ROLES=new Set(['button','checkbox','switch','textbox','searchbox','combobox','listbox','menuitem','menuitemcheckbox','menuitemradio','option','radio','slider','spinbutton','tab','link','TextField']);
const unnamed=async()=>{
 const {nodes}=await send('Accessibility.getFullAXTree');
 const bad=[];
 for(const n of nodes){
  if(n.ignored||!ROLES.has(n.role?.value)||(n.name?.value||'').trim()) continue;
  let html='?';
  try{const {object}=await send('DOM.resolveNode',{backendNodeId:n.backendDOMNodeId});const r=await send('Runtime.callFunctionOn',{objectId:object.objectId,functionDeclaration:'function(){return this.outerHTML.slice(0,140)}',returnByValue:true});html=r.result.value;}catch{}
  bad.push(n.role.value+' '+html);
 }
 return bad;
};
// Elements that act as controls (pointer cursor, click handler) but are not reachable as one.
const pointerOnly=()=>ev(`(()=>{const out=[];const okSel='button,a[href],input,select,textarea,label,summary,option,[role=button],[role=menuitem],[role=option],[role=switch],[role=tab],[role=link],[role=checkbox],[role=radio],[role=slider],[role=menuitemcheckbox],[role=menuitemradio]';
 for(const el of document.querySelectorAll('body *')){
  if(!el.getClientRects().length) continue;
  const cs=getComputedStyle(el);
  if(cs.cursor!=='pointer'||cs.visibility==='hidden'||el.closest(okSel)) continue;
  if(el.parentElement&&getComputedStyle(el.parentElement).cursor==='pointer'&&!el.parentElement.closest(okSel)) continue;
  // Nicknames inside message rows: the row itself is the control (Enter opens its actions).
  if(el.matches('.msg-nick,.nick-mention')&&el.closest('.msg-row')) continue;
  // A colour swatch wraps its own colour input, which is the control.
  if(el.querySelector(':scope > input')) continue;
  out.push(el.outerHTML.slice(0,140));
 }
 return out;})()`);
// The window on top of the Back stack: its box and how it is announced.
const topDialog=`(()=>{const b=_a11yTopDialog();if(!b)return null;
 const name=b.getAttribute('aria-label')||(b.getAttribute('aria-labelledby')||'').split(' ').map(id=>document.getElementById(id)?.textContent||'').join(' ').trim();
 return {role:b.getAttribute('role')||b.tagName.toLowerCase(),modal:b.tagName==='DIALOG'||b.getAttribute('aria-modal')==='true',name,inside:b.contains(document.activeElement)&&document.activeElement!==document.body,
  active:(document.activeElement?.id||document.activeElement?.className||document.activeElement?.tagName||'')+''};})()`;

// A11Y_ONLY=9 … 47 runs only that part (a review round's checks), for a quick run.
const ONLY=process.env.A11Y_ONLY||'';
if(!ONLY){
// ── 1. Spoken names: login screens, the main screen, every window and menu ──
await load();
await ev(`document.getElementById('app').style.display='none';document.getElementById('auth-screen').style.display='flex';switchAuthTab('login')`);await sleep(100);
ok('login screen: every control has a name',(await unnamed()).length===0,await unnamed());
await ev(`switchAuthTab('register')`);await sleep(100);
ok('register screen: every control has a name',(await unnamed()).length===0,await unnamed());
await ev(`switchAuthTab('login');document.getElementById('auth-screen').style.display='none';document.getElementById('app').style.display='flex'`);await sleep(150);
{
 const bad=await unnamed();
 ok('main screen: every control has a name',bad.length===0,bad);
 const ptr=await pointerOnly();
 ok('main screen: nothing clickable is out of reach of the keyboard and screen readers',ptr.length===0,ptr);
 ok('main screen: chat area is a log that does not announce by itself',await ev(`(()=>{const c=document.getElementById('chat-area');return c.getAttribute('role')==='log'&&c.getAttribute('aria-live')==='off';})()`));
 ok('main screen: decorative icons in buttons are hidden from screen readers',await ev(`[...document.querySelectorAll('#app button svg')].every(s=>s.getAttribute('aria-hidden')==='true')`));
 ok('main screen: toggle buttons say whether their panel is open',await ev(`(()=>{const g=id=>document.getElementById(id).getAttribute('aria-expanded');return g('sidebar-toggle-btn')==='true'&&g('nick-toggle')==='true'&&g('settings-gear-btn')==='false'&&g('mentions-btn')==='false'&&document.getElementById('favs-bar').getAttribute('aria-pressed')==='false';})()`));
 await ev(`toggleSidebarCollapse()`);await sleep(80);
 ok('main screen: folding the chat list updates its button',await ev(`document.getElementById('sidebar-toggle-btn').getAttribute('aria-expanded')==='false'`));
 await ev(`toggleSidebarCollapse()`);await sleep(80);
}
// Each window: [label, open, close]. Closing goes through Escape where the window has it.
const windows=[
 ['Settings','toggleSettingsMenu()','closeSettingsMenu()'],
 ['Conversation options menu','showTopicMenu()','closeTopicMenu()'],
 ['Profile','showProfilePanel()','closeProfilePanel()'],
 ['Signed-in devices','showSessionManager()','closeSessionsPanel()'],
 ['Password safe','showPasswordPanel()','document.querySelector(".pwsafe-close")?.click()'],
 ['Certificates','showCertModal()','closeCertModal()'],
 ['Appearance','showAppearanceModal()','closeAppearanceModal()'],
 ['Theme editor','showAppearanceModal();openThemeEditor()','requestCloseThemeEditor(true);closeAppearanceModal()'],
 ['Text colour','openMsgColorPop()','closeMsgColorPop()'],
 ['Notifications','showNotifModal()','closeNotifModal()'],
 ['Watched people','showMonitorPanel()','closeMonitorPanel()'],
 ['Security','showSecurityPanel()','closeSecurityPanel()'],
 ['Private message protection','showPmProtectionPanel()',null],
 ['Encryption','showEncryptPanel()','closeEncryptPanel()'],
 ['Ignored users','showIgnorePanel()',null],
 ['Translation','showTranslation()','closeTranslationPanel()'],
 ['Bots','showBotPanel()','closeBotPanel()'],
 ['Notepad','showNotepad()','closeNotepad()'],
 ['Channel stats','showStatsPanel()','closeStatsPanel()'],
 ['My uploads','showUploadsPanel()','closeUploadsPanel()'],
 ['Server features','showCapsPanel()','closeCapsPanel()'],
 ['News','showNewsPanel()','closeNewsPanel()'],
 ['Help','showHelpPanel()','closeHelpPanel()'],
 ['Staff tools','showOperPanel()','closeOperPanel()'],
 ['Admin','showAdminPanel()','closeAdminPanel()'],
 ['Add network','showAddNetwork()','closeModal()'],
 ['Channel settings','openChanModes("preview","#dev")','closeChanModes()'],
 ['Topic','viewFullTopic()',null],
 ['Share text as a link','_chatPublicContentSettled=async()=>"ok";await showPasteModal()',null],
 ['Search','toggleSearchPanel()','closeSearchPanel()'],
 ['Notices','toggleMentionsPanel()','closeMentionsPanel()'],
 ['New message','openNewMessageModal()','closeNewMessageModal()'],
 ['Servers on this network','showLinksOverlay()','closeLinksOverlay()'],
 ['Nick menu','showNickMenu({preventDefault(){},stopPropagation(){},clientX:300,clientY:300,target:document.querySelector(".nick-entry")},"Alex")','closeNickMenu()'],
 ['Chat options menu','toggleChanMenu(document.querySelector("#network-list .chan-kebab"),"preview","#dev","channel")','closeFloatDd()'],
 ['Network options menu','toggleNetMenu(document.querySelector(".net-kebab"),"preview","TwistedNET")','closeFloatDd()'],
 ['Message actions','openChatMessageActions(document.querySelector("#chat-area .msg-row"),true)','closeChatMessageActions(false)'],
 ['Emoji','toggleEmojiPicker()','toggleEmojiPicker()'],
 ['Text question','void customPrompt("Name?","x")',null],
 ['Yes/no question','void customConfirm("Sure?")',null],
 ['Message','void customAlert("Hi")',null],
 ['Image viewer','openLightbox("data:image/gif;base64,R0lGODlhAQABAAAAACw=")','closeLightbox()'],
 ['Encryption help','e2eShowFix("locked","preview","Alex")',null],
];
const closeAll=async(close)=>{
 if(close){try{await ev(`(async()=>{${close};})()`);}catch{}}
 for(let i=0;i<6&&await ev(`!!(_a11yTopDialog()||_a11yOpenPopup()||_confirmDialogs.length)`);i++){await key('Escape');await sleep(120);}
 await sleep(150);
};
for(const [label,open,close] of windows){
 try{await ev(`(async()=>{${open};})()`);}catch(e){ok(label+': opens',false,e.message);continue;}
 await sleep(450);
 const bad=await unnamed();
 ok(label+': every control has a name',bad.length===0,bad);
 const ptr=await pointerOnly();
 ok(label+': nothing clickable is out of reach of the keyboard',ptr.length===0,ptr);
 const info=await ev(`(()=>{const p=_a11yOpenPopup();if(p)return {kind:'popup',role:p.getAttribute('role'),name:p.getAttribute('aria-label')||''};
  const ma=openMessageActions?.menu;if(ma)return {kind:'popup',role:ma.getAttribute('role'),name:ma.getAttribute('aria-label')};
  const t=${topDialog};return t?{kind:'window',...t}:null;})()`);
 const isMenu=/menu$/i.test(label);
 ok(label+': announced as a '+(isMenu?'menu':'window')+' with a name',!!info&&(isMenu?info.role==='menu':['dialog','alertdialog'].includes(info.role))&&!!info.name&&(info.kind==='popup'||info.modal),info);
 await closeAll(close);
}
ok('no window is left open after the names pass',await ev(`!_overlayStack.length&&!_a11yTopDialog()`),await ev(`_overlayStack.map(o=>o.name)`));

// ── 2. Every window: focus moves in, Tab stays inside, Escape closes, focus goes back ──
await load();
const stackWindows=windows.filter(([label])=>!/menu$|^Settings$|^Text colour$|^Emoji$|^Message actions$/i.test(label));
// The control each window is opened from (default: the settings button).
const openers={Notices:'mentions-btn',Search:'search-btn'};
for(const [label,open] of stackWindows){
 const opener=openers[label]||'settings-gear-btn';
 // Opened from a focused control with the keyboard (a real key press first).
 await ev(`document.getElementById(${JSON.stringify(opener)}).focus()`);
 await key('Shift');
 try{await ev(`(async()=>{${open};})()`);}catch(e){ok(label+': opens from the keyboard',false,e.message);continue;}
 await sleep(400);
 const t=await ev(topDialog);
 ok(label+': is a modal dialog with a name',!!t&&['dialog','alertdialog'].includes(t.role)&&t.modal&&!!t.name,t);
 ok(label+': keyboard focus moves into it',!!t&&t.inside,t);
 // Never onto a button that sends, uploads, deletes or changes something: a text field, the
 // window itself or its Close/Cancel (or a question's own choice of a harmless answer).
 const safe=await ev(`(()=>{const a=document.activeElement,b=_a11yTopDialog();
  const field=a.matches(_A11Y_TEXT_FIELD),self=a===b||a.matches('[role=dialog],[role=alertdialog],dialog'),close=a.matches(_A11Y_CLOSE);
  const answer=/^(ok|cancel|close|got it|done|keep it off|not now)$/i.test((a.textContent||'').trim());
  return {ok:field||self||close||answer,what:a.tagName+' '+(a.id||'')+' '+(a.textContent||'').trim().slice(0,40)};})()`);
 ok(label+': focus never starts on a button that acts',safe.ok,safe.what);
 let stayed=true;const seen=new Set();
 for(let i=0;i<14;i++){
  await key('Tab',i%3===2?8:0);
  const r=await ev(`(()=>{const b=_a11yTopDialog();const a=document.activeElement;return {in:!!b&&b.contains(a)&&a!==document.body,id:a?.id||a?.className||a?.tagName};})()`);
  seen.add(r.id);
  if(!r.in){stayed=false;break;}
 }
 ok(label+': Tab and Shift+Tab stay inside it',stayed,[...seen]);
 await key('Escape');await sleep(250);
 for(let i=0;i<3&&await ev(`!!_a11yTopDialog()`);i++){await key('Escape');await sleep(250);}
 const back=await ev(`({open:!!_a11yTopDialog(),stack:_overlayStack.map(o=>o.name),focus:document.activeElement?.id})`);
 ok(label+': Escape closes it',!back.open&&!back.stack.length,back);
 ok(label+': focus goes back to the control that opened it',back.focus===opener,back);
}

// ── 3. Escape and Back close only the top window, the custom questions too ──
await load();
{
 await key('Shift');
 await ev(`showHelpPanel()`);await sleep(300);
 await ev(`window._ans=[];customPrompt('Your name?','x').then(v=>_ans.push(['prompt',v]));0`);await sleep(150);
 await ev(`document.getElementById('custom-prompt-ok').focus()`);
 await key('Escape');await sleep(250);
 ok('Escape on a text question (focus on its button) closes only the question',await ev(`!document.getElementById('custom-prompt-overlay').classList.contains('open')&&_helpOpen()&&JSON.stringify(_ans)==='[["prompt",null]]'&&_overlayStack.map(o=>o.name).join()==='helpPanel'`),await ev(`({stack:_overlayStack.map(o=>o.name),ans:_ans})`));
 await ev(`customPrompt('Again?','y').then(v=>_ans.push(['prompt2',v]));0`);await sleep(150);
 await ev(`history.back()`);await sleep(300);
 ok('Back on a text question closes only the question',await ev(`!document.getElementById('custom-prompt-overlay').classList.contains('open')&&_helpOpen()&&_ans.at(-1)[0]==='prompt2'&&_ans.at(-1)[1]===null&&_overlayStack.map(o=>o.name).join()==='helpPanel'`),await ev(`({stack:_overlayStack.map(o=>o.name),ans:_ans})`));
 await ev(`customAlert('Saved').then(()=>_ans.push(['alert']));0`);await sleep(150);
 ok('a message is a modal alert dialog with focus inside',await ev(`(()=>{const b=document.activeElement.closest('[role=alertdialog]');return !!b&&b.getAttribute('aria-modal')==='true'&&!!b.getAttribute('aria-labelledby');})()`));
 await ev(`history.back()`);await sleep(300);
 ok('Back on a message closes only the message',await ev(`_confirmDialogs.length===0&&_helpOpen()&&_ans.at(-1)[0]==='alert'&&_overlayStack.map(o=>o.name).join()==='helpPanel'`),await ev(`({stack:_overlayStack.map(o=>o.name),ans:_ans})`));
 await ev(`customAlert('Saved again').then(()=>_ans.push(['alert2']));0`);await sleep(150);
 await key('Escape');await sleep(250);
 ok('Escape on a message closes only the message',await ev(`_confirmDialogs.length===0&&_helpOpen()&&_ans.at(-1)[0]==='alert2'`));
 await ev(`customConfirm('Delete it?','Delete').then(v=>_ans.push(['confirm',v]));0`);await sleep(150);
 ok('a yes/no question is a modal alert dialog',await ev(`(()=>{const b=document.querySelector('[role=alertdialog]');return !!b&&b.getAttribute('aria-modal')==='true'&&b.contains(document.activeElement);})()`));
 await key('Escape');await sleep(250);
 ok('Escape on a yes/no question closes only the question',await ev(`_confirmDialogs.length===0&&_helpOpen()&&_ans.at(-1)[0]==='confirm'&&_ans.at(-1)[1]===false`));
 await ev(`customConfirm('Again?').then(v=>_ans.push(['confirm2',v]));0`);await sleep(150);
 await ev(`history.back()`);await sleep(300);
 ok('Back on a yes/no question closes only the question',await ev(`_confirmDialogs.length===0&&_helpOpen()&&_ans.at(-1)[0]==='confirm2'`));
 // A message over a text question: Back closes the message, then the question.
 await ev(`customPrompt('Third?','z').then(v=>_ans.push(['prompt3',v]));0`);await sleep(150);
 await ev(`customAlert('On top').then(()=>_ans.push(['alert3']));0`);await sleep(150);
 await ev(`history.back()`);await sleep(300);
 ok('Back closes a message shown over a text question first',await ev(`_confirmDialogs.length===0&&document.getElementById('custom-prompt-overlay').classList.contains('open')&&_ans.at(-1)[0]==='alert3'`));
 await ev(`history.back()`);await sleep(300);
 ok('…then the text question, leaving the window under it',await ev(`!document.getElementById('custom-prompt-overlay').classList.contains('open')&&_helpOpen()&&_ans.at(-1)[0]==='prompt3'`));
 await key('Escape');await sleep(250);
 ok('Escape then closes the window itself',await ev(`!_helpOpen()&&!_overlayStack.length`));
 // A prompt replaced by another keeps one place on the Back stack.
 await ev(`customPrompt('One?').then(v=>_ans.push(['r1',v]));customPrompt('Two?').then(v=>_ans.push(['r2',v]));0`);await sleep(150);
 ok('a replaced text question keeps a single Back entry',await ev(`_overlayStack.filter(o=>o.name==='customPrompt').length===1&&_ans.at(-1)[0]==='r1'`));
 await ev(`document.getElementById('custom-prompt-cancel').click()`);await sleep(250);
 ok('cancelling it takes its Back entry off',await ev(`!_overlayStack.length&&_ans.at(-1)[0]==='r2'`));
}

// ── 4. Chat list: one Tab stop, arrows, Home/End, Enter, Shift+F10, survives re-render ──
await load();
{
 const rows=()=>ev(`_a11yChatRows().map(r=>({label:r.getAttribute('aria-label')||r.textContent.trim(),tab:r.tabIndex,current:r.getAttribute('aria-current')}))`);
 const r0=await rows();
 ok('chat list: rows are buttons with names that say what they are',r0.length>=5&&r0.every(r=>r.label)&&r0.some(r=>/^Channel #lounge/.test(r.label))&&r0.some(r=>/server window/.test(r.label)),r0);
 ok('chat list: exactly one row is a Tab stop, the open chat',r0.filter(r=>r.tab===0).length===1&&r0.find(r=>r.tab===0).current==='page',r0);
 await ev(`unread.set('preview/#music',3);updateUnreadBadge('preview','#music')||_renderSidebarNow()`);await sleep(80);
 ok('chat list: a row says how many unread messages it has',await ev(`_a11yChatRows().some(r=>/#music, 3 unread/.test(r.getAttribute('aria-label')))`));
 await ev(`document.getElementById('msg-input').focus()`);
 // Tab from before the list lands on the open chat's row.
 await ev(`document.getElementById('favs-bar').focus()`);
 await key('Tab');
 ok('chat list: Tab enters the list at the open chat',await ev(`document.activeElement.matches('.chan-item')&&document.activeElement.dataset.target==='#dev'`),await ev(`document.activeElement.outerHTML.slice(0,100)`));
 await key('ArrowDown');
 ok('chat list: ↓ moves to the next chat',await ev(`document.activeElement.dataset.target==='#lounge'&&document.activeElement.tabIndex===0&&_a11yChatRows().filter(r=>r.tabIndex===0).length===1`));
 await key('ArrowUp');await key('ArrowUp');
 ok('chat list: ↑ moves to the previous row (the server window)',await ev(`document.activeElement.classList.contains('net-label')`));
 await key('End');
 const last=await ev(`_a11yRowKey(document.activeElement)===_a11yRowKey(_a11yChatRows().filter(_a11yShown).at(-1))`);
 await key('Home');
 const first=await ev(`_a11yRowKey(document.activeElement)===_a11yRowKey(_a11yChatRows().filter(_a11yShown)[0])`);
 ok('chat list: Home and End go to the first and last rows',last&&first);
 await ev(`[..._a11yChatRows()].find(r=>r.dataset.target==='#lounge').focus()`);
 await key('Enter');await sleep(200);
 ok('chat list: Enter opens the chat',await ev(`active.target==='#lounge'`));
 ok('chat list: focus stays on the row after it opens and the list redraws',await ev(`document.activeElement.dataset?.target==='#lounge'`),await ev(`document.activeElement.outerHTML.slice(0,120)`));
 await key(' ');
 await ev(`[..._a11yChatRows()].find(r=>r.dataset.target==='#music').focus()`);
 await key(' ');await sleep(200);
 ok('chat list: Space opens the chat too',await ev(`active.target==='#music'`));
 await ev(`_renderSidebarNow()`);await sleep(80);
 ok('chat list: a focused row keeps focus when IRC activity redraws the list',await ev(`document.activeElement.dataset?.target==='#music'`));
 await key('F10',8);await sleep(150);
 ok('chat list: Shift+F10 opens the row’s options with the first one focused',await ev(`document.getElementById('float-dropdown').classList.contains('open')&&document.activeElement.getAttribute('role')==='menuitem'`));
 await key('ArrowDown');
 ok('menu: ↓ moves to the next item',await ev(`document.activeElement===_a11yMenuItems(document.getElementById('float-dropdown'))[1]`));
 await key('Escape');await sleep(120);
 ok('menu: Escape closes it and focus goes back to the row',await ev(`!document.getElementById('float-dropdown').classList.contains('open')&&document.activeElement.dataset?.target==='#music'`));
 // The user list works the same way.
 await ev(`setActive('preview','#dev')`);await sleep(150);
 await ev(`document.querySelector('#nick-list .nick-entry[tabindex="0"]').focus()`);
 const firstNick=await ev(`document.activeElement.dataset.nick`);
 await key('ArrowDown');
 ok('user list: ↓ moves to the next person, one Tab stop',await ev(`document.activeElement.dataset.nick!==${JSON.stringify(firstNick)}&&document.querySelectorAll('#nick-list .nick-entry[tabindex="0"]').length===1`));
 ok('user list: a person’s row says their role',await ev(`[...document.querySelectorAll('#nick-list .nick-entry')].some(e=>/Alex, operator/.test(e.getAttribute('aria-label')))`));
 await key('Enter');await sleep(150);
 ok('user list: Enter opens the person’s menu with focus on its first item',await ev(`!!nickCtx&&nickCtx.getAttribute('role')==='menu'&&nickCtx.contains(document.activeElement)`));
 await key('Escape');await sleep(120);
 ok('user list: Escape closes the menu and focus goes back to the person',await ev(`!nickCtx&&document.activeElement.classList.contains('nick-entry')`));
}

// ── 5. Shortcuts: Alt+↑/↓, Alt+Shift+↑/↓; composer keys unchanged; not in other fields ──
await load();
{
 const order=await ev(`_a11yChatRows().filter(r=>r.dataset.target).map(r=>r.dataset.target)`);
 await ev(`document.getElementById('msg-input').focus();document.getElementById('msg-input').value='half typed'`);
 await key('ArrowDown',1);await sleep(200);
 ok('Alt+↓ in the message box opens the next chat in sidebar order',await ev(`active.target===${JSON.stringify(order[order.indexOf('#dev')+1])}`),await ev('active.target'));
 ok('…and focus stays in the message box',await ev(`document.activeElement.id==='msg-input'`));
 await key('ArrowUp',1);await sleep(200);
 ok('Alt+↑ goes back to the previous chat',await ev(`active.target==='#dev'`));
 await key('ArrowUp',1);await sleep(200);
 ok('Alt+↑ from the first channel goes to the server window above it',await ev(`active.target==='status'`));
 await ev(`setActive('preview','#dev');unread.set('preview/#zen',2);unread.set('preview/#lounge',0);unreadClear('preview/#lounge');_renderSidebarNow()`);await sleep(120);
 await ev(`document.getElementById('msg-input').focus()`);
 await key('ArrowDown',9);await sleep(200);
 ok('Alt+Shift+↓ skips read chats and opens the next one with unread messages',await ev(`active.target==='#zen'`),await ev('active.target'));
 await ev(`unread.set('preview/#lounge',5);_renderSidebarNow()`);await sleep(120);
 await key('ArrowUp',9);await sleep(200);
 ok('Alt+Shift+↑ opens the previous chat with unread messages',await ev(`active.target==='#lounge'`),await ev('active.target'));
 await ev(`for(const k of [...unread.keys()])unreadClear(k);_renderSidebarNow()`);await sleep(100);
 await key('ArrowDown',9);await sleep(300);
 ok('with nothing unread, Alt+Shift+↓ stays and says so',await ev(`active.target==='#lounge'&&/No other chats with unread/.test(document.getElementById('a11y-live').textContent)`));
 // Composer keys are unchanged.
 await ev(`{setActive('preview','#dev');inputHistory.push('earlier line');historyIdx=-1;const i=document.getElementById('msg-input');i.value='';i.focus()}`);
 await key('ArrowUp');await sleep(80);
 ok('↑ in the message box still recalls the input history',await ev(`document.getElementById('msg-input').value==='earlier line'&&active.target==='#dev'`));
 await ev(`{const i=document.getElementById('msg-input');i.value='Ale';i.setSelectionRange(3,3)}`);
 await key('Tab');await sleep(80);
 ok('Tab in the message box still completes a nick (and does not move focus)',await ev(`document.activeElement.id==='msg-input'&&/^Alex/.test(document.getElementById('msg-input').value)`),await ev(`document.getElementById('msg-input').value`));
 // Ctrl+K: the colour picker works with the keyboard.
 await ev(`{const i=document.getElementById('msg-input');i.value='hello world';i.focus();i.setSelectionRange(5,5)}`);
 await key('k',2);await sleep(150);
 ok('Ctrl+K opens the colour picker with focus on the picker itself',await ev(`_a11yShown(document.getElementById('mirc-color-picker'))&&document.activeElement.id==='mirc-color-picker'`),await ev(`document.activeElement.outerHTML.slice(0,120)`));
 await key('Enter');await sleep(80);
 ok('…so an Enter right away puts nothing in the message',await ev(`document.getElementById('msg-input').value==='hello world'&&!!document.getElementById('mirc-color-picker')`));
 await key('ArrowDown');
 ok('an arrow key enters the colours',await ev(`document.activeElement.matches('#mirc-color-picker .mirc-grid > div')&&document.activeElement.dataset.color==='0'`));
 ok('the colours are named and only one per grid is a Tab stop',await ev(`(()=>{const g=[...document.querySelectorAll('#mirc-color-picker .mirc-grid')];return g.length===2&&g.every(x=>[...x.children].filter(c=>c.tabIndex===0).length===1)&&g[0].children[9].getAttribute('aria-label')==='Light green (9)';})()`));
 await key('ArrowRight');await key('ArrowDown');
 ok('arrow keys move between the colours',await ev(`document.activeElement.dataset.color==='9'&&document.activeElement.dataset.layer==='fg'`),await ev(`document.activeElement.dataset.color`));
 await key('Enter');await sleep(100);
 ok('Enter puts the colour code at the cursor and focus stays in the picker',await ev(`document.activeElement.matches('#mirc-color-picker .mirc-grid > div')&&document.getElementById('msg-input').value==='hello^C09 world'&&document.getElementById('msg-input').selectionStart===9`),await ev(`({v:document.getElementById('msg-input').value,a:document.activeElement.outerHTML.slice(0,80)})`));
 await key('Escape');await sleep(100);
 ok('Escape then closes the picker and puts the cursor back after the colour code',await ev(`!document.getElementById('mirc-color-picker')&&document.activeElement.id==='msg-input'&&document.getElementById('msg-input').selectionStart===9`));
 await key('k',2);await sleep(150);
 await key('ArrowDown');await key('ArrowRight');
 await key('Escape');await sleep(100);
 ok('Escape in the picker closes it and puts the cursor back in the message box where it was',await ev(`!document.getElementById('mirc-color-picker')&&document.activeElement.id==='msg-input'&&document.getElementById('msg-input').selectionStart===9&&document.getElementById('msg-input').value==='hello^C09 world'`));
 await ev(`document.getElementById('msg-input').value=''`);
 // Shift+Tab leaves the message box even with a suggestion list open, and changes nothing.
 for(const [label,text] of [['command','/he'],['nick','@Al']]){
  await ev(`{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
  await send('Input.insertText',{text});await sleep(250);
  const open=await ev(`_composerPickerOpen()`);
  await key('ArrowDown');await sleep(50);
  await key('Tab',8);await sleep(100);
  ok('Shift+Tab with a '+label+' suggestion list open leaves the message box and keeps the draft',open&&await ev(`document.activeElement.id!=='msg-input'&&document.getElementById('msg-input').value===${JSON.stringify(text)}&&!_composerPickerOpen()`),await ev(`({v:document.getElementById('msg-input').value,a:document.activeElement.id||document.activeElement.className})`));
 }
 // The GIF tray: Shift+Tab closes it, and a search still on its way does not open it again.
 await ev(`_gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;window._gifCalls=0;
  _lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;giphyFetchList=async()=>{_gifCalls++;await new Promise(r=>setTimeout(r,700));return [{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];};
  {const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'/gif cats'});await sleep(450);
 const gifOpen=await ev(`document.getElementById('giphy-picker').classList.contains('open')&&_gifCalls===1`);
 await key('Tab',8);await sleep(1000);
 ok('Shift+Tab closes the GIF tray and a search on its way does not reopen it',gifOpen&&await ev(`!document.getElementById('giphy-picker').classList.contains('open')&&document.activeElement.id!=='msg-input'&&document.getElementById('msg-input').value==='/gif cats'`),gifOpen);
 await ev(`{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'@Al'});await sleep(250);
 await key('ArrowDown');await sleep(50);
 await key('Tab');await sleep(100);
 ok('forward Tab still completes from the suggestion list',await ev(`document.activeElement.id==='msg-input'&&/^Alex/.test(document.getElementById('msg-input').value)`),await ev(`document.getElementById('msg-input').value`));
 await ev(`document.getElementById('msg-input').value=''`);
 // An autocomplete list keeps its arrows.
 await ev(`{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'/he'});await sleep(250);
 const acOpen=await ev(`_composerPickerOpen()`);
 await key('ArrowDown',1);await sleep(150);
 ok('Alt+↓ does not switch chats while a suggestion list of the message box is open',acOpen&&await ev(`active.target==='#dev'`));
 await key('Escape');await ev(`document.getElementById('msg-input').value=''`);
 // Other text fields keep Alt+arrows.
 await ev(`toggleSearchPanel()`);await sleep(150);
 await ev(`document.getElementById('search-input').focus()`);
 await key('ArrowDown',1);await sleep(150);
 ok('Alt+↓ does nothing in another text field (message search)',await ev(`active.target==='#dev'`));
 await ev(`closeSearchPanel()`);await sleep(100);
 await ev(`showNotifModal()`);await sleep(300);
 await ev(`document.getElementById('notif-trigger').focus()`);
 await key('ArrowDown',1);await sleep(150);
 ok('Alt+↓ does nothing in a select box or while a window is open',await ev(`active.target==='#dev'`));
 await ev(`closeNotifModal()`);await sleep(150);
 // From a focused chat-list row, focus follows the shortcut.
 await ev(`[..._a11yChatRows()].find(r=>r.dataset.target==='#dev').focus()`);
 await key('ArrowDown',1);await sleep(200);
 ok('Alt+↓ on a chat-list row opens the next chat and moves the row focus with it',await ev(`active.target==='#lounge'&&document.activeElement.dataset?.target==='#lounge'`));
 // Alt+↑/↓ open a chat exactly as a click on its row does: the shared box's text goes along,
 // with the reply, input history and encryption state handled the same way. No draft is lost.
 const composer=`(()=>{const i=document.getElementById('msg-input');return JSON.stringify({chat:active.conn_id+'/'+active.target,value:i.value,start:i.selectionStart,end:i.selectionEnd,
  reply:_replyTo?{nick:_replyTo.nick,target:_replyTo.target}:null,bar:document.getElementById('reply-bar').classList.contains('show'),historyIdx,
  held:_heldSignalDraft?{c:_heldSignalDraft.connId,t:_heldSignalDraft.target}:null,attempt:!!_composerSendAttempt,status:document.getElementById('composer-encryption-status').classList.contains('show')});})()`;
 const prepare=async(reply)=>{
  await ev(`setActive('preview','#dev');cancelReply();historyIdx=-1;_heldSignalDraft={user:currentUser,connId:'preview',target:'#dev'};{const i=document.getElementById('msg-input');i.value='shared draft';i.focus();i.setSelectionRange(4,4);}`+
   (reply?`;setReply('Alex','Morning everyone',{conn_id:'preview',target:'#dev'});document.getElementById('msg-input').setSelectionRange(4,4)`:''));
  await sleep(200);
 };
 for(const reply of [false,true]){
  await prepare(reply);
  await key('ArrowDown',1);await sleep(250);
  const byKey=await ev(composer);
  await prepare(reply);
  await click('#network-list .chan-item[data-target="#lounge"]');await sleep(250);
  const byClick=await ev(composer);
  ok('Alt+↓ leaves the message box exactly as a click on the chat does'+(reply?' (with a reply)':''),byKey===byClick&&JSON.parse(byKey).chat==='preview/#lounge',{byKey,byClick});
  ok('…and the typed text is never deleted'+(reply?' (with a reply)':''),JSON.parse(byKey).value==='shared draft');
 }
 await prepare(false);
 await key('ArrowDown',1);await sleep(200);await key('ArrowUp',1);await sleep(200);
 ok('switching away and back with the shortcut keeps the text',await ev(`active.target==='#dev'&&document.getElementById('msg-input').value==='shared draft'`));
 await click('#network-list .chan-item[data-target="#lounge"]');await sleep(200);
 await ev(`document.getElementById('msg-input').focus()`);
 await key('ArrowUp',1);await sleep(200);
 ok('mixing clicks and the shortcut keeps the text too',await ev(`active.target==='#dev'&&document.getElementById('msg-input').value==='shared draft'`));
 await ev(`cancelReply();_heldSignalDraft=null;document.getElementById('msg-input').value='';setActive('preview','#dev')`);await sleep(150);
 ok('the Help shortcuts table lists the new shortcuts',await ev(`(()=>{showHelpPanel();const t=document.getElementById('help-overlay').textContent;closeHelpPanel();return t.includes('Alt+↑ / Alt+↓')&&t.includes('Alt+Shift+↑ / Alt+Shift+↓');})()`));
}

// ── 6. Live announcements ──
await load();
{
 const live=()=>ev(`document.getElementById('a11y-live')?.textContent||''`);
 const say=(from,text,extra='')=>ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:${JSON.stringify(from)},text:${JSON.stringify(text)},kind:'privmsg',id:Math.floor(Math.random()*1e9)${extra}})`);
 ok('announcements are on by default',await ev(`a11yAnnouncementsOn()&&APPEAR_DEFAULTS.srAnnounce===true`));
 // The fixture's history request for #dev is answered (nothing older to show).
 await ev(`handleEvent({type:'log_lines',conn_id:'preview',target:'#dev',lines:[]})`).catch(()=>ev(`_pendingLogs.clear()`));
 await sleep(2600);
 ok('the history request is no longer pending',await ev(`!_pendingLogs.has('preview/#dev')&&!_processingLogs.get('preview/#dev')?.count`));
 await say('Alex','is anyone around?');await sleep(800);
 ok('a new message in the open chat is read out with its sender',/Alex: is anyone around\?/.test(await live()),await live());
 await sleep(2600);
 await ev(`_a11yLive().textContent=''`);
 await say('ghost','my own line');await sleep(900);
 ok('your own lines are not read out',!(await live()).includes('my own line'),await live());
 await ev(`addMessage('preview','#lounge',{ts:Math.floor(Date.now()/1000),from:'river',text:'other chat line',kind:'privmsg',id:999001})`);await sleep(900);
 ok('a message in another chat is not read out',!(await live()).includes('other chat line'));
 await ev(`_pendingLogs.set('preview/#dev',Date.now())`);
 await say('Maya','arrived while history loads');await sleep(900);
 await ev(`_pendingLogs.delete('preview/#dev')`);
 ok('nothing is read out while the chat’s history is loading',!(await live()).includes('arrived while history loads'));
 // Coming back to the app (or reconnecting) catches up: what arrives right then is not new.
 await ev(`sessionToken='fixture';_lastWsActivity=Date.now();_onResume();sessionToken=null`);
 await say('Maya','arrived during catch-up');await sleep(900);
 ok('nothing is read out during catch-up after coming back to the app',!(await live()).includes('arrived during catch-up'));
 // (Coming back asked for #dev's history again: answered.)
 await ev(`handleEvent({type:'log_lines',conn_id:'preview',target:'#dev',lines:[]})`).catch(()=>ev(`_pendingLogs.clear()`));
 await sleep(2600);
 await ev(`appendLogs?appendLogs('preview','#dev',[{id:5551,ts:Math.floor(Date.now()/1000),from:'Sam',text:'history line',kind:'privmsg'}]):0`).catch(()=>0);await sleep(700);
 ok('history lines are not read out',!(await live()).includes('history line'));
 await say('sushi','locked text',`,encrypted:true,_dmHistoryWire:'[e2edm2]x',_dmHistoryState:'pending'`);await sleep(900);
 ok('an encrypted line is not read out before it is decrypted',!(await live()).includes('locked text'));
 // A busy chat is summed up and rate-limited.
 await sleep(2600);
 await ev(`window._liveLog=[];new MutationObserver(()=>{const t=_a11yLive().textContent;if(t)_liveLog.push(t);}).observe(_a11yLive(),{childList:true,characterData:true,subtree:true})`);
 for(let i=0;i<9;i++) await say('river','burst line '+i);
 await sleep(3500);
 const burst=await ev(`_liveLog`);
 ok('a burst of messages is summed up, not read one by one',burst.length>=1&&burst.length<=2&&burst.some(t=>/\d new messages in #dev/.test(t)),burst);
 ok('the summary names the latest message',burst.some(t=>t.includes('burst line 8')),burst);
 // Turning it off in Notifications (a switch, synced like other preferences).
 await ev(`showNotifModal()`);await sleep(300);
 const sw=await ev(`(()=>{const b=document.getElementById('a-sr-announce');return {role:b.getAttribute('role'),checked:b.getAttribute('aria-checked'),label:b.getAttribute('aria-labelledby')&&document.getElementById(b.getAttribute('aria-labelledby')).textContent};})()`);
 ok('the setting is a named switch in Notifications, on',sw.role==='switch'&&sw.checked==='true'&&/Read out new messages/.test(sw.label),sw);
 await ev(`frames_.length=0`);
 await click('#a-sr-announce');
 ok('turning it off saves and syncs the preference',await ev(`loadAppearance().srAnnounce===false&&document.getElementById('a-sr-announce').getAttribute('aria-checked')==='false'&&frames_.some(f=>f.type==='save_appearance'&&JSON.parse(f.settings).srAnnounce===false)`),await ev(`frames_.map(f=>f.type)`));
 await ev(`closeNotifModal()`);await sleep(2600);await ev(`_liveLog=[];_a11yLive().textContent=''`);
 await say('Alex','while turned off');await sleep(900);
 ok('with the setting off nothing is read out',!(await live()).includes('while turned off'));
 await ev(`showNotifModal()`);await sleep(250);
 ok('the switch shows the saved state when the window opens again',await ev(`document.getElementById('a-sr-announce').getAttribute('aria-checked')==='false'`));
 await click('#a-sr-announce');await ev(`closeNotifModal()`);
 ok('settings search finds the setting',await ev(`(()=>{toggleSettingsMenu();settingsSearch('screen reader');const hit=[...document.querySelectorAll('#settings-search-results [role=option]')].some(b=>/Read out new messages/.test(b.textContent));closeSettingsMenu();return hit;})()`));
 // An encrypted line is read out only when it was really decrypted.
 await sleep(2600);await ev(`_a11yLive().textContent=''`);
 await say('sushi','🔐 [decryption failed: bad tag]',`,encrypted:true`);await sleep(900);
 ok('an encrypted line that could not be decrypted (error text) is not read out',!(await live()).includes('decryption failed'));
 await sleep(2600);
 await ev(`{const m={ts:Math.floor(Date.now()/1000),from:'sushi',text:'secret hello',kind:'privmsg',id:777001,encrypted:true};_a11yOpened.add(m);addMessage('preview','#dev',m);}`);await sleep(900);
 ok('an encrypted line that was decrypted is read out',(await live()).includes('sushi: secret hello'),await live());
 // Locks: nothing waiting is read out afterwards, and what was said is cleared.
 await sleep(2600);await ev(`_a11yLive().textContent=''`);
 await say('Alex','private before the lock');
 await ev(`setVaultUnlockNeeded(true)`);await sleep(900);
 ok('a message waiting to be read out is dropped when the vault locks',!(await live()).includes('private before the lock')&&await ev(`!_a11yAnnounce.queue.length&&!_a11yAnnounce.timer&&!_a11ySayTimer`));
 await ev(`setVaultUnlockNeeded(false)`);await sleep(2600);
 await say('Alex','said while unlocked');await sleep(900);
 const said=(await live()).includes('said while unlocked');
 await ev(`setVaultUnlockNeeded(true)`);
 ok('what the screen reader region holds is cleared when the vault locks',said&&(await live())==='');
 await ev(`setVaultUnlockNeeded(false)`);await sleep(2600);
 await say('Alex','before the device lock');
 await ev(`_deviceLockNow(false,5)`);await sleep(900);
 ok('a waiting message is dropped when this device locks itself (auto-lock)',!(await live()).includes('before the device lock')&&await ev(`!_a11yAnnounce.queue.length`));
 await ev(`localStorage.removeItem('cryptirc_device_locked');_deviceLocked=false;document.body.classList.remove('cryptirc-device-locked','cryptirc-device-locked-ui')`);
 await sleep(2600);
 await say('Alex','queued, then locked elsewhere');
 await ev(`_vaultNeedsUnlock=true`);await sleep(900);
 ok('the lock is checked again right before anything is read out',!(await live()).includes('queued, then locked elsewhere'));
 await ev(`_vaultNeedsUnlock=false`);await sleep(2600);
 await say('Alex','queued, then hidden');
 await ev(`Object.defineProperty(document,'hidden',{configurable:true,get:()=>true})`);await sleep(900);
 ok('nothing is read out once the page is hidden',!(await live()).includes('queued, then hidden'));
 await ev(`delete document.hidden`);
 // A queued line is not read out once read-out is turned off or another chat is opened.
 await sleep(2600);await ev(`_a11yLive().textContent=''`);
 await say('Alex','queued, then switched off');
 await ev(`saveScreenReaderPref(false)`);await sleep(900);
 ok('a line waiting to be read out is dropped when read-out is turned off',!(await live()).includes('queued, then switched off')&&await ev(`!_a11yAnnounce.timer&&!_a11ySayTimer`));
 await ev(`saveScreenReaderPref(true)`);await sleep(2600);
 await say('Alex','queued, then another chat');
 await ev(`setActive('preview','#lounge')`);await sleep(900);
 ok('a line waiting to be read out is dropped when another chat is opened',!(await live()).includes('queued, then another chat'));
 await ev(`setActive('preview','#dev');_pendingLogs.clear();_processingLogs.clear()`);await sleep(2600);
 // A line the server marks as history (chathistory / bouncer playback, backlog) is never read out.
 const ircLine=(text,extra)=>ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'#dev',from:'river',text:${JSON.stringify(text)},ts:Math.floor(Date.now()/1000),msg_id:${Math.floor(Math.random()*1e8)}${extra}});0`);
 await ircLine('played back from history',',history:true');await sleep(1200);
 ok('a line the server marks as history is shown but not read out',await ev(`getBuf('preview','#dev').some(m=>m.text==='played back from history')`)&&!(await live()).includes('played back from history'));
 await sleep(2600);
 await ircLine('a live line from the server','');await sleep(1200);
 ok('the same line without the mark is read out (through the real message path)',(await live()).includes('river: a live line from the server'),await live());
 // Off stays off when Appearance saves an unrelated change, and when the synced copy comes back.
 await ev(`saveScreenReaderPref(false)`);
 await ev(`showAppearanceModal()`);await sleep(300);
 await ev(`frames_.length=0;{const s=document.getElementById('a-chat-size');s.value=String(+s.value+1);s.dispatchEvent(new Event('input',{bubbles:true}));}`);await sleep(100);
 await click('#a-bar-upload-d');
 const saves=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>JSON.parse(f.settings).srAnnounce)`);
 ok('changing a font size or a chat bar button in Appearance keeps read-out off',saves.length>=2&&saves.every(v=>v===false)&&await ev(`loadAppearance().srAnnounce===false`),saves);
 await ev(`closeAppearanceModal()`);await sleep(150);
 const synced=await ev(`frames_.filter(f=>f.type==='save_appearance').at(-1).settings`);
 await ev(`localStorage.removeItem('cryptirc_appear');invalidateAppearCache();handleEvent({type:'appearance',settings:${JSON.stringify(synced)}})`);
 ok('…and after the synced settings come back',await ev(`loadAppearance().srAnnounce===false&&!a11yAnnouncementsOn()`));
 await ev(`saveScreenReaderPref(true)`);
 // Pasting several lines opens the paste prompt; an Enter right after it uploads and sends nothing.
 await ev(`window._pasteFetches=[];window._realFetch=window._realFetch||fetch;window.fetch=(u,o)=>{_pasteFetches.push(String(u));return Promise.reject(new Error('blocked'));};
  _chatAllowsPublicContent=()=>true;frames_.length=0;setActive('preview','#dev');{const i=document.getElementById('msg-input');i.value='before ';i.focus();}`);
 await key('Shift');
 await ev(`{const dt=new DataTransfer();dt.setData('text/plain',['line one','line two','line three','line four','line five'].join(String.fromCharCode(10)));
  document.getElementById('msg-input').dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));}`);
 await sleep(300);
 const prompt=await ev(`({shown:document.getElementById('smart-paste-dialog').classList.contains('show'),focus:document.activeElement.id||document.activeElement.className})`);
 ok('the paste prompt opens with focus on itself, not on “Share as link”',prompt.shown&&prompt.focus==='smart-paste-dialog',prompt);
 await key('Enter');await sleep(400);
 ok('Enter right after the paste prompt opens uploads nothing and sends nothing',await ev(`!_pasteFetches.some(u=>u.includes('/paste'))&&!frames_.some(f=>JSON.stringify(f).includes('line one'))&&document.getElementById('smart-paste-dialog').classList.contains('show')&&document.getElementById('msg-input').value==='before '`),await ev(`({f:_pasteFetches,v:document.getElementById('msg-input').value})`));
 await key('Escape');await sleep(250);
 ok('Escape closes the paste prompt without pasting or uploading',await ev(`!document.getElementById('smart-paste-dialog').classList.contains('show')&&!_pasteFetches.length&&document.getElementById('msg-input').value==='before '`));
 await ev(`window.fetch=_realFetch`);
}

// ── 7. Focus outline only for the keyboard ──
await load();
{
 const ring=sel=>ev(`(()=>{const e=document.querySelector(${JSON.stringify(sel)});const s=getComputedStyle(e);return {style:s.outlineStyle,width:s.outlineWidth,color:s.outlineColor,kbd:document.documentElement.hasAttribute('data-kbd'),focused:document.activeElement===e};})()`);
 await click('#settings-gear-btn');await click('#settings-gear-btn');
 const mouse=await ring('#settings-gear-btn');
 ok('a mouse click shows no focus outline',!mouse.kbd&&(mouse.style==='none'||mouse.width==='0px'),mouse);
 await click('#search-input').catch(()=>{});
 await ev(`toggleSearchPanel()`);await sleep(150);
 await click('#search-input');
 const field=await ring('#search-input');
 ok('a text field clicked with the mouse shows no new outline',!field.kbd&&field.style!=='solid'||field.width!=='2px',field);
 await ev(`closeSearchPanel()`);await sleep(100);
 await ev(`document.getElementById('favs-bar').focus()`);
 await key('Tab',8);
 const kb=await ev(`(()=>{const e=document.activeElement;const s=getComputedStyle(e);return {style:s.outlineStyle,width:s.outlineWidth,color:s.outlineColor,ring:getComputedStyle(document.documentElement).getPropertyValue('--focus-ring').trim(),kbd:document.documentElement.hasAttribute('data-kbd'),el:e.id||e.className};})()`);
 ok('Tab shows a 2px outline on the focused control',kb.kbd&&kb.style==='solid'&&kb.width==='2px',kb);
 for(const sel of ['#settings-gear-btn','#topic-menu-btn','#e2e-lock','#search-btn','#msg-input']){
  await ev(`(()=>{const e=document.querySelector(${JSON.stringify(sel)});e.style.display=e.style.display==='none'?'':e.style.display;e.focus();})()`);
  await key('Shift');
  const r=await ev(`(()=>{const e=document.querySelector(${JSON.stringify(sel)});const box=e.id==='msg-input'?document.getElementById('input-inner'):e;const s=getComputedStyle(box);return {style:s.outlineStyle,width:s.outlineWidth,focus:document.activeElement===e};})()`);
  ok('keyboard focus outline on '+sel,r.focus&&r.style==='solid'&&r.width==='2px',r);
 }
 await click('#chan-title');
 ok('a click ends keyboard mode and hides the outline again',await ev(`!document.documentElement.hasAttribute('data-kbd')`));
 // Tab that completes a nick is typing, not moving around: no keyboard mode, no outline.
 const boxRing=()=>ev(`(()=>{const i=document.getElementById('msg-input');const s=getComputedStyle(document.getElementById('input-inner'));return {value:i.value,active:document.activeElement.id,kbd:document.documentElement.hasAttribute('data-kbd'),style:s.outlineStyle,width:s.outlineWidth};})()`);
 await ev(`setActive('preview','#dev');networks[0].channels[0].names.push('nix');document.getElementById('msg-input').value='';`);
 await click('#msg-input');
 await key('n');await key('i');await key('Tab');await sleep(120);
 const done1=await boxRing();
 ok('Tab completing a nick does not turn on the focus outline',done1.value==='nipsey: '&&done1.active==='msg-input'&&!done1.kbd&&done1.style==='none',done1);
 await key('Tab');await sleep(120);
 const done2=await boxRing();
 ok('Tab cycling to another nick keeps focus in the box without an outline',done2.value==='nix: '&&done2.active==='msg-input'&&!done2.kbd&&done2.style==='none',done2);
 await click('#chan-title');
 // @nick suggestion list: Tab picks the highlighted nick, focus stays, no outline.
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await click('#msg-input');
 await send('Input.insertText',{text:'@M'});await sleep(150);
 const nacOpen=await ev(`(document.getElementById('nick-autocomplete')?.style.display||'none')!=='none'`);
 await key('Tab');await sleep(120);
 const done3=await boxRing();
 ok('Tab picking from the @nick list does not turn on the focus outline',nacOpen&&/Maya/.test(done3.value)&&done3.active==='msg-input'&&!done3.kbd&&done3.style==='none',{nacOpen,...done3});
 // Tab with nothing to complete leaves the box: keyboard mode, and the next control has its outline.
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await click('#msg-input');
 await key('Tab');await sleep(120);
 const left=await ring('#send-btn');
 ok('Tab that leaves the message box turns on keyboard mode with an outline on Send',left.focused&&left.kbd&&left.style==='solid'&&left.width==='2px',left);
 await key('Tab',8);
 await key('r');await key('i');await key('Tab');await sleep(120);
 const kept=await boxRing();
 ok('Tab completion keeps the outline when the box was reached by keyboard',kept.value==='river: '&&kept.active==='msg-input'&&kept.kbd&&kept.style==='solid'&&kept.width==='2px',kept);
 // Dispatch in one task so the pointer and next key both arrive before the Tab timer.
 const completingTab=`const i=document.getElementById('msg-input');i.value='ri';i.focus();i.setSelectionRange(2,2);
  i.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true,cancelable:true}));`;
 await click('#chan-title');
 await ev(`{${completingTab}
  // (Pressed elsewhere: a press on Send keeps focus in the message box on purpose.)
  document.getElementById('chan-title').dispatchEvent(new PointerEvent('pointerdown',{bubbles:true}));
  const next=document.getElementById('send-btn');next.focus();
  next.dispatchEvent(new KeyboardEvent('keydown',{key:'Shift',bubbles:true}));}`);
 await sleep(60);
 const afterClick=await boxRing();
 ok('a pointer press cancels the Tab outline even if another key follows',afterClick.value==='river: '&&afterClick.active==='send-btn'&&!afterClick.kbd,afterClick);
 // A later key can move focus on its own, including before the Tab timer runs.
 await click('#chan-title');
 await ev(`{${completingTab}
  i.addEventListener('keydown',()=>document.getElementById('send-btn').focus(),{once:true});
  i.dispatchEvent(new KeyboardEvent('keydown',{key:'Shift',bubbles:true}));}`);
 await sleep(60);
 const afterKey=await boxRing();
 ok('focus moved by a later key does not count as leaving the message box with Tab',afterKey.value==='river: '&&afterKey.active==='send-btn'&&!afterKey.kbd,afterKey);
 ok('the focus outline colour is set for the theme',/^#[0-9a-f]{6}$/i.test(await ev(`getComputedStyle(document.documentElement).getPropertyValue('--focus-ring').trim()`)));
}

// ── 8. Phones: a tap moves no focus (the on-screen keyboard stays as it was) ──
await load(390,844,true);
{
 // (What the browser itself focuses on a tap is its own business; the app moves nothing.)
 await ev(`document.getElementById('msg-input').focus()`);
 await tap('#topic-menu-btn');await sleep(200);
 ok('phone: a menu opened by a tap does not take focus',await ev(`document.getElementById('topic-menu').classList.contains('open')&&!document.getElementById('topic-menu').contains(document.activeElement)`),await ev(`document.activeElement.id||document.activeElement.tagName`));
 await ev(`closeTopicMenu()`);await sleep(100);
 await ev(`document.getElementById('msg-input').focus()`);
 const before=await ev(`(document.getElementById('msg-input').focus(),document.activeElement.id)`);
 await tap('#e2e-lock');await sleep(400);
 const opened=await ev(`({shown:document.getElementById('encrypt-overlay').classList.contains('show'),inside:document.querySelector('#encrypt-overlay .encrypt-box').contains(document.activeElement),now:document.activeElement.id||document.activeElement.tagName})`);
 ok('phone: a window opened by a tap does not take focus',opened.shown&&!opened.inside,opened);
 const atClose=await ev(`document.activeElement.id||document.activeElement.tagName`);
 await ev(`closeEncryptPanel()`);await sleep(250);
 ok('phone: focus is not moved when the window closes',await ev(`(document.activeElement.id||document.activeElement.tagName)===${JSON.stringify(atClose)}`),{before,atClose});
 ok('phone: spans that act as buttons get no Tab stop on a touch-only device',await ev(`!document.getElementById('search-btn').hasAttribute('tabindex')&&!document.getElementById('e2e-lock').hasAttribute('tabindex')`));
 ok('phone: no outline after a tap',await ev(`!document.documentElement.hasAttribute('data-kbd')`));
 ok('phone: buttons still have names and roles',(await unnamed()).length===0,await unnamed());
 // A hardware keyboard on a touch screen: Ctrl+K gives the colours their focus stops.
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await key('k',2);await sleep(200);
 await key('ArrowDown');
 ok('phone with a keyboard: the Ctrl+K colours are focus stops and the arrows reach them',await ev(`document.activeElement.matches('#mirc-color-picker .mirc-grid > div')&&[...document.querySelectorAll('#mirc-color-picker .mirc-grid > div')].filter(x=>x.tabIndex===0).length===2`),await ev(`document.activeElement.outerHTML.slice(0,100)`));
 await key('Escape');await sleep(150);
 ok('phone with a keyboard: Escape closes the picker back to the message box',await ev(`!document.getElementById('mirc-color-picker')&&document.activeElement.id==='msg-input'`));
}
}

if(!ONLY||ONLY==='9'){
// ── 9. Third review: the paste prompt holds the composer, Alt+arrows and the fading GIF tray,
// the phone user list and Back, popped-out windows, session end, Reset to Defaults, the
// Ctrl+K picker's focus, chat-name capitals, the emoji search's first focus ──
await load();
{
 // The draft behind the paste prompt is not sent: Enter, the send button, a phone keyboard's Send.
 await ev(`window._handled=[];handleInput=async raw=>{_handled.push(raw);return 'sent';};
  window._pasteFetches=[];window._realFetch=window._realFetch||fetch;window.fetch=(u,o)=>{_pasteFetches.push(String(u));return Promise.reject(new Error('blocked'));};
  _chatAllowsPublicContent=()=>true;{const i=document.getElementById('msg-input');i.value='my earlier draft';i.focus();}`);
 await key('Shift');
 await ev(`{const dt=new DataTransfer();dt.setData('text/plain',['one','two','three','four','five'].join(String.fromCharCode(10)));
  document.getElementById('msg-input').dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));
  document.getElementById('msg-input').focus();}`);
 await key('Enter');await sleep(80);
 ok('paste prompt open: Enter in the message box (before any focus moves) sends nothing',await ev(`document.getElementById('smart-paste-dialog').classList.contains('show')&&!_handled.length&&document.getElementById('msg-input').value==='my earlier draft'`),await ev(`({h:_handled,v:document.getElementById('msg-input').value})`));
 await ev(`document.getElementById('send-btn').dispatchEvent(new PointerEvent('pointerdown',{button:0,bubbles:true,cancelable:true}));document.getElementById('send-btn').click()`);await sleep(80);
 ok('paste prompt open: the send button sends nothing',await ev(`!_handled.length`),await ev('_handled'));
 await ev(`document.getElementById('msg-input').dispatchEvent(new InputEvent('beforeinput',{inputType:'insertLineBreak',bubbles:true,cancelable:true}))`);await sleep(80);
 ok('paste prompt open: a phone keyboard’s Send sends nothing',await ev(`!_handled.length&&!_pasteFetches.length`),await ev('_handled'));
 await ev(`smartPasteNo()`);await sleep(150);
 await key('Enter');await sleep(150);
 ok('once the prompt is answered, Enter sends again',await ev(`_handled.length===1&&_handled[0].includes('my earlier draft')`),await ev('_handled'));
 await ev(`window.fetch=_realFetch;document.getElementById('msg-input').value=''`);
 // Alt+Down just after Escape closed the GIF tray switches chats and keeps the draft.
 await ev(`setActive('preview','#dev');_gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;_lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;
  giphyFetchList=async()=>[{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];
  {const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'/gif cats'});await sleep(500);
 const trayWasOpen=await ev(`document.getElementById('giphy-picker').classList.contains('open')`);
 await key('Escape');
 await key('ArrowDown',1);await sleep(150);
 ok('Alt+↓ right after Escape closed the GIF tray opens the next chat and keeps the draft',trayWasOpen&&await ev(`active.target==='#lounge'&&document.getElementById('msg-input').value==='/gif cats'`),await ev(`({t:active.target,v:document.getElementById('msg-input').value})`));
 await ev(`setActive('preview','#dev');inputHistory.push('an old line');historyIdx=-1;{const i=document.getElementById('msg-input');i.value='typed';i.focus();}`);
 await key('ArrowUp',8);await key('ArrowDown',2);await key('ArrowUp',4);await sleep(80);
 ok('Shift/Ctrl/Meta+arrows never run the input history (the draft stays)',await ev(`document.getElementById('msg-input').value==='typed'`),await ev(`document.getElementById('msg-input').value`));
 await ev(`document.getElementById('msg-input').value=''`);
 // Reset to Defaults in Appearance keeps the Notifications switches.
 await ev(`{const c=loadAppearance();c.srAnnounce=false;c.soundPM=false;c.desktopNotif=false;saveAppearance(c);showAppearanceModal();}`);await sleep(250);
 await ev(`resetAppearance();closeAppearanceModal()`);await sleep(100);
 ok('Reset to Defaults keeps read-out, sound and pop-up switches off',await ev(`(()=>{const c=loadAppearance();return c.srAnnounce===false&&c.soundPM===false&&c.desktopNotif===false;})()`));
 await ev(`{const c=loadAppearance();c.srAnnounce=true;c.soundPM=true;c.desktopNotif=true;saveAppearance(c);}`);
 // Ctrl+K: picking a colour keeps focus in the picker until it closes; then the caret.
 await ev(`{const i=document.getElementById('msg-input');i.value='abc def';i.focus();i.setSelectionRange(3,3);}`);
 await key('k',2);await sleep(150);await key('ArrowDown');await key('Enter');await sleep(80);
 const afterPick=await ev(`({inPicker:!!document.activeElement.closest('#mirc-color-picker'),v:document.getElementById('msg-input').value})`);
 await key('Tab');await sleep(50);
 ok('choosing a Ctrl+K colour keeps focus in the open picker (Tab does not complete in the message box)',afterPick.inPicker&&afterPick.v==='abc^C00 def'&&await ev(`!!document.activeElement.closest('#mirc-color-picker')&&document.getElementById('msg-input').value==='abc^C00 def'`),afterPick);
 await key('Escape');await sleep(100);
 ok('…and closing it puts the caret back after the colour code',await ev(`document.activeElement.id==='msg-input'&&document.getElementById('msg-input').selectionStart===7`));
 await ev(`document.getElementById('msg-input').value=''`);
 // A chat whose name is written with other capitals is the same chat for read-out.
 await ev(`setActive('preview','Alice');_pendingLogs.clear();_processingLogs.clear();_a11yLive().textContent=''`);await sleep(2700);
 await ev(`addMessage('preview','alice',{ts:Math.floor(Date.now()/1000),from:'Alice',text:'hello in other capitals',kind:'privmsg',id:880001})`);await sleep(900);
 ok('a message is read out when the chat name differs only in capitals',(await ev(`_a11yLive().textContent`)).includes('Alice: hello in other capitals'),await ev(`_a11yLive().textContent`));
 // The emoji search takes focus once; where the keyboard went while emoji load is kept.
 await ev(`setActive('preview','#dev');window._realEmoji=window._realEmoji||loadEmojiData;loadEmojiData=async()=>{await new Promise(r=>setTimeout(r,900));return _realEmoji();};document.getElementById('msg-input').focus()`);
 await key('Shift');
 await ev(`toggleEmojiPicker({detail:0})`);await sleep(200);   // (opened by keyboard, as Enter on its button does)
 const first=await ev(`document.activeElement.classList.contains('rp-search')`);
 await key('Tab');await sleep(50);
 const moved=await ev(`document.activeElement.className`);
 await sleep(1200);
 ok('the emoji search is focused once and focus is not taken back after a slow load',first&&!/rp-search/.test(moved)&&await ev(`document.activeElement.className===${JSON.stringify(moved)}`),{first,moved,now:await ev('document.activeElement.className')});
 await key('Escape');await sleep(150);await ev(`loadEmojiData=_realEmoji`);
 // After the session ends, nothing queued is read out over the sign-in screen.
 await ev(`_a11yLive().textContent=''`);await sleep(2600);
 await ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:'Alex',text:'queued before sign-out',kind:'privmsg',id:880002})`);
 await ev(`handleEvent({type:'auth_failed'})`);await sleep(900);
 ok('a queued message is not read out after the session ends',!(await ev(`_a11yLive().textContent`)).includes('queued before sign-out')&&await ev(`!_a11yAnnounce.queue.length&&!_a11yAnnounce.timer`));
}
// The phone user list is on the Back stack (taking over the chat list's entry).
await load(390,844,true);
{
 const origin=await ev('performance.timeOrigin');
 const base=await ev('JSON.stringify(history.state)');
 await ev(`openSidebar()`);await sleep(350);
 await ev(`toggleNickPanel()`);await sleep(400);
 const opened=await ev(`({list:document.getElementById('nick-panel').classList.contains('open'),sidebar:document.getElementById('sidebar').classList.contains('open'),stack:_overlayStack.map(o=>o.name)})`);
 ok('phone: opening the user list from the chat list gives it the Back entry',opened.list&&!opened.sidebar&&opened.stack.join()==='nickPanel',opened);
 await ev(`history.back()`);await sleep(500);
 let stay=(await ev('performance.timeOrigin'))===origin;
 ok('phone: Back closes the user list and stays in the app',stay&&await ev(`!document.getElementById('nick-panel').classList.contains('open')&&!_overlayStack.length&&JSON.stringify(history.state)===${JSON.stringify(base)}`));
 if(stay){
  for(const [how,act] of [['✕','document.querySelector(".nick-panel-close").click()'],['backdrop','document.getElementById("sidebar-backdrop").click()']]){
   await ev(`toggleNickPanel()`);await sleep(300);
   await ev(act);await sleep(400);
   ok('phone: the user list’s '+how+' closes it and takes its Back entry off',await ev(`!document.getElementById('nick-panel').classList.contains('open')&&!_overlayStack.length&&JSON.stringify(history.state)===${JSON.stringify(base)}`)&&(await ev('performance.timeOrigin'))===origin);
  }
 }
}
// A popped-out window keeps its one chat: no chat switching with Alt+arrows.
await load(1440,900,false,'/cryptirc/?detached=1&conn=preview&target=%23dev');
{
 await ev(`setActive('preview','#dev');_renderSidebarNow();document.getElementById('msg-input').focus()`);await sleep(150);
 await key('ArrowDown',1);await sleep(200);
 ok('popped-out window: Alt+↓ does not switch the chat',await ev(`_detMode===true&&active.target==='#dev'`),await ev(`({det:_detMode,t:active.target})`));
}}

if(!ONLY||ONLY==='10'){
// ── 10. Fourth review: a GIF behind the paste prompt, settings saved by an older version,
// two quick Escapes, the phone drawers, Escape on :emoji: suggestions ──
await load();
{
 // A GIF is not sent behind the paste prompt: its results close when the prompt opens, and
 // its own send (Enter, a click on a result, a phone keyboard's Send) waits for the prompt.
 await ev(`window._gifSent=[];_sendChat=async(c,t,text)=>{_gifSent.push(text);};window._handled=[];handleInput=async raw=>{_handled.push(raw);return 'sent';};
  _gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;_lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;_chatAllowsPublicContent=()=>true;
  giphyFetchList=async()=>[{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];
  {const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'/gif cats'});await sleep(500);
 const gifShown=await ev(`document.getElementById('giphy-picker').classList.contains('open')`);
 await ev(`{const dt=new DataTransfer();dt.setData('text/plain',['one','two','three','four','five'].join(String.fromCharCode(10)));
  document.getElementById('msg-input').dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));document.getElementById('msg-input').focus();}`);
 await key('Enter');await sleep(150);
 ok('the paste prompt closes the GIF results; Enter then sends no GIF',gifShown&&await ev(`document.getElementById('smart-paste-dialog').classList.contains('show')&&!document.getElementById('giphy-picker').classList.contains('open')&&!_gifSent.length&&!_handled.length`),await ev(`({sent:_gifSent,h:_handled,open:document.getElementById('giphy-picker').classList.contains('open')})`));
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await send('Input.insertText',{text:'/gif dogs'});await sleep(500);
 const reopened=await ev(`document.getElementById('giphy-picker').classList.contains('open')`);
 await key('Enter');await sleep(100);
 await ev(`document.querySelector('#giphy-picker .giphy-cell')?.click()`).catch(()=>0);await sleep(100);
 await ev(`document.getElementById('msg-input').dispatchEvent(new InputEvent('beforeinput',{inputType:'insertLineBreak',bubbles:true,cancelable:true}))`);await sleep(100);
 ok('with the paste prompt open, a GIF result is not sent by Enter, a click or a phone’s Send',reopened&&await ev(`!_gifSent.length&&!_handled.length&&document.getElementById('smart-paste-dialog').classList.contains('show')`),await ev(`({sent:_gifSent,h:_handled})`));
 await ev(`smartPasteCancel();document.getElementById('msg-input').value=''`);await sleep(250);
 // Escape dismisses :emoji: suggestions: Enter then sends the text as typed.
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}window._handled=[];`);
 await send('Input.insertText',{text:'hi :smi'});await sleep(200);
 const acShown=await ev(`document.getElementById('emoji-autocomplete')?.style.display==='block'`);
 await key('Escape');await sleep(80);
 await key('Enter');await sleep(150);
 ok('Escape closes the :emoji: suggestions, and Enter then sends the text as typed',acShown&&await ev(`document.getElementById('emoji-autocomplete').style.display==='none'&&_handled.length===1&&_handled[0]==='hi :smi'`),await ev(`({h:_handled,v:document.getElementById('msg-input').value})`));
 await ev(`document.getElementById('msg-input').value=''`);
 // Settings saved by an older version (no read-out or emoji-button switch) keep the current values.
 await ev(`{const c=loadAppearance();c.srAnnounce=false;c.barEmojiD=false;c.soundPM=false;saveAppearance(c);}`);
 // (The server's copy of that save comes back first: it is confirmed.)
 await ev(`handleEvent({type:'appearance',settings:localStorage.getItem('cryptirc_appear')})`);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:15})})`);await sleep(100);
 ok('appearance synced from an older version keeps read-out, the emoji button and sounds as they were',await ev(`(()=>{const c=loadAppearance();return c.chatSize===15&&c.srAnnounce===false&&c.barEmojiD===false&&c.soundPM===false&&!a11yAnnouncementsOn();})()`),await ev(`localStorage.getItem('cryptirc_appear')`));
 await ev(`{const c=loadAppearance();c.srAnnounce=true;c.barEmojiD=true;c.soundPM=true;saveAppearance(c);}`);
}
// Two quick Escapes close one window each, through the stack, and never leave the app.
await load();
{
 const origin=await ev('performance.timeOrigin'), base=await ev('JSON.stringify(history.state)');
 await ev(`showSecurityPanel()`);await sleep(300);
 await keyTwice('Escape');await sleep(700);
 ok('two quick Escapes on one window close it and stay in the app',(await ev('performance.timeOrigin'))===origin&&await ev(`!_overlayStack.length&&!document.getElementById('security-overlay').classList.contains('show')&&JSON.stringify(history.state)===${JSON.stringify(base)}`));
 if((await ev('performance.timeOrigin'))===origin){
  await ev(`showSecurityPanel();showNotifModal()`);await sleep(400);
  await keyTwice('Escape');await sleep(700);
  ok('two quick Escapes on two windows close both and stay in the app',(await ev('performance.timeOrigin'))===origin&&await ev(`!_overlayStack.length&&!document.getElementById('notif-modal').classList.contains('open')&&!document.getElementById('security-overlay').classList.contains('show')&&JSON.stringify(history.state)===${JSON.stringify(base)}`));
 }
}
// Phone drawers: closed ones are out of the keyboard's reach; opened by keyboard, focus goes in
// and comes back on close; a tap moves no focus.
await load(390,844,true);
{
 const origin=await ev('performance.timeOrigin');
 ok('phone: closed drawers are inert (no Tab stop or screen-reader text off the screen)',await ev(`document.getElementById('sidebar').inert===true&&document.getElementById('nick-panel').inert===true`));
 await ev(`document.getElementById('hamburger').focus()`);
 let inside=false;
 for(let i=0;i<8;i++){ await key('Tab'); if(await ev(`!!document.activeElement.closest('#sidebar,#nick-panel')`)) inside=true; }
 ok('phone: Tab never lands in a closed drawer',!inside);
 for(const [label,btn,drawer] of [['chat list','hamburger','sidebar'],['user list','nick-toggle','nick-panel']]){
  await ev(`document.getElementById(${JSON.stringify(btn)}).focus()`);
  await key('Enter');await sleep(350);
  const st=await ev(`({open:document.getElementById(${JSON.stringify(drawer)}).classList.contains('open'),inert:document.getElementById(${JSON.stringify(drawer)}).inert,inside:document.getElementById(${JSON.stringify(drawer)}).contains(document.activeElement)})`);
  ok('phone: the '+label+' opened from the keyboard takes focus',st.open&&!st.inert&&st.inside,st);
  let stays=true;for(let i=0;i<6;i++){ await key('Tab'); if(!await ev(`document.getElementById(${JSON.stringify(drawer)}).contains(document.activeElement)`)) stays=false; }
  ok('phone: Tab stays in the open '+label,stays);
  await key('Escape');await sleep(500);
  ok('phone: Escape closes the '+label+' and focus goes back to its button',(await ev('performance.timeOrigin'))===origin&&await ev(`!document.getElementById(${JSON.stringify(drawer)}).classList.contains('open')&&document.activeElement.id===${JSON.stringify(btn)}&&!_overlayStack.length`),await ev(`document.activeElement.id||document.activeElement.className`));
 }
 await ev(`document.getElementById('msg-input').focus()`);
 await tap('#hamburger');await sleep(400);
 ok('phone: a tap opens the chat list without moving focus into it',await ev(`document.getElementById('sidebar').classList.contains('open')&&!document.getElementById('sidebar').contains(document.activeElement)`));
 await ev(`closeSidebar()`);await sleep(300);
}
}
if(!ONLY||ONLY==='11'){
// ── 11. Fifth review: /clear behind the paste prompt, read-out turned off while offline, the
// phone user list from a hardware keyboard, bouncer playback ──
await load();
{
 // Enter on a picked /clear behind the paste prompt runs nothing, deletes nothing.
 await ev(`window._handled=[];handleInput=async raw=>{_handled.push(raw);return 'sent';};frames_.length=0;_chatAllowsPublicContent=()=>true;
  window._rows=getBuf('preview','#dev').length;{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'/clear'});await sleep(300);
 const slashShown=await ev(`document.getElementById('slash-autocomplete')?.style.display==='block'`);
 await ev(`{const dt=new DataTransfer();dt.setData('text/plain',['one','two','three','four','five'].join(String.fromCharCode(10)));
  document.getElementById('msg-input').dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));document.getElementById('msg-input').focus();}`);
 await key('Enter');await sleep(300);
 await ev(`document.getElementById('msg-input').dispatchEvent(new InputEvent('beforeinput',{inputType:'insertLineBreak',bubbles:true,cancelable:true}))`);await sleep(300);
 ok('paste prompt open: Enter on a picked /clear runs nothing and deletes nothing',slashShown&&await ev(`!_handled.length&&!frames_.some(f=>f.type==='clear_target_logs')&&getBuf('preview','#dev').length===_rows&&document.getElementById('msg-input').value==='/clear'&&document.getElementById('smart-paste-dialog').classList.contains('show')`),await ev(`({h:_handled,v:document.getElementById('msg-input').value,f:frames_.map(f=>f.type)})`));
 await ev(`{const i=document.getElementById('msg-input');i.focus();if(i.value!=='/clear'){i.value='/clear';i.dispatchEvent(new Event('input',{bubbles:true}));}}`);await sleep(300);
 await key('Tab');await sleep(150);
 ok('…and Tab completes nothing behind it: it goes into the prompt',await ev(`document.getElementById('msg-input').value==='/clear'&&document.getElementById('smart-paste-dialog').contains(document.activeElement)`),await ev(`({v:document.getElementById('msg-input').value,a:document.activeElement.id||document.activeElement.className})`));
 await ev(`smartPasteCancel();document.getElementById('msg-input').value=''`);await sleep(250);
 // Read-out turned off while the connection is down: kept, sent again on reconnect, and an
 // older copy from the server does not turn it back on; the open window follows synced changes.
 await ev(`ws={readyState:3,send(){}};localStorage.removeItem('cryptirc_appear_pending')`);
 await ev(`showNotifModal()`);await sleep(300);
 await click('#a-sr-announce');await click('#a-sound-pm');
 ok('offline: read-out and the PM sound are off here and wait to be sent',await ev(`loadAppearance().srAnnounce===false&&loadAppearance().soundPM===false&&!!localStorage.getItem('cryptirc_appear_pending')`));
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(200);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({...APPEAR_DEFAULTS,srAnnounce:true,soundPM:true,_ts:1})})`);await sleep(100);
 ok('reconnect: the server’s older copy is answered with the waiting change',await ev(`frames_.some(f=>f.type==='load_appearance')&&frames_.some(f=>f.type==='save_appearance'&&JSON.parse(f.settings).srAnnounce===false&&JSON.parse(f.settings).soundPM===false)`),await ev(`frames_.map(f=>f.type)`));
 ok('an older copy from the server does not turn read-out or the sound back on',await ev(`loadAppearance().srAnnounce===false&&loadAppearance().soundPM===false&&!a11yAnnouncementsOn()&&document.getElementById('a-sr-announce').getAttribute('aria-checked')==='false'`));
 await ev(`handleEvent({type:'appearance',settings:localStorage.getItem('cryptirc_appear')})`);
 ok('the server’s copy of the change confirms it',await ev(`!localStorage.getItem('cryptirc_appear_pending')`));
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({...loadAppearance(),srAnnounce:true,soundPM:true,_ts:Date.now()+1000})})`);await sleep(100);
 ok('a newer change from another device is taken, and the open window shows it',await ev(`loadAppearance().srAnnounce===true&&document.getElementById('a-sr-announce').getAttribute('aria-checked')==='true'&&document.getElementById('a-sound-pm').classList.contains('on')`));
 // With no copy on the server yet (no answer to the load), the waiting change still goes out.
 await ev(`ws={readyState:3,send(){}}`);await click('#a-sr-announce');
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(3400);
 ok('…and with no copy on the server it goes out after a moment',await ev(`frames_.some(f=>f.type==='save_appearance'&&JSON.parse(f.settings).srAnnounce===false)`),await ev(`frames_.map(f=>f.type)`));
 await ev(`localStorage.removeItem('cryptirc_appear_pending');saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear_pending')`);
 await ev(`closeNotifModal()`);
 // A history-marked private line (bouncer playback) is shown but not read out. (This connection's
 // settings answer first: read-out "on" counts only once it has come — part 35.)
 await ev(`handleEvent({type:'appearance',settings:''})`);
 await ev(`setActive('preview','alice');_pendingLogs.clear();_processingLogs.clear();_a11yLive().textContent=''`);await sleep(2700);
 const a11yOn=await ev(`a11yAnnouncementsOn()`);
 await ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'alice',from:'alice',text:'played back privately',ts:Math.floor(Date.now()/1000),msg_id:991001,history:true});0`);await sleep(1200);
 ok('a private line marked as playback is shown but not read out',a11yOn&&await ev(`getBuf('preview','alice').some(m=>m.text==='played back privately')`)&&!(await ev(`_a11yLive().textContent`)).includes('played back privately'));
 await ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'alice',from:'alice',text:'new privately',ts:Math.floor(Date.now()/1000),msg_id:991002});0`);await sleep(1200);
 ok('…while a new one is',(await ev(`_a11yLive().textContent`)).includes('new privately'),await ev(`_a11yLive().textContent`));
}
// The phone user list from a hardware keyboard on a touch screen: its people get the Tab stop.
await load(390,844,true);
{
 await ev(`document.getElementById('nick-toggle').focus()`);
 await key('Enter');await sleep(400);
 const at=await ev(`({nick:document.activeElement.classList.contains('nick-entry'),inList:document.getElementById('nick-panel').contains(document.activeElement),stops:document.querySelectorAll('#nick-list .nick-entry[tabindex="0"]').length,first:document.activeElement.dataset?.nick||document.activeElement.className})`);
 ok('touch screen + keyboard: the user list opened by keyboard puts focus on a person, its one Tab stop',at.nick&&at.inList&&at.stops===1,at);
 await key('ArrowDown');
 ok('…the arrows move between people',await ev(`document.activeElement.classList.contains('nick-entry')&&document.activeElement.dataset.nick!==${JSON.stringify(at.first)}`));
 await key('Enter');await sleep(200);
 ok('…and Enter opens that person’s menu',await ev(`!!nickCtx&&nickCtx.contains(document.activeElement)`));
 await key('Escape');await sleep(150);
 await key('Escape');await sleep(400);
 ok('…Escape closes the menu, then the list, back to its button',await ev(`!nickCtx&&!document.getElementById('nick-panel').classList.contains('open')&&document.activeElement.id==='nick-toggle'`),await ev(`document.activeElement.id||document.activeElement.className`));
}
}

if(!ONLY||ONLY==='12'){
// ── 12. Sixth review: each switch synced as its own change; Settings › Text Color and the
// menus on the Back stack ──
await load();
{
 // The phone: read-out (and the PM sound, and the emoji button) turned off while offline.
 await ev(`localStorage.removeItem('cryptirc_appear_pending');{const c=loadAppearance();c.srAnnounce=true;c.soundPM=true;c.barEmojiD=true;saveAppearance(c);}
  handleEvent({type:'appearance',settings:localStorage.getItem('cryptirc_appear')});localStorage.removeItem('cryptirc_appear_pending');
  window._before=JSON.parse(localStorage.getItem('cryptirc_appear'));ws={readyState:3,send(){}};`);
 await sleep(30);
 await ev(`showNotifModal()`);await sleep(300);
 await click('#a-sr-announce');await click('#a-sound-pm');
 await ev(`{const c=loadAppearance();c.barEmojiD=false;saveAppearance(c);}`);
 // The computer (switches still on, as it last saw them) changes the font size later on.
 const computer=`JSON.stringify({..._before,chatSize:19,_ts:Date.now()+60000})`;
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:${computer}})`);await sleep(150);
 ok('another device’s later font change is taken here',await ev(`loadAppearance().chatSize===19`),await ev(`loadAppearance().chatSize`));
 ok('…but does not undo read-out, the PM sound or the emoji button turned off here',await ev(`{const c=loadAppearance();c.srAnnounce===false&&c.soundPM===false&&c.barEmojiD===false}`)&&await ev(`!a11yAnnouncementsOn()&&document.getElementById('a-sr-announce').getAttribute('aria-checked')==='false'&&!document.getElementById('a-sound-pm').classList.contains('on')`),await ev(`JSON.stringify(loadAppearance()._ks)`));
 ok('…the switches are sent again, with the font change and their own stamps',await ev(`frames_.some(f=>{if(f.type!=='save_appearance')return false;const s=JSON.parse(f.settings);return s.chatSize===19&&s.srAnnounce===false&&s.soundPM===false&&s.barEmojiD===false&&s._ks.srAnnounce>(_before._ks?.srAnnounce||0);})`),await ev(`frames_.map(f=>f.type)`));
 ok('…and they still wait for the server',await ev(`!!JSON.parse(localStorage.getItem('cryptirc_appear_pending')||'null')?.keys?.srAnnounce`));
 // The next private line is not read out.
 await ev(`closeNotifModal();setActive('preview','alice');_pendingLogs.clear();_processingLogs.clear();_a11yLive().textContent=''`);await sleep(2700);
 await ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'alice',from:'alice',text:'a private line after reconnecting',ts:Math.floor(Date.now()/1000),msg_id:992001});0`);await sleep(1200);
 ok('…so a private line after reconnecting is not read out',!(await ev(`_a11yLive().textContent`)).includes('a private line after reconnecting'));
 // The server's copy with the switches (their stamps) ends the wait.
 await ev(`handleEvent({type:'appearance',settings:frames_.filter(f=>f.type==='save_appearance').at(-1)?.settings||localStorage.getItem('cryptirc_appear')})`);
 ok('the server’s copy of the switches ends the wait',await ev(`!localStorage.getItem('cryptirc_appear_pending')&&loadAppearance().srAnnounce===false`));
 // Another device later turns read-out on again itself: that change is taken.
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({...loadAppearance(),srAnnounce:true,_ks:{...loadAppearance()._ks,srAnnounce:Date.now()+90000}})})`);
 ok('another device’s later change of the switch itself is taken',await ev(`loadAppearance().srAnnounce===true&&a11yAnnouncementsOn()`));
 // The other way round: the font changed here while offline does not undo another device's
 // later change of a switch.
 await ev(`ws={readyState:3,send(){}};{const c=loadAppearance();c.chatSize=11;saveAppearance(c);}window._here=JSON.parse(localStorage.getItem('cryptirc_appear'));`);
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({..._here,chatSize:19,_ts:_here._ts-1000,srAnnounce:false,_ks:{..._here._ks,srAnnounce:Date.now()+120000}})})`);await sleep(150);
 ok('a font change here is kept, another device’s later switch change is taken, and both go out',await ev(`loadAppearance().chatSize===11&&loadAppearance().srAnnounce===false&&frames_.some(f=>f.type==='save_appearance'&&JSON.parse(f.settings).chatSize===11&&JSON.parse(f.settings).srAnnounce===false)`),await ev(`({c:loadAppearance().chatSize,s:loadAppearance().srAnnounce,f:frames_.map(f=>f.type)})`));
 await ev(`localStorage.removeItem('cryptirc_appear_pending');saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear_pending')`);
}
await load();
{
 // Settings › Text Color: the menu and the window each have their Back entry.
 await ev(`history.pushState({testBase:1},'')`);
 await ev(`document.getElementById('settings-gear-btn').focus()`);
 await key('Enter');await sleep(250);
 ok('the settings menu is on the Back stack',await ev(`_overlayStack.some(o=>o.name==='popup-settings-menu')`),await ev(`_overlayStack.map(o=>o.name)`));
 await ev(`history.back()`);await sleep(350);
 ok('…and Back closes it, not the app',await ev(`!document.getElementById('settings-menu').classList.contains('open')&&!!document.getElementById('app')&&!_overlayStack.length`));
 await ev(`document.getElementById('settings-gear-btn').focus()`);await key('Enter');await sleep(250);
 await ev(`document.querySelector('#settings-menu [data-cryptirc-click="settingsMessageColors"]').focus()`);
 await key('Enter');await sleep(350);
 const tc=await ev(`({shown:!!document.getElementById('msgcolor-pop'),stack:_overlayStack.map(o=>o.name),focus:document.getElementById('msgcolor-pop')?.contains(document.activeElement),role:document.getElementById('msgcolor-pop')?.getAttribute('role'),modal:document.getElementById('msgcolor-pop')?.getAttribute('aria-modal'),label:document.getElementById('msgcolor-pop')?.getAttribute('aria-label'),menu:document.getElementById('settings-menu').classList.contains('open')})`);
 ok('Settings › Text Color: the colour window takes over the menu’s Back entry, as a dialog with focus in it',tc.shown&&!tc.menu&&tc.stack.join()==='msgColor'&&tc.focus&&tc.role==='dialog'&&tc.modal==='true'&&!!tc.label,tc);
 await key('Tab');
 ok('…Tab stays inside it',await ev(`!!document.getElementById('msgcolor-pop')?.contains(document.activeElement)`));
 await ev(`history.back()`);await sleep(400);
 ok('…Back closes it and stays in the app',await ev(`!document.getElementById('msgcolor-pop')&&!_overlayStack.length&&history.state?.testBase===1`),await ev(`({pop:!!document.getElementById('msgcolor-pop'),st:history.state,stack:_overlayStack.map(o=>o.name)})`));
 ok('…with focus back on the Settings button',await ev(`document.activeElement.id==='settings-gear-btn'`),await ev(`document.activeElement.id||document.activeElement.className`));
 // From the message bar's colour button, Escape closes it with focus back on the button.
 await ev(`{const b=document.getElementById('msgcolor-btn');b.style.setProperty('display','inline-flex','important');b.focus();}`);
 await key('Enter');await sleep(350);
 ok('the message bar’s colour button opens the same window, on the Back stack',await ev(`!!document.getElementById('msgcolor-pop')&&_overlayStack.at(-1)?.name==='msgColor'&&document.getElementById('msgcolor-btn').getAttribute('aria-expanded')==='true'`));
 await key('Escape');await sleep(300);
 ok('…Escape closes it, focus back on the button',await ev(`!document.getElementById('msgcolor-pop')&&!_overlayStack.length&&document.activeElement.id==='msgcolor-btn'&&document.getElementById('msgcolor-btn').getAttribute('aria-expanded')==='false'`),await ev(`document.activeElement.id||document.activeElement.className`));
 // The chat menus: Back closes the menu; a window opened from one takes over its entry.
 await ev(`setActive('preview','#dev')`);await sleep(200);
 await ev(`showTopicMenu({stopPropagation(){}})`);await sleep(200);
 ok('the chat menu is on the Back stack',await ev(`_overlayStack.length===1&&_overlayStack[0].popup===true`));
 await ev(`history.back()`);await sleep(350);
 ok('…and Back closes it',await ev(`!document.getElementById('topic-menu').classList.contains('open')&&!_overlayStack.length&&history.state?.testBase===1`));
 await ev(`showTopicMenu({stopPropagation(){}})`);await sleep(200);
 await ev(`[...document.querySelectorAll('#topic-menu .topic-menu-item')].find(b=>/Channel settings/.test(b.textContent))?.click()`);await sleep(400);
 ok('…Channel settings from it replaces it on the Back stack',await ev(`_overlayStack.map(o=>o.name).join()==='chanModes'`),await ev(`_overlayStack.map(o=>o.name)`));
 await ev(`history.back()`);await sleep(400);
 ok('…and Back closes that, still in the app',await ev(`!_overlayStack.length&&history.state?.testBase===1`),await ev(`({st:history.state,stack:_overlayStack.map(o=>o.name)})`));
}
}

if(!ONLY||ONLY==='13'){
// ── 13. Seventh review: an older switch value after its change was confirmed, Down Arrow and
// the draft, Text Color's colours on a touch screen with a keyboard, the history banner, the
// Ignore List after a tap ──
await load();
{
 // Read-out turned off here and confirmed by the server; then a copy written before that
 // change (an older stamp for the switch, a newer font) arrives.
 await ev(`localStorage.removeItem('cryptirc_appear_pending');ws={readyState:1,send(){}};
  {const c=loadAppearance();c.srAnnounce=false;saveAppearance(c);}
  handleEvent({type:'appearance',settings:localStorage.getItem('cryptirc_appear')});
  window._off=JSON.parse(localStorage.getItem('cryptirc_appear'));`);
 ok('read-out off is confirmed',await ev(`!localStorage.getItem('cryptirc_appear_pending')&&loadAppearance().srAnnounce===false`));
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({..._off,chatSize:18,_ts:Date.now()+5000,srAnnounce:true,_ks:{..._off._ks,srAnnounce:_off._ks.srAnnounce-1000}})})`);
 ok('a copy with an older read-out value does not turn it back on (its newer font is taken)',await ev(`loadAppearance().srAnnounce===false&&loadAppearance().chatSize===18&&!a11yAnnouncementsOn()`),await ev(`({s:loadAppearance().srAnnounce,c:loadAppearance().chatSize})`));
 await ev(`localStorage.removeItem('cryptirc_appear_pending');saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear_pending')`);
 // Down Arrow and the draft.
 await ev(`setActive('preview','#dev');inputHistory.push('a sent line','the newest sent line');historyIdx=-1;_histDraft=null;{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'my unsent draft'});
 await ev(`document.getElementById('msg-input').setSelectionRange(3,3)`);
 await key('ArrowDown');
 ok('Down outside the sent lines leaves the draft alone',await ev(`document.getElementById('msg-input').value==='my unsent draft'`),await ev(`document.getElementById('msg-input').value`));
 await ev(`document.getElementById('msg-input').setSelectionRange(3,3)`);
 await key('ArrowUp');
 const up=await ev(`document.getElementById('msg-input').value`);
 await key('ArrowUp');
 const up2=await ev(`document.getElementById('msg-input').value`);
 await key('ArrowDown');await key('ArrowDown');
 const back=await ev(`({v:document.getElementById('msg-input').value,s:document.getElementById('msg-input').selectionStart,e:document.getElementById('msg-input').selectionEnd})`);
 ok('Up shows the sent lines; Down past the newest brings back the draft and its cursor',up==='the newest sent line'&&up2==='a sent line'&&back.v==='my unsent draft'&&back.s===3&&back.e===3,{up,up2,back});
 await key('ArrowDown');
 ok('…and another Down leaves it alone',await ev(`document.getElementById('msg-input').value==='my unsent draft'`));
 await ev(`document.getElementById('msg-input').value='';historyIdx=-1;_histDraft=null`);
 // The history banner: a real button; going to the present is the user's own move.
 await ev(`_historyView={bk:bk('preview','#dev'),conn_id:'preview',target:'#dev'};renderChat();window._g0=_chatGestureAt`);await sleep(100);
 const hb=await ev(`(()=>{const b=document.querySelector('#chat-area .history-view-banner');return {tag:b?.tagName,tab:b?.tabIndex,name:b?.getAttribute('aria-label')||b?.textContent};})()`);
 ok('the history banner is a button reachable with Tab',hb.tag==='BUTTON'&&hb.tab===0&&/present/i.test(hb.name),hb);
 await ev(`document.querySelector('#chat-area .history-view-banner')?.focus()`);
 await key('Enter');await sleep(300);
 ok('…Enter goes to the present and counts as the user’s own move (a waiting tap stops)',await ev(`_historyView===null&&_chatGestureAt>_g0`),await ev(`({hv:!!_historyView,g:_chatGestureAt-_g0})`));
 ok('…focus goes on to the message box',await ev(`document.activeElement.id==='msg-input'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`_historyView={bk:bk('preview','#dev'),conn_id:'preview',target:'#dev'};renderChat();document.getElementById('msg-input').focus();window._g0=_chatGestureAt`);await sleep(100);
 await click('#chat-area .history-view-banner');await sleep(250);
 ok('…a click goes to the present too, leaving focus where it was',await ev(`_historyView===null&&_chatGestureAt>_g0&&document.activeElement.id==='msg-input'`));
 // Choosing Solid or a colour with the mouse keeps the colour window open (its content is redrawn).
 await ev(`_mcSave('off');openMsgColorPop()`);await sleep(250);
 await click('#msgcolor-pop .mc-mode[data-m="solid"]');
 if(await ev(`!!document.querySelector('#msgcolor-pop .mc-sw[data-mc="fg"][data-i="3"]')`)) await click('#msgcolor-pop .mc-sw[data-mc="fg"][data-i="3"]');
 ok('Text Color: choosing Solid and a colour keeps the window open',await ev(`!!document.getElementById('msgcolor-pop')&&_mcCfg().mode==='solid'&&_mcCfg().fg===3`),await ev(`({open:!!document.getElementById('msgcolor-pop'),cfg:_mcCfg()})`));
 await click('#chat-area');
 ok('…a click outside closes it',await ev(`!document.getElementById('msgcolor-pop')`));
 await ev(`_mcSave('off')`);
}
// A touch-only screen with a keyboard.
await load(390,844,true);
{
 // Text Color opened from the keyboard: each colour group is one Tab stop with arrow keys.
 await ev(`{const b=document.getElementById('msgcolor-btn');b.style.setProperty('display','inline-flex','important');b.focus();}`);
 await key('Enter');await sleep(350);
 await ev(`document.querySelector('#msgcolor-pop .mc-mode[data-m="solid"]')?.focus()`);
 await key('Enter');await sleep(300);
 ok('…Enter on Solid keeps the window open, focus on Solid',await ev(`!!document.getElementById('msgcolor-pop')&&document.activeElement.dataset?.m==='solid'`));
 await key('Tab');
 ok('…Tab goes on to Prism',await ev(`document.activeElement.dataset?.m==='prism'`));
 await key('Tab');
 const fg=await ev(`({sw:document.activeElement.classList.contains('mc-sw'),mc:document.activeElement.dataset.mc,i:document.activeElement.dataset.i,checked:document.activeElement.getAttribute('aria-checked')})`);
 ok('touch screen + keyboard: Tab reaches the text colours, on the chosen one',fg.sw&&fg.mc==='fg'&&fg.checked==='true',fg);
 await key('ArrowRight');
 ok('…the arrows move between them',await ev(`document.activeElement.dataset.mc==='fg'&&document.activeElement.dataset.i!==${JSON.stringify(fg.i)}`));
 await key('Tab');
 ok('…Tab goes on to the background colours (one stop)',await ev(`document.activeElement.dataset.mc==='bg'`),await ev(`document.activeElement.dataset.mc||document.activeElement.className`));
 await key('ArrowRight');
 const pick=await ev(`document.activeElement.dataset.i`);
 await key('Enter');await sleep(300);
 ok('…Enter picks one, focus stays on it',await ev(`document.activeElement.dataset.mc==='bg'&&document.activeElement.dataset.i===${JSON.stringify(pick)}&&document.activeElement.getAttribute('aria-checked')==='true'`),await ev(`({mc:document.activeElement.dataset.mc,i:document.activeElement.dataset.i})`));
 await key('Escape');await sleep(300);
 await ev(`_mcSave('off')`);
 // The Ignore List opened with a tap: no focus on its text field (no on-screen keyboard).
 await ev(`openSidebar();toggleSettingsMenu()`);await sleep(300);
 await tap('#settings-menu [data-cryptirc-click="showIgnorePanel"]');await sleep(500);
 ok('Ignore List opened with a tap does not focus its text field',await ev(`!!document.getElementById('ignore-add-input')&&document.activeElement.id!=='ignore-add-input'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await key('Escape');await sleep(300);
 await ev(`_a11yKey=true;showIgnorePanel()`);await sleep(400);
 ok('…opened from the keyboard, focus goes to it',await ev(`document.activeElement.id==='ignore-add-input'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await key('Escape');await sleep(300);
}
}

if(!ONLY||ONLY==='14'){
// ── 14. Eighth review: sending ends Up/Down history (any send path, also when it finishes
// late), Tab out of the message box, Text Color's stops once the keyboard starts, text-field
// focus after a tap, mutes and capitalization ──
await load();
{
 await ev(`setActive('preview','#dev');window._sentLines=[];handleInput=async raw=>{_sentLines.push(raw);return 'sent';};_chatAllowsPublicContent=()=>true;
  inputHistory.push('an older sent line','the newest sent line');historyIdx=-1;_histDraft=null;{const i=document.getElementById('msg-input');i.focus();i.value='';}`);
 await send('Input.insertText',{text:'text before Up'});
 await key('ArrowUp');
 ok('Up recalls the newest sent line',await ev(`document.getElementById('msg-input').value==='the newest sent line'`));
 await click('#send-btn');await sleep(250);
 ok('…the send button sends it, and the text from before Up comes back',await ev(`_sentLines.includes('the newest sent line')&&document.getElementById('msg-input').value==='text before Up'`),await ev(`({s:_sentLines,v:document.getElementById('msg-input').value})`));
 await ev(`{const i=document.getElementById('msg-input');i.focus();i.select();}`);
 await send('Input.insertText',{text:'a new draft'});
 await key('ArrowDown');
 ok('…then a new draft and Down: the new draft stays (the text from before Up does not come back)',await ev(`document.getElementById('msg-input').value==='a new draft'`),await ev(`document.getElementById('msg-input').value`));
 // A send that finishes late leaves a newer draft (kept aside by Up) alone.
 await ev(`{const i=document.getElementById('msg-input');i.value='';}window._release=null;handleInput=async raw=>{await new Promise(r=>_release=r);_sentLines.push(raw);return 'sent';};`);
 await send('Input.insertText',{text:'a slow line'});
 await key('Enter');await sleep(150);
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await send('Input.insertText',{text:'typed during the send'});
 await key('ArrowUp');
 await ev(`_release&&_release()`);await sleep(250);
 await key('ArrowDown');
 ok('a send finishing late does not lose the draft typed meanwhile',await ev(`document.getElementById('msg-input').value==='typed during the send'&&_sentLines.includes('a slow line')`),await ev(`({v:document.getElementById('msg-input').value,s:_sentLines})`));
 await ev(`document.getElementById('msg-input').value='';handleInput=async raw=>{_sentLines.push(raw);return 'sent';};`);
 // Tab in the message box: completes a nick when there is one, otherwise moves on.
 await ev(`{const i=document.getElementById('msg-input');i.value='';i.focus();}`);
 await key('Tab');
 ok('Tab in an empty message box moves on to the next control',await ev(`document.activeElement.id!=='msg-input'&&document.getElementById('input-wrap').contains(document.activeElement)`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`{const i=document.getElementById('msg-input');i.focus();}`);
 await send('Input.insertText',{text:'hey Ma'});
 await key('Tab');
 ok('…with a nick to complete, Tab completes it and stays',await ev(`document.activeElement.id==='msg-input'&&document.getElementById('msg-input').value==='hey Maya '`),await ev(`({a:document.activeElement.id,v:document.getElementById('msg-input').value})`));
 await ev(`{const i=document.getElementById('msg-input');i.value='hey zzq';i.focus();i.setSelectionRange(7,7);}`);
 await key('Tab');
 ok('…with no matching nick, Tab moves on',await ev(`document.activeElement.id!=='msg-input'&&document.getElementById('msg-input').value==='hey zzq'`));
 await ev(`setActive('preview','alice')`);await sleep(150);
 await ev(`{const i=document.getElementById('msg-input');i.value='hello';i.focus();}`);
 await key('Tab');
 ok('…in a private chat, Tab moves on',await ev(`document.activeElement.id!=='msg-input'`));
 await ev(`document.getElementById('msg-input').value='';setActive('preview','#dev')`);
 // Muting compares chat names as IRC does.
 await ev(`localStorage.removeItem('cryptirc_muted');toggleMute('preview/#Help')`);
 ok('muting #Help also silences #help and #HELP',await ev(`_isBufMuted('preview','#help')&&_isBufMuted('preview','#HELP')&&!_isBufMuted('preview','#helpers')`));
 await ev(`toggleMute('preview/#help')`);
 ok('…and unmuting it under another spelling unmutes it',await ev(`!_isBufMuted('preview','#Help')&&!Object.keys(loadMuted()).length`),await ev(`JSON.stringify(loadMuted())`));
 await ev(`localStorage.removeItem('cryptirc_muted')`);
 // On a computer, the typing windows still start on their text field after a click.
 await ev(`_a11yKey=false;openNewMessageModal()`);await sleep(250);
 ok('New Message after a click on a computer starts on its search field',await ev(`document.activeElement.id==='newmsg-search'`));
 await ev(`closeNewMessageModal()`);await sleep(150);
}
await load(390,844,true);
{
 // Text Color opened with a tap, Solid already chosen; then the keyboard starts.
 await ev(`_mcSave('solid',4);{const b=document.getElementById('msgcolor-btn');b.style.setProperty('display','inline-flex','important');}`);
 await tap('#msgcolor-btn');await sleep(400);
 const tapped=await ev(`({open:!!document.getElementById('msgcolor-pop'),stops:document.querySelectorAll('#msgcolor-pop .mc-sw[tabindex="0"]').length})`);
 let reached=false;
 for(let n=0;n<8&&!reached;n++){ await key('Tab'); reached=await ev(`!!document.activeElement.matches?.('#msgcolor-pop .mc-sw[data-mc="fg"]')`); }
 ok('touch screen: Text Color opened with a tap, then Tab reaches the colours',tapped.open&&reached,tapped);
 await key('Escape');await sleep(300);
 await ev(`_mcSave('off')`);
}
await load(390,844,true);
{
 // A tap opens New Message / Add Network / Edit Network: no focus on their text fields.
 await ev(`_a11yKey=false;openNewMessageModal()`);await sleep(250);
 ok('touch screen: New Message after a tap does not focus its search field',await ev(`document.getElementById('newmsg-overlay').classList.contains('show')&&document.activeElement.id!=='newmsg-search'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`closeNewMessageModal()`);await sleep(150);
 await ev(`_a11yKey=false;showAddNetwork()`);await sleep(250);
 ok('…nor Add Network its name field',await ev(`document.getElementById('modal-overlay').classList.contains('open')&&document.activeElement.id!=='f-label'`));
 await ev(`closeModal()`);await sleep(150);
 await ev(`_a11yKey=false;editNetwork('preview')`);await sleep(250);
 ok('…nor Edit Network',await ev(`document.getElementById('modal-overlay').classList.contains('open')&&document.activeElement.id!=='f-label'`));
 await ev(`closeModal()`);await sleep(150);
 await ev(`_a11yKey=true;openNewMessageModal()`);await sleep(250);
 ok('…from the keyboard, New Message starts on its search field',await ev(`document.activeElement.id==='newmsg-search'`));
 await ev(`closeNewMessageModal()`);await sleep(150);
}
}

if(!ONLY||ONLY==='15'){
// ── 15. Ninth review: sending a recalled line keeps the draft Up set aside (sent: it comes
// back; refused: it stays kept); a slow send leaves a changed box and moved focus alone ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 const typeDraft=async(text,at)=>{ await ev(`{const i=${box};i.focus();i.value='';}historyIdx=-1;_histDraft=null`); await send('Input.insertText',{text}); await ev(`${box}.setSelectionRange(${at},${at})`); };
 await ev(`setActive('preview','#dev');window._sentLines=[];window._answer='sent';handleInput=async raw=>{_sentLines.push(raw);return _answer;};_chatAllowsPublicContent=()=>true;
  inputHistory.push('/msg NickServ IDENTIFY ********','the newest sent line');`);
 // Sent with Enter: the draft comes back where it was, the sent lines are left.
 await typeDraft('half a thought',4);
 await ev(`window._hd={user:currentUser,connId:'preview',target:'alice'};_heldSignalDraft=_hd`);
 await key('ArrowUp');
 await key('Enter');await sleep(250);
 const sentEnter=await ev(`({v:${box}.value,s:${box}.selectionStart,e:${box}.selectionEnd,h:historyIdx,held:_heldSignalDraft===_hd,sent:_sentLines.at(-1)})`);
 ok('a recalled line sent with Enter: the draft Up kept aside comes back, cursor and held draft too',sentEnter.v==='half a thought'&&sentEnter.s===4&&sentEnter.e===4&&sentEnter.h===-1&&sentEnter.held&&sentEnter.sent==='the newest sent line',sentEnter);
 await ev(`_heldSignalDraft=null`);
 await key('ArrowDown');
 ok('…and Down then leaves it alone',await ev(`${box}.value==='half a thought'`));
 // Sent with the button.
 await typeDraft('another draft',2);
 await key('ArrowUp');
 await click('#send-btn');await sleep(250);
 ok('…the same with the send button',await ev(`${box}.value==='another draft'&&${box}.selectionStart===2&&historyIdx===-1`),await ev(`({v:${box}.value,s:${box}.selectionStart,h:historyIdx})`));
 // Sent with a phone keyboard's Send.
 await typeDraft('phone draft',5);
 await key('ArrowUp');
 await ev(`${box}.dispatchEvent(new InputEvent('beforeinput',{inputType:'insertLineBreak',bubbles:true,cancelable:true}))`);await sleep(250);
 ok('…and with a phone keyboard’s Send',await ev(`${box}.value==='phone draft'&&historyIdx===-1`),await ev(`({v:${box}.value,h:historyIdx})`));
 // Refused (a recalled command whose password is masked): the line stays, the draft stays kept.
 await ev(`window._answer='keep'`);
 await typeDraft('keep me',3);
 await key('ArrowUp');await key('ArrowUp');
 const recalled=await ev(`${box}.value`);
 await key('Enter');await sleep(250);
 ok('a refused send leaves the recalled line in the box',recalled==='/msg NickServ IDENTIFY ********'&&await ev(`${box}.value===${JSON.stringify(recalled)}`),await ev(`${box}.value`));
 await key('ArrowDown');await key('ArrowDown');
 ok('…and Down still brings the kept draft back, cursor too',await ev(`${box}.value==='keep me'&&${box}.selectionStart===3`),await ev(`({v:${box}.value,s:${box}.selectionStart})`));
 await ev(`window._answer='sent';${box}.value='';historyIdx=-1;_histDraft=null`);
 // A slow send: the box retyped meanwhile (the same text again) is not emptied.
 await ev(`window._release=null;handleInput=async raw=>{await new Promise(r=>_release=r);_sentLines.push(raw);return 'sent';}`);
 await typeDraft('slow words',10);
 await click('#send-btn');await sleep(150);
 await ev(`${box}.focus();${box}.select()`);
 await send('Input.insertText',{text:'slow words'});
 await ev(`_release&&_release()`);await sleep(300);
 ok('a slow send does not empty a box edited meanwhile, even back to the same text',await ev(`${box}.value==='slow words'&&_sentLines.at(-1)==='slow words'`),await ev(`({v:${box}.value,s:_sentLines.at(-1)})`));
 // …nor take focus back from where the user went.
 await typeDraft('slow again',10);
 await click('#send-btn');await sleep(150);
 await ev(`toggleSettingsMenu()`);await sleep(150);
 await ev(`document.getElementById('settings-search').focus()`);
 await ev(`_release&&_release()`);await sleep(300);
 ok('…nor takes focus back from a field the user moved to',await ev(`document.activeElement.id==='settings-search'&&_sentLines.at(-1)==='slow again'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`closeSettingsMenu()`);await sleep(150);
 await typeDraft('slow with focus kept',4);
 await click('#send-btn');await sleep(150);
 await ev(`_release&&_release()`);await sleep(300);
 ok('…while one where the user stayed puts focus back in the box',await ev(`document.activeElement.id==='msg-input'&&${box}.value===''`),await ev(`({a:document.activeElement.id,v:${box}.value})`));
 await ev(`handleInput=async raw=>{_sentLines.push(raw);return 'sent';}`);
}
}

if(!ONLY||ONLY==='16'){
// ── 16. Tenth review: Up/Down and sending, as one rule — typed text is never overwritten or lost.
// A table of sequences (sent lines: "old line", then "L"; D = the draft typed first). Steps:
// type:X (typed at the cursor), clear (select all, Backspace), up, down, enter, button, phone
// (a phone keyboard's Send), answer:sent|keep (what the send comes to: keep = refused or held),
// slow (the next send waits), release (it finishes), and =X (the box shows X here), -h (not in
// the sent lines here).
await load();
{
 const box=`document.getElementById('msg-input')`;
 const reset=`setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('old line','L');
  historyIdx=-1;_histDraft=null;if(typeof _histDrafts!=='undefined')_histDrafts.length=0;_heldSignalDraft=null;
  window._answer='sent';window._slow=false;window._release=null;window._sent=[];
  handleInput=async raw=>{ if(_slow){ _slow=false; await new Promise(r=>_release=r); } _sent.push(raw); if(_answer!=='keep') inputHistory.push(raw); return _answer; };
  {const i=${box};i.value='';i.focus();}`;
 const rows=[
  ['the reported sequence: D, Up, Send (slow), T typed meanwhile, then Down',
   'type:D up =L slow button type:T release =LT down =LT up =D down =LT'],
  ['Enter on a recalled line: the draft comes back','type:D up enter =D -h down =D'],
  ['the send button on a recalled line','type:D up button =D -h'],
  ['a phone keyboard’s Send on a recalled line','type:D up phone =D -h'],
  ['a refused send keeps the recalled line and the draft set aside','type:D up answer:keep enter =L down =D'],
  ['a held send (button) the same','type:D up answer:keep button =L down =D'],
  ['an edited recalled line is the draft: Down leaves it, Up reaches the set-aside draft','type:D up type:x =Lx down =Lx up =D down =Lx'],
  ['Up twice, Down twice','type:D up up =old_line down =L down =D'],
  ['Up during a slow send keeps its place','type:D up slow enter up =old_line release =old_line down =L down =L down =D'],
  ['Down back to the draft during a slow send, then typing','type:D up slow enter down =D type:! release =D! up =L down =D!'],
  ['a late send leaves a newer draft set aside by Up (the sent line joins the list meanwhile)','type:A slow enter clear type:T up =L release =L down =A down =T'],
  ['a slow send does not empty a box retyped to the same text','type:S slow button clear type:S release =S'],
  ['Down outside the sent lines changes nothing','type:D down =D'],
  ['a cleared recalled line, then a new line sent: the set-aside draft stays reachable','type:D up clear type:new enter = up =D up =new'],
  ['a set-aside draft sent from Up is no longer kept','type:D up type:x up =D enter =Lx up =D up =L'],
  // Seventeenth review: the very draft being sent, set aside by Up while the send ran, is sent —
  // Down after it finishes does not bring it back as a draft (it would be sent twice).
  ['Up during a slow send, Down after it is sent: the sent draft does not come back as the draft','type:A slow enter up =L release down =A down = -h'],
  ['…but text typed after the send started does','type:A slow enter type:B up =L release down =A down =AB'],
  ['…and set aside then edited away, it is not kept as unsent either','type:A slow enter up type:x release k0 up =A up =L'],
  // Eighteenth review: Up then Down while the send runs — the box holds just the sent line again
  // (unedited): the finished send clears it.
  ['Up then Down during a slow send: the finished send clears the box','type:A slow enter up =L down =A release ='],
  ['…but an edit after Down keeps the text','type:A slow enter up down type:B release =AB'],
  // Nineteenth review: an extra Enter while that send runs does nothing to the draft records.
  ['Up, Down, then an extra Enter during a slow send: the finished send still clears the box','type:A slow enter up =L down =A enter release ='],
  // Twentieth review: any number of Up/Down round trips.
  ['Up, Down, Up, Down during a slow send: the finished send clears the box','type:A slow enter up =L down =A up =L down =A release ='],
  ['…three round trips too','type:A slow enter up down up down up down =A release ='],
 ];
 for(const [name,script] of rows){
  await ev(reset);
  const log=[], bad=[];
  for(const st of script.split(' ')){
   if(st.startsWith('type:')){ await ev(`${box}.focus()`); await send('Input.insertText',{text:st.slice(5)}); }
   else if(st==='clear'){ await ev(`${box}.focus();${box}.select()`); await key('Backspace'); }
   else if(st==='up') await key('ArrowUp');
   else if(st==='down') await key('ArrowDown');
   else if(st==='enter'){ await ev(`${box}.focus()`); await key('Enter'); await sleep(120); }
   else if(st==='button'){ await click('#send-btn'); await sleep(120); }
   else if(st==='phone'){ await ev(`${box}.dispatchEvent(new InputEvent('beforeinput',{inputType:'insertLineBreak',bubbles:true,cancelable:true}))`); await sleep(120); }
   else if(st.startsWith('answer:')) await ev(`window._answer=${JSON.stringify(st.slice(7))}`);
   else if(st==='slow') await ev(`window._slow=true`);
   else if(st==='release'){ await ev(`_release&&_release()`); await sleep(200); await ev(`${box}.focus()`); }
   else if(st.startsWith('=')){
    const want=st.slice(1).replace(/_/g,' ').replace(/^LT$/,'LT').replace(/^Lx$/,'Lx');
    const got=await ev(`${box}.value`);
    log.push(`${st}:${JSON.stringify(got)}`);
    if(got!==want) bad.push(`expected ${JSON.stringify(want)} got ${JSON.stringify(got)}`);
   }
   else if(st==='-h'){ const h=await ev(`historyIdx`); if(h!==-1) bad.push('still in the sent lines'); }
   else if(st==='k0'){ const k=await ev(`_histDrafts.map(d=>d.value)`); if(k.length) bad.push('kept aside: '+JSON.stringify(k)); }
  }
  ok('Up/Down/send: '+name,!bad.length,{script,bad,log});
 }
 await ev(`${box}.value='';historyIdx=-1;_histDraft=null;if(typeof _histDrafts!=='undefined')_histDrafts.length=0;handleInput=async raw=>'sent'`);
}
}

if(!ONLY||ONLY==='17'){
// ── 17. Eleventh review: the update Reload and sign-out name the lines set aside with Up; a
// slow send removes only the kept line it sent; Ctrl+K picks leave focus out of the box ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('old line','L');historyIdx=-1;_histDraft=null;
  if(typeof _histDrafts!=='undefined')_histDrafts.length=0;window._sent=[];window._slow=false;window._release=null;
  handleInput=async raw=>{ if(_slow){ _slow=false; await new Promise(r=>_release=r); } _sent.push(raw); inputHistory.push(raw); return 'sent'; };
  {const i=${box};i.value='';i.focus();}`);
 // A draft set aside with Up, the recalled line erased: the box is empty, the draft is not.
 await send('Input.insertText',{text:'my precious draft'});
 await key('ArrowUp');
 await ev(`${box}.select()`);await key('Backspace');
 ok('setup: the box is empty, the draft is kept aside',await ev(`${box}.value===''`),await ev(`({v:${box}.value,h:historyIdx,a:document.activeElement.id})`));
 // (A11Y_SKIP_RELOAD=1: skip this one, for a run against a version that would reload the page.)
 if(!process.env.A11Y_SKIP_RELOAD){
  await ev(`_showUpdateBanner();`);
  await click('#update-banner .ub-reload');await sleep(300);
  const q=await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`);
  ok('the update Reload asks first and counts the line set aside with Up (without quoting it)',/1 line you set aside with Up hasn’t been sent/.test(q)&&!/precious/.test(q)&&/loses/.test(q)&&await ev(`!!document.querySelector('#update-banner .ub-wait')`),q);
  await click('#update-banner .ub-wait');await sleep(150);
  await ev(`document.getElementById('update-banner')?.remove()`);
 }
 // Sign-out names it too (answered Cancel).
 await ev(`window._askedSignOut='';window._origConfirm=customConfirm;customConfirm=async m=>{_askedSignOut=m;return false;};doLogout()`);await sleep(300);
 const so=await ev(`_askedSignOut`);
 ok('signing out counts the unsent lines before asking (without quoting them)',/^Sign out\?/.test(so)&&/1 line you set aside with Up/.test(so)&&!/precious/.test(so),so);
 await ev(`customConfirm=_origConfirm`);
 // A slow send removes only the kept line it sent, not another with the same words.
 await ev(`if(typeof _histDrafts!=='undefined')_histDrafts.length=0;historyIdx=-1;_histDraft=null;{const i=${box};i.value='';i.focus();}window._slow=true;`);
 await send('Input.insertText',{text:'same words'});
 await key('Enter');await sleep(150);
 await ev(`${box}.select()`);await send('Input.insertText',{text:'same words   '});
 await key('ArrowUp');
 await send('Input.insertText',{text:'x'});
 await ev(`_release&&_release()`);await sleep(300);
 let found=false;
 for(let n=0;n<4&&!found;n++){ await key('ArrowUp'); found=await ev(`${box}.value==='same words   '`); }
 ok('a slow send keeps another set-aside draft with the same words (its own spacing)',found,await ev(`({v:${box}.value,kept:(typeof _histDrafts!=='undefined'?_histDrafts.map(d=>d.value):[])})`));
 await ev(`historyIdx=-1;_histDraft=null;if(typeof _histDrafts!=='undefined')_histDrafts.length=0;${box}.value='';window._sent=[];handleInput=async raw=>{_sent.push(raw);return 'sent';}`);
 // Ctrl+K, then a click on a text colour: focus stays out of the box until the picker closes.
 await ev(`${box}.focus();${box}.value='hi'`);
 await key('k',2);await sleep(250);
 await click('#mirc-color-picker .mirc-grid > div[data-color="4"][data-layer="fg"]');
 const afterClick=await ev(`({open:!!document.getElementById('mirc-color-picker'),inPicker:!!document.activeElement.closest?.('#mirc-color-picker'),box:document.activeElement.id==='msg-input',v:${box}.value})`);
 ok('Ctrl+K, a click on a colour: the code goes in, focus stays in the picker',afterClick.open&&afterClick.inPicker&&!afterClick.box&&afterClick.v.includes('^C04'),afterClick);
 await key('Enter');await sleep(200);
 ok('…so an Enter does not send the message',await ev(`!_sent.length`));
 await key('Escape');await sleep(250);
 ok('…and when the picker closes, focus is back in the message box',await ev(`!document.getElementById('mirc-color-picker')&&document.activeElement.id==='msg-input'`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`${box}.value=''`);
}
await load(390,844,true);
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');${box}.focus();${box}.value='hi'`);
 await key('k',2);await sleep(250);
 await tap('#mirc-color-picker .mirc-grid > div[data-color="4"][data-layer="fg"]');await sleep(150);
 ok('touch screen: a tap on a Ctrl+K colour does not put focus in the message box',await ev(`!!document.getElementById('mirc-color-picker')&&document.activeElement.id!=='msg-input'&&${box}.value.includes('^C04')`),await ev(`({a:document.activeElement.id||document.activeElement.className,v:${box}.value})`));
 await key('Escape');await sleep(250);
}
}

if(!ONLY||ONLY==='18'){
// ── 18. Twelfth review: Reload keeps the real draft (not a line Up shows), the update banner
// hides while locked and quotes no draft, a refused recalled draft stays out of input history,
// no set-aside line is dropped ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('old line','L');historyIdx=-1;_histDraft=null;
  if(typeof _histDrafts!=='undefined')_histDrafts.length=0;{const i=${box};i.value='';i.focus();}sessionStorage.removeItem('cryptirc_reload_draft');
  if(window.E2E) E2E._krReceived=true;   // (encryption settings known: #dev is a plain chat, its draft is kept as is)`);
 await send('Input.insertText',{text:'the real draft'});
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 const q1=await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`);
 // While the question is up, the user goes back to the box and presses Up.
 await ev(`${box}.focus()`);await key('ArrowUp');
 ok('setup: the question is up, the box shows a recalled line',/kept/.test(q1)&&await ev(`${box}.value==='L'`),q1);
 // Reload anyway: the page reloads; the draft it kept is in this tab's storage.
 await click('#update-banner .ub-reload');
 let kept=null;
 for(let n=0;n<40&&kept===null;n++){ await sleep(250); try{ kept=await ev(`(()=>{const r=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null');return r?(r.v??'(sealed)'):null;})()`); }catch(_){ } }
 ok('Reload anyway keeps the real draft, not the line Up shows',kept==='the real draft',kept);
 await load();
 await ev(`sessionStorage.removeItem('cryptirc_reload_draft');setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('old line','L');historyIdx=-1;_histDraft=null;
  if(typeof _histDrafts!=='undefined')_histDrafts.length=0;{const i=${box};i.value='';i.focus();}`);
 // The update banner hides while the vault is locked (also with its question up), and comes
 // back as the plain offer after unlocking.
 await ev(`if(typeof _histDrafts!=='undefined')_histDrafts.length=0;_showUpdateBanner()`);
 await ev(`${box}.value='private words'`);
 await click('#update-banner .ub-reload');await sleep(300);
 await ev(`setVaultUnlockNeeded(true)`);await sleep(100);
 ok('the vault locks: the update banner and its question are hidden',await ev(`(()=>{const b=document.getElementById('update-banner');return !b||getComputedStyle(b).display==='none';})()`));
 await ev(`setVaultUnlockNeeded(false)`);await sleep(100);
 ok('…unlocked: the banner is back, as the plain offer',await ev(`(()=>{const b=document.getElementById('update-banner');return !!b&&getComputedStyle(b).display!=='none'&&/updated/.test(b.querySelector('.ub-text').textContent)&&!b.querySelector('.ub-wait');})()`));
 await ev(`document.getElementById('update-banner')?.remove();${box}.value=''`);
 // A recalled set-aside draft whose send is refused stays out of input history (and kept aside);
 // sent, it goes into input history.
 await ev(`historyIdx=-1;_histDraft=null;{const i=${box};i.value='';i.focus();}window._allow=false;window._origSST=_e2eSendToTargets;_e2eSendToTargets=async()=>_allow;`);
 await send('Input.insertText',{text:'/msg #dev a set-aside line'});
 await key('ArrowUp');await send('Input.insertText',{text:'x'});
 await key('ArrowUp');
 ok('setup: the set-aside line is recalled',await ev(`${box}.value==='/msg #dev a set-aside line'`),await ev(`${box}.value`));
 await key('Enter');await sleep(300);
 ok('a refused send of a recalled set-aside line: not in input history, still set aside',await ev(`!inputHistory.includes('/msg #dev a set-aside line')&&_histDrafts.some(d=>d.value==='/msg #dev a set-aside line')`),await ev(`({h:inputHistory.slice(-3),k:(typeof _histDrafts!=='undefined'?_histDrafts.map(d=>d.value):null),v:${box}.value})`));
 await ev(`window._allow=true;${box}.focus()`);
 await key('Enter');await sleep(300);
 ok('…sent: now in input history, no longer set aside',await ev(`inputHistory.includes('/msg #dev a set-aside line')&&!_histDrafts.some(d=>d.value==='/msg #dev a set-aside line')`),await ev(`({h:inputHistory.slice(-3),k:_histDrafts.map(d=>d.value)})`));
 await ev(`_e2eSendToTargets=_origSST;historyIdx=-1;_histDraft=null;${box}.value=''`);
 // No set-aside line is dropped: 25 of them are all reachable and all counted.
 await ev(`_histDrafts.length=0;for(let n=1;n<=25;n++) _histKeepDraft({value:'kept line '+n,start:0,end:0,held:null,user:currentUser});`);
 ok('25 set-aside lines: all kept and all counted',await ev(`_histUnsentLines().length===25&&_histUnsentPhrase(_histUnsentLines())==='25 lines you set aside with Up haven’t been sent'`),await ev(`_histUnsentLines().length`));
 await ev(`_histDrafts.length=0`);
}
}

if(!ONLY||ONLY==='19'){
// ── 19. Thirteenth review: Reload asks again when the draft's destination changes; the lock
// screen makes the app behind it inert; the side-by-side chat announces nothing by itself; the
// same words set aside for two people stay two drafts ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;historyIdx=-1;_histDraft=null;
  if(typeof _histDrafts!=='undefined')_histDrafts.length=0;{const i=${box};i.value='';i.focus();}sessionStorage.removeItem('cryptirc_reload_draft');
  if(window.E2E) E2E._krReceived=true;window._stillHere=1;`);
 await send('Input.insertText',{text:'a draft for #dev'});
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 const q1=await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`);
 // While the question is up: Reply on a message of another chat (the side-by-side one).
 await ev(`_replyTo={nick:'river',text:'hello',conn_id:'preview',target:'#lounge',encrypted:false}`);
 await click('#update-banner .ub-reload');await sleep(3800);
 let still=false; try{ still=await ev(`typeof window._stillHere!=='undefined'`); }catch(_){}
 const q2=still?await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`):'';
 ok('Reload anyway after a reply was picked meanwhile: asked again (no reload), naming the reply',/kept/.test(q1)&&still&&/#lounge/.test(q2),{q1,q2,still});
 if(!still) await load();
 await ev(`_replyTo=null;document.getElementById('update-banner')?.remove();${box}.value=''`);
 // The side-by-side chat's log announces nothing by itself.
 ok('the side-by-side chat log has automatic announcements off',await ev(`document.getElementById('split-chat-area')?.getAttribute('aria-live')==='off'`));
 // Two identical drafts held for two different people stay two.
 await ev(`inputHistory.length=0;inputHistory.push('L');_histDrafts.length=0;historyIdx=-1;_histDraft=null;
  for(const who of ['alice','bob']){ _heldSignalDraft={user:currentUser,connId:'preview',target:who}; const i=${box}; i.value='same words'; _histUp(i,true); i.value='Lx'; i.dispatchEvent(new Event('input',{bubbles:true})); }
  _heldSignalDraft=null;${box}.value='';historyIdx=-1;_histDraft=null;`);
 ok('the same words set aside for two people are two drafts',await ev(`_histDrafts.length===2&&_histDrafts.map(d=>d.held?.target).join()==='alice,bob'`),await ev(`_histDrafts.map(d=>[d.value,d.held?.target])`));
 await ev(`${box}.focus()`);
 await key('ArrowUp');
 const first=await ev(`({v:${box}.value,t:_heldSignalDraft?.target})`);
 await key('ArrowUp');
 const second=await ev(`({v:${box}.value,t:_heldSignalDraft?.target})`);
 ok('…each recalled with its own person',first.v==='same words'&&first.t==='bob'&&second.v==='same words'&&second.t==='alice',{first,second});
 await ev(`historyIdx=-1;_histDraft=null;_histDrafts.length=0;_heldSignalDraft=null;${box}.value=''`);
 // The lock screen: the app behind it is inert and hidden from screen readers, focus goes in.
 // (The test page removes the lock screen at start: it is put back here.)
 await ev(`(async()=>{ if(document.getElementById('vault-overlay')) return; const html=await (await fetch(location.pathname)).text(); const d=new DOMParser().parseFromString(html,'text/html'); document.body.appendChild(document.importNode(d.getElementById('vault-overlay'),true)); if(typeof _lockInertWatch==='function') _lockInertWatch(); })()`);
 await ev(`_a11yKey=false;_showVaultLockedUi()`);await sleep(200);
 const locked=await ev(`({inert:document.getElementById('app').inert,hidden:document.getElementById('app').getAttribute('aria-hidden'),focus:document.getElementById('vault-overlay').contains(document.activeElement),field:document.activeElement.id,prompt:document.getElementById('custom-prompt-overlay')?.inert,dialog:document.querySelector('#vault-overlay .vault-box')?.getAttribute('role')})`);
 ok('vault lock screen: the app behind it is inert and hidden from screen readers',locked.inert===true&&locked.hidden==='true',locked);
 ok('…focus is in the lock screen (its passphrase field on a computer), a dialog; questions are behind it too',locked.focus&&locked.field==='vault-pass'&&locked.dialog==='dialog'&&locked.prompt===true,locked);
 await ev(`document.getElementById('vault-overlay').classList.remove('show')`);await sleep(100);
 ok('…unlocked: the app is back for keyboard and screen readers (other hidden parts unchanged)',await ev(`!document.getElementById('app').inert&&!document.getElementById('app').hasAttribute('aria-hidden')&&document.getElementById('resize-handles')?.getAttribute('aria-hidden')==='true'`));
}
await load(390,844,true);
{
 await ev(`(async()=>{ if(document.getElementById('vault-overlay')) return; const html=await (await fetch(location.pathname)).text(); const d=new DOMParser().parseFromString(html,'text/html'); document.body.appendChild(document.importNode(d.getElementById('vault-overlay'),true)); if(typeof _lockInertWatch==='function') _lockInertWatch(); })()`);
 await ev(`_a11yKey=false;_showVaultLockedUi()`);await sleep(200);
 ok('touch screen: the lock screen takes focus on itself, not the passphrase field (no keyboard pops up)',await ev(`document.getElementById('app').inert&&document.activeElement===document.querySelector('#vault-overlay .vault-box')`),await ev(`document.activeElement.id||document.activeElement.className`));
 await ev(`document.getElementById('vault-overlay').classList.remove('show')`);await sleep(100);
}
}

if(!ONLY||ONLY==='20'){
// ── 20. Fourteenth review: the lock screen is on top of every window and the only usable part;
// Reload on the welcome screen; translations read out only on request; a refused send in the
// server window keeps the draft; focus after a slow send; unmuting every spelling ──
const restoreLock=`(async()=>{ if(document.getElementById('vault-overlay')) return; const html=await (await fetch(location.pathname)).text(); const d=new DOMParser().parseFromString(html,'text/html'); document.body.appendChild(document.importNode(d.getElementById('vault-overlay'),true)); if(typeof _lockInertWatch==='function') _lockInertWatch(); })()`;
// (Measured by stacking alone: inert parts are left out of hit testing, so they are made
// hit-testable again for the measurement.)
const lockOnTop=`(()=>{const b=document.getElementById('vault-submit');if(!b)return false;const r=b.getBoundingClientRect();const inerts=[...document.querySelectorAll('[inert]')];inerts.forEach(e=>e.inert=false);const e=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);inerts.forEach(e=>e.inert=true);return !!e&&!!e.closest('#vault-overlay');})()`;
const unlock=`setVaultUnlockNeeded(false);document.getElementById('vault-overlay').classList.remove('show')`;
const wins=[
 // [name, open, shown (selector or expression), keeps unsaved work (stays under the lock)]
 ['Bots','showBotPanel()',`getComputedStyle(document.getElementById('bot-overlay')).display!=='none'`,true],
 ['Admin','showAdminPanel();0',`getComputedStyle(document.getElementById('admin-overlay')).display!=='none'`,true],
 ['Oper','showOperPanel()',`getComputedStyle(document.getElementById('oper-overlay')).display!=='none'`,true],
 ['Help','showHelpPanel()',`getComputedStyle(document.getElementById('help-overlay')).display!=='none'`,false],
 ['the settings menu','toggleSettingsMenu()',`document.getElementById('settings-menu').classList.contains('open')`,false],
 ['Notepad','showNotepad()',`!!document.getElementById('notepad-overlay')`,false],
 ['Translation','showTranslation()',`!!document.getElementById('translation-panel')?.open`,false],
 ['a question','customConfirm("Delete this?","Delete");0',`_overlayStack.some(o=>/^question-/.test(o.name))`,true],
 ['a text prompt','customPrompt("Name?","x");0',`document.getElementById('custom-prompt-overlay').classList.contains('open')`,false],
 ['a message','customAlert("Saved.");0',`_overlayStack.some(o=>/^message-/.test(o.name))`,true],
];
for(const [name,open,shown,keeps] of wins){
 await load();
 await ev(restoreLock);
 await ev(`setActive('preview','#dev');window._a11yKey=false;`);
 await ev(open);await sleep(500);
 const isOpen=await ev(shown);
 await ev(`_onVaultLocked()`);await sleep(300);
 const st=await ev(`({top:${lockOnTop},focus:document.getElementById('vault-overlay').contains(document.activeElement),open:${shown},inert:[...document.querySelectorAll('body > *')].filter(e=>!['vault-overlay','a11y-live','generic-toast'].includes(e.id)&&getComputedStyle(e).display!=='none'&&e.getBoundingClientRect().width>0).every(e=>e.inert)})`);
 await key('Tab');await key('Tab');await key('Tab');
 await key('Escape');await sleep(150);
 const after=await ev(`({inLock:document.getElementById('vault-overlay').contains(document.activeElement),open:${shown}})`);
 ok(`locked with ${name} open: the lock screen is on top and has focus, everything else inert`+(keeps?' (the window stays under it)':' (the window closes)'),isOpen&&st.top&&st.focus&&st.inert&&st.open===keeps&&after.inLock&&after.open===keeps,{isOpen,st,after});
 await ev(unlock);await sleep(200);
 if(keeps) ok(`…unlocked: ${name} is usable again`,await ev(`!document.getElementById('app').inert&&[...document.querySelectorAll('body > *')].every(e=>!e.dataset.lockInert)&&${shown}`));
}
// The device lock screen too.
await load();
await ev(restoreLock);
await ev(`setActive('preview','#dev');window._appShown=true;showBotPanel()`);await sleep(400);
await ev(`_deviceLockNow(false,5)`);await sleep(300);
ok('device lock with Bots open: the lock screen is on top and has focus',await ev(lockOnTop)&&await ev(`document.getElementById('vault-overlay').contains(document.activeElement)&&document.getElementById('bot-overlay').closest('[inert]')!==null`));
await ev(`_deviceUnlock();document.getElementById('vault-overlay').classList.remove('show')`);await sleep(200);
await load();
{
 const box=`document.getElementById('msg-input')`;
 // Reload on the welcome screen (no chat open) with a typed /join: the text can't be kept, and
 // the question says so.
 await ev(`active=null;{const i=${box};i.disabled=false;i.value='/join #somewhere';}`);
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 const qw=await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`);
 ok('Reload on the welcome screen says the typed text can’t be kept (no open chat)',/can’t be kept/.test(qw)&&!/is kept/.test(qw),qw);
 await ev(`document.getElementById('update-banner')?.remove();${box}.value='';setActive('preview','#dev')`);
 // A failed store, then other text typed: "Reload anyway" asks again (that text may store now).
 await ev(`if(window.E2E) E2E._krReceived=true;window._stillHere=1;{const i=${box};i.value='first text';i.focus();}
  window._origSet=Storage.prototype.setItem;Storage.prototype.setItem=function(k,v){ if(k==='cryptirc_reload_draft') throw new Error('full'); return _origSet.call(this,k,v); };`);
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 await click('#update-banner .ub-reload');await sleep(4200);
 const qf=await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`);
 await ev(`Storage.prototype.setItem=_origSet;{const i=${box};i.focus();i.select();}`);
 await send('Input.insertText',{text:'new text typed since'});
 await click('#update-banner .ub-reload');await sleep(1500);
 let stay=false; try{ stay=await ev(`typeof window._stillHere!=='undefined'`); }catch(_){}
 const qn=stay?await ev(`document.querySelector('#update-banner .ub-text')?.textContent||''`):'';
 ok('after a failed store, text typed since is asked about again (not dropped)',/can’t be kept/.test(qf)&&stay&&/kept/.test(qn)&&!/can’t be kept/.test(qn),{qf,qn,stay});
 if(!stay) await load();
 await ev(`document.getElementById('update-banner')?.remove();${box}.value='';setActive('preview','#dev')`);
 // An automatic translation is not read out; one the user asks for is.
 await ev(`{const root=document.createElement('div');document.body.appendChild(root);window._trRoot=root;}`);
 await ev(`localStorage.setItem(translationKey(),JSON.stringify({enabled:true,language:'en'}))`);
 const tr=await ev(`(()=>{ mountTranslation(_trRoot,'Hola amigos, ¿cómo están?',{connId:'preview',target:'#dev',live:false},'message'); const r=_trRoot.querySelector('.translation-result'); return {r:!!r,live:r?.getAttribute('aria-live')}; })()`);
 ok('a translation result is not a live region until the user asks for one',tr.r&&tr.live==='off',tr);
 await ev(`localStorage.removeItem(translationKey())`);
 await ev(`_trRoot.remove()`);
 // Send in the server (status) window is refused: the draft stays (and is not taken as sent).
 await ev(`setActive('preview','status');{const i=${box};i.value='hello there';i.focus();}`);
 await key('Enter');await sleep(300);
 ok('a refused send in the server window keeps the draft in the box',await ev(`${box}.value==='hello there'`),await ev(`${box}.value`));
 await ev(`${box}.value='';setActive('preview','#dev')`);
 // A click on blank space during a slow send: focus does not snap back to the message box.
 await ev(`window._rel=null;handleInput=async raw=>{await new Promise(r=>_rel=r);return 'sent';};_chatAllowsPublicContent=()=>true;{const i=${box};i.value='slow';i.focus();}`);
 await click('#send-btn');await sleep(150);
 // (blank space: a spot of the top bar where nothing can take focus)
 const p=await ev(`(()=>{const bar=document.getElementById('topbar')||document.getElementById('main');const r=bar.getBoundingClientRect();
   for(let x=r.right-4;x>r.left;x-=6){ const e=document.elementFromPoint(x,r.y+r.height/2); if(e&&!e.closest('button,a,input,select,textarea,[tabindex],[role=button],[data-cryptirc-click]')) return {x,y:r.y+r.height/2}; }
   return null;})()`);
 await send('Input.dispatchMouseEvent',{type:'mousePressed',...p,button:'left',clickCount:1});
 await send('Input.dispatchMouseEvent',{type:'mouseReleased',...p,button:'left',clickCount:1});
 await sleep(100);
 await ev(`_rel&&_rel()`);await sleep(300);
 ok('a click on blank space during a slow send: focus does not snap back to the message box',!!p&&await ev(`document.activeElement.id!=='msg-input'`),{p,a:await ev(`document.activeElement.id||document.activeElement.tagName`)});
 // Unmuting removes every saved spelling at once.
 await ev(`localStorage.setItem('cryptirc_muted',JSON.stringify({'preview/#Help':true,'preview/#help':true}));toggleMute('preview/#help')`);
 ok('unmuting removes every spelling of the chat’s mute at once',await ev(`!Object.keys(loadMuted()).length&&!_isBufMuted('preview','#HELP')`),await ev(`JSON.stringify(loadMuted())`));
 await ev(`localStorage.removeItem('cryptirc_muted')`);
}
}

if(!ONLY||ONLY==='21'){
// ── 21. Fifteenth review: an ended session shows sign-in on top (not under a lock screen or a
// window); refused sends leave input history alone; no chat switching behind a lock screen;
// "Other model…" after a tap ──
const restoreLock=`(async()=>{ if(document.getElementById('vault-overlay')) return; const html=await (await fetch(location.pathname)).text(); const d=new DOMParser().parseFromString(html,'text/html'); document.body.appendChild(document.importNode(d.getElementById('vault-overlay'),true)); if(typeof _lockInertWatch==='function') _lockInertWatch(); })()`;
// (On top by stacking alone: inert parts are made hit-testable for the measurement.)
const onTop=sel=>`(()=>{const b=document.querySelector(${JSON.stringify(sel)});if(!b||!b.offsetParent)return false;const r=b.getBoundingClientRect();const inerts=[...document.querySelectorAll('[inert]')];inerts.forEach(e=>e.inert=false);const e=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);inerts.forEach(e=>e.inert=true);return !!e&&(e===b||b.contains(e));})()`;
for(const [name,lock] of [['the vault lock screen','_onVaultLocked()'],['the device lock screen','window._appShown=true;_deviceLockNow(false,5)'],['Bots (no lock)','showBotPanel()']]){
 await load();
 await ev(restoreLock);
 await ev(`setActive('preview','#dev');_a11yKey=false;`);
 await ev(lock);await sleep(400);
 await ev(`handleEvent({type:'auth_failed'});0`);await sleep(300);
 const st=await ev(`({auth:getComputedStyle(document.getElementById('auth-screen')).display,lock:!!document.getElementById('vault-overlay')?.classList.contains('show'),top:${onTop('#l-user')},focus:document.getElementById('auth-screen').contains(document.activeElement),field:document.activeElement.id,authInert:!!document.getElementById('auth-screen').closest('[inert]')})`);
 ok(`the session ends with ${name} up: sign-in is shown on top with focus (no lock screen over it)`,st.auth==='flex'&&!st.lock&&st.top&&st.focus&&st.field==='l-user'&&!st.authInert,st);
 await ev(`try{ if(encryptionDeviceLocked()) _deviceUnlock(); }catch(_){} try{ localStorage.removeItem(_DEVLOCK_KEY); }catch(_){}`);   // (the device lock outlives a reload)
}
ok('…what the ended session left open is usable again when a sign-in starts',await ev(`typeof _signInShown==='function'&&(_signInShown(false),!document.getElementById('bot-overlay').closest('[inert]'))`));
await load(390,844,true);
await ev(restoreLock);
await ev(`setActive('preview','#dev');_a11yKey=false;_onVaultLocked()`);await sleep(300);
await ev(`handleEvent({type:'auth_failed'});0`);await sleep(300);
ok('touch screen: the session ends behind the lock screen — sign-in on top, focus on the form, not its field',await ev(`getComputedStyle(document.getElementById('auth-screen')).display==='flex'&&!document.getElementById('vault-overlay').classList.contains('show')&&document.getElementById('auth-screen').contains(document.activeElement)&&document.activeElement.id!=='l-user'`),await ev(`document.activeElement.id||document.activeElement.className`));
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(restoreLock);
 // Alt+Down behind the lock screen does nothing.
 await ev(`setActive('preview','#dev');_onVaultLocked()`);await sleep(300);
 await ev(`document.getElementById('vault-submit').focus();_a11yLive().textContent=''`);
 await key('ArrowDown',1);await sleep(200);
 ok('Alt+Down while the vault is locked: no chat switch, nothing read out',await ev(`active.target==='#dev'&&!_a11yLive().textContent`),await ev(`({t:active.target,said:_a11yLive().textContent})`));
 await ev(`setVaultUnlockNeeded(false);document.getElementById('vault-overlay').classList.remove('show')`);await sleep(200);
 // Refused sends: nothing goes into input history (the server window, the overflow window).
 await ev(`_chatAllowsPublicContent=()=>true;inputHistory.length=0;historyIdx=-1;_histDraft=null;_histDrafts.length=0;setActive('preview','status');{const i=${box};i.value='hello status';i.focus();}`);
 await key('Enter');await sleep(300);
 ok('a refused first send in the server window: the line stays in the box and is not in input history',await ev(`${box}.value==='hello status'&&!inputHistory.includes('hello status')`),await ev(`({v:${box}.value,h:inputHistory.slice(-2)})`));
 await ev(`${box}.value='';setActive('preview','*overflow*')`);await sleep(300);
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:'a set-aside line'});
 await ev(`inputHistory.push('L')`);
 await key('ArrowUp');await send('Input.insertText',{text:'x'});
 await key('ArrowUp');
 const rec=await ev(`${box}.value`);
 await key('Enter');await sleep(300);
 ok('a refused send of a recalled set-aside line in the overflow window: still set aside, not in history',rec==='a set-aside line'&&await ev(`_histDrafts.some(d=>d.value==='a set-aside line')&&!inputHistory.includes('a set-aside line')`),await ev(`({rec:${JSON.stringify(rec)},k:_histDrafts.map(d=>d.value),h:inputHistory.slice(-3)})`));
 await ev(`${box}.value='';historyIdx=-1;_histDraft=null;_histDrafts.length=0;setActive('preview','#dev')`);
}
await load(390,844,true);
{
 // "Other model…" chosen with a tap: no focus in the text box; from the keyboard: focus there.
 const pick=k=>`(()=>{const sel=document.createElement('select'),inp=document.createElement('input');document.body.append(sel,inp);_syncModelChoice(sel,inp,'deepseek');_a11yKey=${k};sel.value='';_pickModelChoice(sel,inp);window._mi=inp;window._ms=sel;return 0;})()`;
 await ev(pick(false));await sleep(150);
 ok('touch screen: "Other model…" chosen with a tap does not focus the text box',await ev(`!_mi.hidden&&document.activeElement!==_mi`));
 await ev(`_mi.remove();_ms.remove()`);
 await ev(pick(true));await sleep(150);
 ok('…chosen from the keyboard, focus goes to the text box',await ev(`document.activeElement===_mi`));
 await ev(`_mi.remove();_ms.remove()`);
}
}

if(!ONLY||ONLY==='22'){
// ── 22. Sixteenth review: the sign-in form (and the lock screen) has the keys over anything left
// under it, in every combination; Ctrl+K's format buttons after a tap ──
const restoreLock=`(async()=>{ if(document.getElementById('vault-overlay')) return; const html=await (await fetch(location.pathname)).text(); const d=new DOMParser().parseFromString(html,'text/html'); document.body.appendChild(document.importNode(d.getElementById('vault-overlay'),true)); if(typeof _lockInertWatch==='function') _lockInertWatch(); })()`;
const locks=[['no lock',''],['the vault lock','_onVaultLocked()'],['the device lock','window._appShown=true;_deviceLockNow(false,5)']];
const lefts=[['Bots','showBotPanel()'],['a question','customConfirm("Delete this?","Delete");0'],['a message','customAlert("Saved.");0'],['nothing','0']];
for(const [lname,lock] of locks) for(const [wname,open] of lefts){
 await load();
 await ev(restoreLock);
 await ev(`setActive('preview','#dev');_a11yKey=false;`);
 await ev(open);await sleep(400);
 if(lock){ await ev(lock);await sleep(300); }
 // While locked (before the session ends): Tab stays in the lock screen.
 let inLock=true;
 if(lock){ await ev(`document.getElementById('vault-pass')?.focus()`); await key('Tab'); inLock=await ev(`document.getElementById('vault-overlay').contains(document.activeElement)`); }
 await ev(`handleEvent({type:'auth_failed'});0`);await sleep(300);
 const at0=await ev(`document.activeElement.id`);
 await key('Tab');
 const at1=await ev(`({id:document.activeElement.id||document.activeElement.className,inAuth:document.getElementById('auth-screen').contains(document.activeElement)})`);
 await key('Tab',8);
 const at2=await ev(`document.activeElement.id`);
 await send('Input.insertText',{text:'alice'});
 await key('Escape');await sleep(150);
 const left=await ev(`({bots:getComputedStyle(document.getElementById('bot-overlay')).display!=='none',q:_overlayStack.map(o=>o.name).filter(n=>/^(question|message)-/.test(n)).length})`);
 const typed=await ev(`document.getElementById('l-user').value`);
 const stillOpen=wname==='Bots'?left.bots:wname==='nothing'?true:left.q===1;
 ok(`${lname}, ${wname} left open, the session ends: Tab and Shift+Tab move in the sign-in form, typing goes there, Escape closes nothing behind`,inLock&&at0==='l-user'&&at1.inAuth&&at1.id!=='l-user'&&at2==='l-user'&&typed==='alice'&&stillOpen,{inLock,at0,at1,at2,typed,left});
 await ev(`try{ if(encryptionDeviceLocked()) _deviceUnlock(); }catch(_){} try{ localStorage.removeItem(_DEVLOCK_KEY); }catch(_){}`);   // (the device lock outlives a reload)
}
await load(390,844,true);
{
 const box=`document.getElementById('msg-input')`;
 // Ctrl+K's format buttons with a tap: the code goes in, the box does not take focus.
 await ev(`setActive('preview','#dev');{const i=${box};i.value='hi';i.focus();}`);
 await key('k',2);await sleep(250);
 await tap('#mirc-color-picker [data-format="^B"]');await sleep(200);
 ok('touch screen: Bold in the Ctrl+K picker with a tap — the code goes in, no focus in the message box',await ev(`${box}.value.includes('^B')&&document.activeElement.id!=='msg-input'&&!document.getElementById('mirc-color-picker')`),await ev(`({v:${box}.value,a:document.activeElement.id||document.activeElement.className})`));
 // From the keyboard: focus goes back to the message box.
 await ev(`{const i=${box};i.value='hi';i.focus();}`);
 await key('k',2);await sleep(250);
 await ev(`document.querySelector('#mirc-color-picker [data-format="^I"]').focus()`);
 await key('Enter');await sleep(200);
 ok('…from the keyboard (Enter on Italic): the code goes in and focus is back in the message box',await ev(`${box}.value.includes('^I')&&document.activeElement.id==='msg-input'`),await ev(`({v:${box}.value,a:document.activeElement.id||document.activeElement.className})`));
}
}

if(!ONLY||ONLY==='23'){
// ── 23. Seventeenth review (the Up/Down rows are in part 16): Bots' Save key with the connection
// down keeps the key ──
await load();
{
 await ev(`(()=>{const w=document.createElement('div');w.id='t-ai';w.innerHTML='<select data-ai="provider"><option value="openai">OpenAI</option></select><input id="ai-key-input" value="sk-test-123">';document.body.appendChild(w);})()`);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};ws={readyState:3,send(){}};_wsAuthed=false;saveAiKey()`);
 ok('Bots: Save key with the connection down keeps the key in the box and says it was not saved',await ev(`document.getElementById('ai-key-input').value==='sk-test-123'&&_toasts.some(t=>/not saved/.test(t))&&!_toasts.some(t=>/^Saving AI key/.test(t))`),await ev(`({v:document.getElementById('ai-key-input').value,t:_toasts})`));
 await ev(`showToast=_origToast;document.getElementById('t-ai').remove()`);
}
}

if(!ONLY||ONLY==='24'){
// ── 24. Eighteenth review: a set-aside draft keeps its chat (another chat asks before sending
// it there); Save bots only says saved when the server has it; read-out by the decryption result ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 const question=`[..._confirmDialogs].at(-1)`;
 await ev(`_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('L');historyIdx=-1;_histDraft=null;_histDrafts.length=0;
  window._sent=[];handleInput=async raw=>{_sent.push([active.target,raw]);return 'sent';};setActive('preview','alice')`);await sleep(200);
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:'private words for alice'});
 await key('ArrowUp');
 await ev(`${box}.select()`);await key('Backspace');
 // #dev opened meanwhile. (alice's encryption is not known here yet: words written there are
 // recalled only there — Up's rule, part 41; a plain chat's draft recalled elsewhere is asked
 // about, part 25.)
 await ev(`setActive('preview','#dev')`);await sleep(200);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);_origToast(t);};${box}.focus()`);
 await key('ArrowUp');
 const shownDev=await ev(`${box}.value`);
 ok('the private draft set aside in alice is not recalled in another chat (Up there shows that chat’s lines)',shownDev==='L',shownDev);
 // In alice it is. Carried to #dev by switching chats yourself, the box follows and Send sends
 // to the chat on screen, with no question (as it always has).
 await ev(`historyIdx=-1;_histShown=null;_histDraft=null;${box}.value='';setActive('preview','alice');${box}.focus()`);await sleep(200);
 await key('ArrowUp');
 const shownHere=await ev(`${box}.value`);
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(200);
 await key('Enter');await sleep(300);
 const asked=await ev(`!!${question}`);
 ok('…recalled in alice, then #dev opened by the user: Enter sends it to #dev, no question',shownHere==='private words for alice'&&!asked&&await ev(`_sent.length===1&&_sent[0][0]==='#dev'&&_sent[0][1]==='private words for alice'`),{shownHere,asked,s:await ev(`_sent`)});
 // Recalled in its own chat: no question.
 await ev(`_sent.length=0;inputHistory.length=0;inputHistory.push('L');historyIdx=-1;_histDraft=null;_histDrafts.length=0;setActive('preview','alice')`);await sleep(200);
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:'for alice again'});
 await key('ArrowUp');await ev(`${box}.select()`);await key('Backspace');
 await key('ArrowUp');await key('Enter');await sleep(300);
 ok('…recalled in its own chat it is sent with no question',await ev(`!${question}&&_sent.length===1&&_sent[0][0]==='alice'`),await ev(`({s:_sent,q:!!${question}})`));
 await ev(`showToast=_origToast;${box}.value='';historyIdx=-1;_histDraft=null;_histDrafts.length=0`);
 // Save bots: offline it says not saved and keeps the edits; online "Bots saved" waits for the server.
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:'{}'})`);await sleep(300);   // (the panel is drawn from the server's copy)
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:3,send(){}};_wsAuthed=false;saveBotConfig()`);
 ok('Save bots with the connection down: not saved, said so',await ev(`_toasts.some(t=>/NOT saved/.test(t))&&!_toasts.includes('Bots saved')`),await ev(`_toasts`));
 await ev(`_toasts=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;saveBotConfig()`);
 const sent=await ev(`({t:_toasts.slice(),f:_frames.map(f=>f.type)})`);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify(_botCfg||{}),req:_frames.find(f=>f.type==='save_bot_config')?.req})`);   // (the copy for this save: its id)
 ok('…connected: "Bots saved" only once the server sends its copy back',sent.f.includes('save_bot_config')&&!sent.t.includes('Bots saved')&&await ev(`_toasts.includes('Bots saved')`),{sent,after:await ev(`_toasts`)});
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
 // Read-out: a decrypted line that starts with a lock is read; a failed one is not.
 await ev(`window._origDec=window.e2eDecryptIncoming;window.e2eDecryptIncoming=async(from,target,txt)=>txt==='[e2edm2]ok'?{plaintext:'🔒 I locked the door',encrypted:true,reactionReady:true}:txt==='[e2edm2]bad'?{plaintext:'🔒 This message could not be decrypted.',encrypted:true}:{plaintext:txt,encrypted:false};
  window._origKR=E2E.keyReady;E2E.keyReady=true;setActive('preview','alice');_pendingLogs.clear();_processingLogs.clear();_a11yLive().textContent=''`);await sleep(2700);
 await ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'alice',from:'alice',text:'[e2edm2]ok',ts:Math.floor(Date.now()/1000),msg_id:998001});0`);await sleep(1500);
 const said1=await ev(`_a11yLive().textContent`);
 await ev(`_a11yLive().textContent=''`);
 await ev(`handleEvent({type:'irc_message',kind:'Privmsg',conn_id:'preview',target:'alice',from:'alice',text:'[e2edm2]bad',ts:Math.floor(Date.now()/1000),msg_id:998002});0`);await sleep(1500);
 const said2=await ev(`_a11yLive().textContent`);
 ok('a decrypted message that starts with a lock is read out; one that could not be decrypted is not',/I locked the door/.test(said1)&&!/could not be decrypted/.test(said2),{said1,said2});
 await ev(`window.e2eDecryptIncoming=_origDec;E2E.keyReady=_origKR`);
}
}

if(!ONLY||ONLY==='25'){
// ── 25. Nineteenth review: the "written in" question is a deliberate choice; the draft's chat
// stays with the text (edits, Up/Down, reload); Save bots is confirmed by its own id; a Signal
// line opened on a retry is read out ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 const q=`[..._confirmDialogs].at(-1)`;
 // (A draft from a plain chat: encryption known, and alice not encrypted. One from an encrypted
 // chat, or one whose encryption is not known, is never sent elsewhere: part 24.)
 const setup=`_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('L');historyIdx=-1;_histDraft=null;_histDrafts.length=0;_composerOrigin=null;
  if(window.E2E) E2E._krReceived=true;
  window._sent=[];handleInput=async raw=>{_sent.push([active.target,raw]);return 'sent';};setActive('preview','alice')`;
 const recallElsewhere=async()=>{
  await ev(setup);await sleep(200);
  await ev(`{const i=${box};i.value='';i.focus();}`);
  await send('Input.insertText',{text:'private words for alice'});
  await key('ArrowUp');await ev(`${box}.select()`);await key('Backspace');
  await ev(`setActive('preview','#dev')`);await sleep(200);
  await ev(`${box}.focus()`);await key('ArrowUp');
 };
 await recallElsewhere();
 await key('Enter');await sleep(700);
 const f1=await ev(`({q:!!${q},focus:document.activeElement.textContent})`);
 ok('the "written in" question starts on Don’t send',f1.q&&/Don.t send/.test(f1.focus),f1);
 await key('Enter');await sleep(300);
 ok('…an Enter there sends nothing (the draft stays)',await ev(`!_sent.length&&!${q}&&${box}.value==='private words for alice'`),await ev(`({s:_sent,q:!!${q},v:${box}.value})`));
 await ev(`${box}.focus()`);await key('Enter');await sleep(700);
 await key(' ');await sleep(300);
 ok('…nor a Space',await ev(`!_sent.length&&!${q}`));
 // A second Enter right away (the first opens the question) does not send either.
 await ev(`${box}.focus()`);await keyTwice('Enter');await sleep(700);
 ok('…two quick Enters send nothing',await ev(`!_sent.length`),await ev(`_sent`));
 await key('Escape');await sleep(300);
 // Only "Send here" itself sends.
 await ev(`${box}.focus()`);await key('Enter');await sleep(700);
 await key('Tab');await sleep(100);
 const f2=await ev(`document.activeElement.textContent`);
 await key('Enter');await sleep(300);
 ok('…Tab to Send here, Enter: sent here',/Send here/.test(f2)&&await ev(`_sent.length===1&&_sent[0][0]==='#dev'`),{f2,s:await ev(`_sent`)});
 // The draft's chat stays with the text through an edit and Up/Down.
 await recallElsewhere();
 await send('Input.insertText',{text:' x'});
 await key('ArrowUp');await key('ArrowDown');
 await key('Enter');await sleep(700);
 ok('an edited recalled draft, then Up and Down: sending here still asks',await ev(`!!${q}&&!_sent.length&&${box}.value==='private words for alice x'`),await ev(`({q:!!${q},s:_sent,v:${box}.value})`));
 await key('Tab');await key('Enter');await sleep(300);
 ok('…approved for #dev: sent there',await ev(`_sent.length===1&&_sent[0][0]==='#dev'`));
 // An approval is for the chat it named only.
 await recallElsewhere();
 await key('Enter');await sleep(700);
 await ev(`window._sent.length=0;handleInput=async raw=>{_sent.push([active.target,raw]);return 'keep';}`);
 await key('Tab');await key('Enter');await sleep(300);
 await ev(`setActive('preview','#lounge')`);await sleep(200);
 await ev(`${box}.focus()`);await key('Enter');await sleep(700);
 ok('approved for #dev (not sent), then #lounge opened by the user: the box follows and Enter sends there, no question',await ev(`!${q}&&_sent.some(x=>x[0]==='#lounge')`),await ev(`({q:${q}?.textContent||'',s:_sent})`));
 // Across an update reload the draft keeps the chat it was written in.
 await ev(`(async()=>{handleInput=async raw=>{_sent.push([active.target,raw]);return 'sent';};sessionStorage.removeItem('cryptirc_reload_draft');
  if(window.E2E){ E2E._krReceived=true; E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true; }})()`);await sleep(200);
 // (alice's draft recalled in #dev — not carried there by a chat switch, which would make it #dev's.)
 await recallElsewhere();
 await ev(`if(window.E2E){ E2E.keyReady=true; }`);
 // (The recalled draft, edited: it is the draft now, written in alice.)
 await ev(`${box}.focus()`);await send('Input.insertText',{text:' y'});
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 await click('#update-banner .ub-reload');
 let rec=null;
 for(let n=0;n<40&&!rec;n++){ await sleep(250); try{ rec=await ev(`JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null')`); }catch(_){} }
 ok('an update reload keeps the chat the draft was written in (a private draft stored sealed)',!!rec&&rec.o?.g==='alice'&&rec.g==='#dev'&&typeof rec.s==='string'&&!('v' in rec),rec);
}
await load();
{
 const box=`document.getElementById('msg-input')`;
 // …and puts it back with that chat: sending it here asks.
 await ev(`_chatAllowsPublicContent=()=>true;window._sent=[];handleInput=async raw=>{_sent.push([active.target,raw]);return 'sent';};
  sessionStorage.removeItem('cryptirc_reload_draft');_reloadDraft={c:'preview',g:'#dev',t:Date.now(),v:'private words for alice',o:{c:'preview',g:'alice'}};{const i=${box};i.value='';}
  _restoreReloadDraft('preview','#dev')`);await sleep(200);
 await ev(`${box}.focus()`);await key('Enter');await sleep(700);
 ok('…put back after the reload, sending it here asks',await ev(`${box}.value==='private words for alice'&&!!_confirmDialogs.length&&!_sent.length`),await ev(`({v:${box}.value,q:_confirmDialogs.length,s:_sent})`));
 await key('Escape');await sleep(300);
 // Save bots: a load reply or another device's copy does not confirm this save; its own does,
 // and edits made after sending stay.
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:'{}'})`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;saveBotConfig()`);
 const req=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
 await ev(`handleEvent({type:'bot_config',config:'{}'})`);await sleep(100);
 ok('Save bots: a load reply (no id) is not its confirmation',typeof req==='number'&&await ev(`!_toasts.includes('Bots saved')`),{req,t:await ev(`_toasts`)});
 await ev(`handleEvent({type:'bot_config',config:'{}',req:${JSON.stringify((req||0)+1000)}})`);await sleep(100);
 ok('…nor another device’s save',await ev(`!_toasts.includes('Bots saved')`));
 await ev(`document.getElementById('bot-master').classList.toggle('on')`);
 const edited=await ev(`document.getElementById('bot-master').classList.contains('on')`);
 await ev(`handleEvent({type:'bot_config',config:'{}',req:${JSON.stringify(req)}})`);await sleep(100);
 ok('…its own copy is: "Bots saved", and a change made after sending stays',await ev(`_toasts.includes('Bots saved')&&document.getElementById('bot-master').classList.contains('on')===${JSON.stringify(edited)}`),await ev(`({t:_toasts,on:document.getElementById('bot-master').classList.contains('on')})`));
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
 // A Signal line that arrived before it could be decrypted, opened later: read out, also when
 // it starts with a lock.
 await ev(`setActive('preview','alice');_pendingLogs.clear();_processingLogs.clear();_a11yLive().textContent=''`);await sleep(2700);
 await ev(`(()=>{const row={from:'alice',text:'🔒 Encrypted message.',kind:'privmsg',ts:Math.floor(Date.now()/1000),id:997001,encrypted:true,_dmHistoryWire:'[e2edm2]w1',_dmHistoryState:'locked'};
  window._origKR=E2E.keyReady;E2E.keyReady=true;getBuf('preview','alice').push(row);_livePendingSignalRows.add(row);applyHeldDmHistory('preview','alice','alice','[e2edm2]w1','🔒 I locked the door',false,true);})()`);await sleep(1500);
 ok('a Signal line opened on a retry that starts with a lock is read out',/I locked the door/.test(await ev(`_a11yLive().textContent`)),await ev(`_a11yLive().textContent`));
 await ev(`E2E.keyReady=_origKR`);
}
}

if(!ONLY||ONLY==='26'){
// ── 26. Twentieth review: Save bots ids are this tab's own; a pasted key survives a redraw ──
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:'{}'})`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;saveBotConfig()`);
 const req=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
 // Another tab numbers its saves too: its first save's copy is not this tab's confirmation.
 await ev(`handleEvent({type:'bot_config',config:'{}',req:1})`);await sleep(100);
 ok('Save bots: the id is this tab’s own (another tab’s first save does not confirm it)',typeof req==='number'&&req!==1&&await ev(`!_toasts.includes('Bots saved')`),{req,t:await ev(`_toasts`)});
 await ev(`handleEvent({type:'bot_config',config:'{}',req:${JSON.stringify(req)}})`);await sleep(100);
 ok('…its own copy confirms it',await ev(`_toasts.includes('Bots saved')`));
 // A key pasted (not saved yet) stays when the panel is redrawn from a reply.
 await ev(`{const k=document.getElementById('ai-key-input');if(k){k.value='sk-pasted-not-saved';}}`);
 const hasKey=await ev(`!!document.getElementById('ai-key-input')`);
 await ev(`handleEvent({type:'bot_config',config:'{}'})`);await sleep(300);
 ok('…a pasted API key stays when the panel is redrawn',hasKey&&await ev(`document.getElementById('ai-key-input')?.value==='sk-pasted-not-saved'`),await ev(`document.getElementById('ai-key-input')?.value`));
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
}
}

if(!ONLY||ONLY==='27'){
// ── 27. Twenty-first review: the whole space of a slow send × Up/Down/typing while it runs ×
// its outcome, checked against the rule (what was sent never stays behind as a draft; what was
// typed, and what was not sent, is never lost). Kinds: a typed draft; a recalled sent line (with a
// draft set aside); a recalled set-aside line (with a draft set aside). Each goes out two ways:
// through a slow send (stand-in) and through the real send with a slow translation (twenty-fifth
// review). The navigations include editing what Up showed while the draft is set aside, then
// Up/Down again (the edit kept, the draft set aside kept too). ──
await load();
{
 await ev(`window._realHandleInput=window._realHandleInput||handleInput;window._realTranslateOutgoing=window._realTranslateOutgoing||translateOutgoing;`);
 const box=`document.getElementById('msg-input')`;
 const kinds={
  typed:{sent:'S1',draft:null,setup:async()=>{ await send('Input.insertText',{text:'S1'}); }},
  recalledLine:{sent:'L',draft:'D1',setup:async()=>{ await send('Input.insertText',{text:'D1'}); await key('ArrowUp'); }},
  recalledKept:{sent:'K1',draft:'D1',setup:async()=>{
   await ev(`_histDrafts.push({value:'K1',start:2,end:2,held:null,user:currentUser,rev:-1,conv:{conn_id:'preview',target:'#dev'}})`);
   await send('Input.insertText',{text:'D1'}); await key('ArrowUp'); }},
 };
 // (sync: input history merged from another device while the send runs — entries added and moved.)
 const navs=[[],['up'],['down'],['up','down'],['down','up'],['up','down','up','down'],['up','up','down','down'],
  ['type'],['up','type'],['down','type'],['up','down','type'],['down','up','type'],
  ['sync','down','up'],['down','sync','up'],['up','sync','down'],['sync','up','down'],
  // (edited while the draft is set aside, then Up/Down again)
  ['up','type','up'],['up','type','up','down'],['up','type','up','up'],['up','type','up','up','down'],['up','type','down'],
  ['up','type','down','up'],['up','type','up','down','down'],['up','type','up','type'],['up','up','type','up'],
  ['up','type','up','sync'],['up','type','sync','up'],['down','type','up']];
 const bad=[];let runs=0;
 for(const via of ['slow','translated']) for(const [kind,k] of Object.entries(kinds)) for(const nav of navs) for(const outcome of ['sent','keep']){
  runs++;
  await ev(`setActive('preview','#dev');_chatAllowsPublicContent=()=>true;inputHistory.length=0;inputHistory.push('old','L');historyIdx=-1;_histDraft=null;_histDrafts.length=0;_composerOrigin=null;_heldSignalDraft=null;
   window._sent=[];window._release=null;window._outcome=${JSON.stringify(outcome)};
   if(${JSON.stringify(via)}==='slow'){
    handleInput=async raw=>{ _sent.push(raw); await new Promise(r=>_release=r); if(_outcome!=='keep') inputHistory.push(raw); return _outcome; };
   } else {
    // (The real send; only the translation is slow: refused, it keeps the draft.)
    handleInput=_realHandleInput; if(window.E2E) E2E._krReceived=true; ws={readyState:1,send:()=>{}}; _wsAuthed=true;
    translateOutgoing=async raw=>{ _sent.push(raw); await new Promise(r=>_release=r); return _outcome==='keep'?null:'Hallo '+raw; };
   }
   {const i=${box};i.value='';i.focus();}`);
  await k.setup();
  const before=await ev(`${box}.value`);
  await key('Enter');await sleep(80);
  for(const st of nav){
   if(st==='type') await send('Input.insertText',{text:'T'});
   else if(st==='sync') await ev(`inputHistory=_mergeInputHistory(['remote1','old','L'],inputHistory)`);
   else await key(st==='up'?'ArrowUp':'ArrowDown');
  }
  await ev(`_release&&_release()`);await sleep(150);
  const r=await ev(`({box:${box}.value,h:historyIdx,shownDraft:!!(historyIdx>=0&&_histShown?.draft),parked:_histDraft?.value??null,kept:_histDrafts.map(d=>d.value),hist:inputHistory.slice(),sent:_sent.slice()})`);
  const reach=[r.box,r.parked,...r.kept].filter(v=>typeof v==='string');
  const why=[];
  if(before!==k.sent) why.push('setup: the box held '+JSON.stringify(before));
  if(r.sent.length!==1) why.push('sent '+r.sent.length+' times');
  if(outcome==='sent'){
   // (Strict: the sent text is not in the box at all — not as the draft, nor as the very entry
   // recalled for the send shown again; these navigations only reach the entries already there.)
   if(r.box===k.sent) why.push('the sent line stayed in the box');
   if(r.kept.includes(k.sent)) why.push('the sent line is still kept as unsent');
  } else if(!reach.some(v=>v.includes(k.sent))&&!r.hist.includes(k.sent)) why.push('the line not sent was lost');   // (also kept when edited)
  if(nav.includes('type')&&!reach.some(v=>v.includes('T'))) why.push('typed text lost');
  if(k.draft&&!reach.some(v=>v.includes(k.draft))) why.push('the draft set aside was lost');
  if(why.length) bad.push({via,kind,nav:nav.join(',')||'-',outcome,why,r});
 }
 await ev(`handleInput=_realHandleInput;translateOutgoing=_realTranslateOutgoing`);
 ok(`slow send × Up/Down/typing while it runs × outcome (${runs} cases): what was sent never stays as a draft, nothing typed is lost`,!bad.length,bad.slice(0,6));
 // The reported case on its own: a recalled set-aside line sent, Down then Up while it runs.
 await ev(`inputHistory.length=0;inputHistory.push('old','L');historyIdx=-1;_histDraft=null;_histDrafts.length=0;_composerOrigin=null;
  _histDrafts.push({value:'K1',start:2,end:2,held:null,user:currentUser,rev:-1,conv:{conn_id:'preview',target:'#dev'}});
  window._sent=[];window._release=null;handleInput=async raw=>{ _sent.push(raw); await new Promise(r=>_release=r); inputHistory.push(raw); return 'sent'; };
  {const i=${box};i.value='';i.focus();}`);
 await key('ArrowUp');await key('Enter');await sleep(80);
 await key('ArrowDown');await key('ArrowUp');
 await ev(`_release&&_release()`);await sleep(150);
 ok('a recalled set-aside line sent, Down then Up while it runs: its text does not stay in the box',await ev(`${box}.value!=='K1'&&!_histDrafts.some(d=>d.value==='K1')`),await ev(`({v:${box}.value,h:historyIdx,k:_histDrafts.map(d=>d.value)})`));
 await ev(`${box}.value='';historyIdx=-1;_histDraft=null;_histDrafts.length=0;handleInput=async raw=>'sent'`);
}
// Bots: copies by the server's order; the shared copy of this tab's save is not "another tab".
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:'{}',rev:1})`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;`);
 await ev(`document.getElementById('bot-master').classList.toggle('on');saveBotConfig()`);
 const req=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
 const on=await ev(`document.getElementById('bot-master').classList.contains('on')`);
 const cfgOn=JSON.stringify(JSON.stringify({enabled:on}));
 // The shared copy of this save comes first, then its confirmation.
 await ev(`handleEvent({type:'bot_config',config:${cfgOn},rev:2})`);await sleep(100);
 await ev(`handleEvent({type:'bot_config',config:${cfgOn},req:${JSON.stringify(req)},rev:2})`);await sleep(100);
 ok('Save bots: the shared copy of this tab’s save is not announced as another tab’s change',await ev(`_toasts.includes('Bots saved')&&!_toasts.some(t=>/another tab|changed elsewhere/.test(t))`),await ev(`_toasts`));
 // An older copy arriving late does not replace the newer one.
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:${!on}}),rev:1})`);await sleep(100);
 ok('…a late copy older than the one shown is not applied',await ev(`document.getElementById('bot-master').classList.contains('on')===${JSON.stringify(on)}&&_botCfg.enabled===${JSON.stringify(on)}`));
 // Another tab changes the AI service while a key is pasted here: the key and service stay.
 await ev(`_toasts=[];{const k=document.getElementById('ai-key-input');if(k)k.value='sk-pasted';}window._provHere=document.querySelector('#bot-body [data-ai="provider"]')?.value`);
 const prov=await ev(`_provHere`);
 const other=prov==='anthropic'?'openai':'anthropic';
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:${on},ai:{provider:${JSON.stringify(other)}}}),rev:3})`);await sleep(300);
 ok('…another tab changes the AI service while a key is pasted: the key and the service shown stay, and the user is told',await ev(`document.getElementById('ai-key-input')?.value==='sk-pasted'&&document.querySelector('#bot-body [data-ai="provider"]')?.value===_provHere&&_toasts.some(t=>/another tab or device/.test(t))`),await ev(`({k:document.getElementById('ai-key-input')?.value,p:document.querySelector('#bot-body [data-ai="provider"]')?.value,t:_toasts})`));
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
}
}

if(!ONLY||ONLY==='28'){
// ── 28. Twenty-second review: Save bots in every arrival order of this tab's confirmation (C),
// the shared copy of the same save (S) and another tab's copy (O, newer or older). Each time:
// "Bots saved" once, the wait ends, the newest settings are shown, nothing of this tab's own is
// announced as another tab's. With edits made after saving, S never overwrites or is announced. ──
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;`);
 const perms=a=>a.length<=1?[a]:a.flatMap((x,i)=>perms([...a.slice(0,i),...a.slice(i+1)]).map(p=>[x,...p]));
 const bad=[];let n=0;
 for(const oAge of ['newer','older']) for(const order of perms(['C','S','O'])){
  n++;
  // A clean start: the panel drawn from the server's copy (rev 10, all off), then switched on and saved.
  await ev(`_botSaves=[];_botHeld=[];_botAppliedRev=0;_botOwnRevs.clear();_botConfirmedRev=null;_botConfirmedReq=0;_toasts.length=0;_frames.length=0;
   handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:10});`);await sleep(60);
  await ev(`document.getElementById('bot-master').classList.add('on');saveBotConfig();_toasts.length=0`);
  const req=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
  const mineCfg=JSON.stringify({enabled:true}), otherCfg=JSON.stringify({enabled:false,_from:'other'});
  const evs={C:{type:'bot_config',config:mineCfg,req,rev:12},S:{type:'bot_config',config:mineCfg,rev:12},O:{type:'bot_config',config:otherCfg,rev:oAge==='newer'?13:11}};
  for(const k of order) await ev(`handleEvent(${JSON.stringify(evs[k])})`);
  await sleep(60);
  const r=await ev(`({saved:_toasts.filter(t=>t==='Bots saved').length,waiting:_botSaves.some(s=>s.state==='wait'),other:_toasts.some(t=>/another tab/.test(t)),cfg:_botCfg,on:document.getElementById('bot-master').classList.contains('on')})`);
  const wantOn=oAge!=='newer';
  const why=[];
  if(r.saved!==1) why.push('"Bots saved" shown '+r.saved+' times');
  if(r.waiting) why.push('still waiting');
  if(r.cfg.enabled!==wantOn) why.push('settings kept: '+JSON.stringify(r.cfg));
  if(r.on!==wantOn) why.push('panel shows '+(r.on?'on':'off'));
  if(r.other) why.push('announced as another tab’s change');
  if(why.length) bad.push({oAge,order:order.join(''),why});
 }
 // Edited after saving (switched back, or another setting changed): this save's own copies
 // (either order) keep the edits and say nothing.
 for(const [editKind,order] of [['back',['C','S']],['back',['S','C']],['other',['C','S']],['other',['S','C']]]){
  n++;
  await ev(`_botSaves=[];_botHeld=[];_botAppliedRev=0;_botOwnRevs.clear();_botConfirmedRev=null;_botConfirmedReq=0;_toasts.length=0;_frames.length=0;
   handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:10});`);await sleep(60);
  await ev(`document.getElementById('bot-master').classList.add('on');saveBotConfig();_toasts.length=0`);
  const req=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
  await ev(editKind==='back'?`document.getElementById('bot-master').classList.remove('on')`
    :`document.querySelector('#bot-body [data-ai="respond_pm"]').classList.toggle('on');window._pmOn=document.querySelector('#bot-body [data-ai="respond_pm"]').classList.contains('on')`);   // (edited again after saving)
  const mineCfg=JSON.stringify({enabled:true});
  const evs={C:{type:'bot_config',config:mineCfg,req,rev:12},S:{type:'bot_config',config:mineCfg,rev:12}};
  for(const k of order) await ev(`handleEvent(${JSON.stringify(evs[k])})`);
  await sleep(60);
  const r=await ev(`({saved:_toasts.filter(t=>t==='Bots saved').length,other:_toasts.some(t=>/another tab|another device|changed elsewhere/.test(t)),on:document.getElementById('bot-master').classList.contains('on'),pm:document.querySelector('#bot-body [data-ai="respond_pm"]')?.classList.contains('on'),pmWas:window._pmOn})`);
  const why=[];
  if(r.saved!==1) why.push('"Bots saved" shown '+r.saved+' times');
  if(r.other) why.push('its own copy announced as another tab’s change');
  if(editKind==='back'&&r.on) why.push('the edit made after saving was overwritten');
  if(editKind==='other'&&r.pm!==r.pmWas) why.push('the edit made after saving was overwritten');
  if(why.length) bad.push({edited:editKind,order:order.join(''),why});
 }
 ok(`Save bots: every arrival order of its confirmation, its shared copy and another tab’s copy (${n} cases)`,!bad.length,bad);
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
}
}

if(!ONLY||ONLY==='29'){
// ── 29. Twenty-third review: a Save bots waiting when the connection drops; highlight-word
// remove buttons (the sync-during-send rows are in the part-27 table) ──
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:10})`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;
  document.getElementById('bot-master').classList.add('on');saveBotConfig();_toasts.length=0;`);
 // The connection drops and comes back (a new sign-in): the old confirmation can never come.
 await ev(`try{ handleEvent({type:'auth_ok',username:'demo'}); }catch(_){}`);await sleep(150);
 const told=await ev(`_toasts.some(t=>/not confirmed|before the save was confirmed/.test(t))&&!_botSaves.some(s=>s.state==='wait')`);
 // Still open with the edit: a load after reconnecting does not replace it.
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:1})`);await sleep(150);
 const kept=await ev(`document.getElementById('bot-master').classList.contains('on')`);
 ok('Save bots then a dropped connection: the wait ends and the user is told the save is unconfirmed; a later load keeps the edit',told&&kept,{told,kept,t:await ev(`_toasts`)});
 // Reopened: the panel loads (it is not stuck waiting for the old confirmation).
 await ev(`closeBotPanel();showBotPanel()`);await sleep(200);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:true}),rev:2})`);await sleep(300);
 ok('…reopened, the panel shows the loaded settings',await ev(`!!document.getElementById('bot-master')&&!/Loading/.test(document.getElementById('bot-body').textContent.slice(0,40))`));
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
 // Highlight words: each remove button says which word; removing moves focus on.
 await ev(`localStorage.setItem('cryptirc_highlight_words',JSON.stringify(['alpha','beta','gamma']));showNotifModal()`);await sleep(300);
 const labels=await ev(`[...document.querySelectorAll('#highlight-tags .hl-tag-x')].map(b=>b.getAttribute('aria-label'))`);
 ok('highlight words: each remove button is named for its word',JSON.stringify(labels)===JSON.stringify(['Remove alpha','Remove beta','Remove gamma']),labels);
 await ev(`document.querySelector('#highlight-tags .hl-tag-x[data-hl-word="beta"]').focus()`);
 await key('Enter');await sleep(150);
 const f1=await ev(`document.activeElement.getAttribute('aria-label')`);
 await key('Enter');await sleep(150);
 const f2=await ev(`document.activeElement.getAttribute('aria-label')`);
 await key('Enter');await sleep(150);
 const f3=await ev(`document.activeElement.id`);
 ok('…removing one moves focus to the next (the one before at the end), then to the word field',f1==='Remove gamma'&&f2==='Remove alpha'&&f3==='notif-highlight-input'&&await ev(`!getHighlightWords().length`),{f1,f2,f3});
 await ev(`closeNotifModal()`);
}
}

if(!ONLY||ONLY==='30'){
// ── 30. Twenty-fourth review: Save bots twice, unconfirmed, keeps the edits; AI key saves are
// confirmed one by one (Translation and Bots) ──
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:10})`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;
  document.getElementById('bot-master').classList.add('on');saveBotConfig();saveBotConfig();`);
 // Neither save is confirmed: the connection drops; then a copy is loaded.
 await ev(`try{ handleEvent({type:'auth_ok',username:'demo'}); }catch(_){}`);await sleep(150);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:1})`);await sleep(200);
 ok('Save bots pressed twice, neither confirmed, then the connection drops: a loaded copy does not replace the edits',await ev(`document.getElementById('bot-master').classList.contains('on')`));
 await ev(`closeBotPanel()`);
 // Translation: replacing a key (one is saved already) — the field keeps the new key until this
 // very save is confirmed; a list from elsewhere does not say "saved"; a drop says unconfirmed.
 await ev(`window._aiKeysSet=['deepseek'];openTranslationPanel(null)`);await sleep(300);
 await ev(`(()=>{const f=translationFields();f.provider.value='deepseek';f.provider.dispatchEvent(new Event('change',{bubbles:true}));f.credential.value='sk-new-replacement';})()`);await sleep(150);
 await ev(`_frames.length=0;_wsAuthed=true;saveTranslationCredential(false)`);await sleep(100);
 const sent=await ev(`({req:_frames.find(f=>f.type==='save_ai_key')?.req,field:translationFields().credential.value,notice:translationFields().notice.textContent})`);
 ok('Translation: saving a replacement key keeps it in the field and says "saving" (it is not confirmed yet)',typeof sent.req==='number'&&sent.field==='sk-new-replacement'&&!/saved\\./i.test(sent.notice),sent);
 await ev(`handleEvent({type:'ai_keys_set',providers:['deepseek']})`);await sleep(100);
 ok('…a key list from elsewhere (an old key exists) does not say "Credential saved"',await ev(`!/Credential saved/.test(translationFields().notice.textContent)&&translationFields().credential.value==='sk-new-replacement'`),await ev(`translationFields().notice.textContent`));
 await ev(`try{ handleEvent({type:'auth_ok',username:'demo'}); }catch(_){}`);await sleep(150);
 ok('…the connection drops: it says not confirmed, the key still in the field',await ev(`/Not confirmed/.test(translationFields().notice.textContent)&&translationFields().credential.value==='sk-new-replacement'`),await ev(`translationFields().notice.textContent`));
 await ev(`closeTranslationPanel();openTranslationPanel(null)`);await sleep(300);
 await ev(`(()=>{const f=translationFields();f.provider.value='deepseek';f.provider.dispatchEvent(new Event('change',{bubbles:true}));})()`);await sleep(150);
 ok('…reopened: not "Credential saved"',await ev(`!/Credential saved/.test(translationFields().notice.textContent)`),await ev(`translationFields().notice.textContent`));
 // Confirmed: saved, and the field empties.
 await ev(`translationFields().credential.value='sk-new-replacement';_frames.length=0;saveTranslationCredential(false)`);await sleep(100);
 const req2=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 await ev(`handleEvent({type:'ai_keys_set',providers:['deepseek'],req:${JSON.stringify(req2)}})`);await sleep(100);
 ok('…its own confirmation: "Credential saved." and the field empties',await ev(`/Credential saved/.test(translationFields().notice.textContent)&&!translationFields().credential.value`),await ev(`({n:translationFields().notice.textContent,v:translationFields().credential.value})`));
 await ev(`closeTranslationPanel()`);
 // Bots' key: the same.
 await ev(`(()=>{const b=document.getElementById('bot-body');if(b)b.innerHTML='';const w=document.createElement('div');w.id='t-ai2';w.innerHTML='<select data-ai="provider"><option value="openai">OpenAI</option></select><input id="ai-key-input" value="sk-bots-key">';document.body.appendChild(w);})()`);
 await ev(`_frames.length=0;_toasts.length=0;saveAiKey()`);
 const breq=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 const kept=await ev(`document.getElementById('ai-key-input').value==='sk-bots-key'`);
 await ev(`handleEvent({type:'ai_keys_set',providers:['openai'],req:${JSON.stringify(breq)}})`);await sleep(100);
 ok('Bots: the key stays in its field until its save is confirmed, then empties ("AI key saved")',typeof breq==='number'&&kept&&await ev(`!document.getElementById('ai-key-input').value&&_toasts.includes('AI key saved')`),{breq,kept,t:await ev(`_toasts`)});
 await ev(`showToast=_origToast;document.getElementById('t-ai2').remove()`);
}
}

if(!ONLY||ONLY==='31'){
// ── 31. Twenty-fifth review: two Bots saves in every order of their confirmations (c1 c2), their
// shared copies (S1 S2), another tab's copy (O: stored before, between or after the two saves) and
// a dropped connection (D, then a load L of whatever the server has). Save 1 turns the bots off,
// save 2 back on (the settings from before both). The latest choice is never replaced while it is
// unconfirmed; once confirmed the newest settings are shown; "Bots saved" once per confirmation;
// the drop is told when the newest save sent was unconfirmed; nothing is called another tab's. ──
await load();
{
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;`);
 // (The whole table runs in the page. The panel is drawn by a quick stand-in for its renderer —
 // the same contract: it shows the copy and that is the baseline — and a spread sample of the
 // cases runs again with the real renderer, which must give the same results.)
 const table=await ev(`(async()=>{
  const perms=a=>a.length<=1?[a]:a.flatMap((x,i)=>perms([...a.slice(0,i),...a.slice(i+1)]).map(p=>[x,...p]));
  const tick=()=>new Promise(r=>{const c=new MessageChannel();c.port1.onmessage=()=>setTimeout(r,0);c.port2.postMessage(0);});
  const master=()=>document.getElementById('bot-master'), pm=()=>document.querySelector('#bot-body [data-ai="respond_pm"]');
  const newModel=typeof _botSaves!=='undefined';
  const reset=()=>{
   if(newModel){ _botSaves=[]; _botOwnRevs.clear(); _botConfirmedRev=null; _botConfirmedReq=0; }
   else { _botSaveReq=0; _botOwnRev=null; _botQuietOnce=false; }
   _botHeld=[]; _botAppliedRev=0;
  };
  const waiting=()=>newModel?_botSaves.some(s=>s.state==='wait'):!!_botSaveReq;
  const realRender=_renderBotPanel;
  const quickRender=cfg=>{
   _botCfg=cfg||{};
   master().classList.toggle('on',!!_botCfg.enabled); pm().classList.toggle('on',_botCfg.ai?.respond_pm!==false);
   const j=_botPanelJson(); if(newModel) _botConfirmed=j; else { _botRendered=_botConfirmed=j; }
  };
  // Another tab's settings: off, and not answering in private messages.
  reset(); handleEvent({type:'bot_config',config:JSON.stringify({enabled:true}),rev:10}); await tick();
  const b0=JSON.stringify(_botCfg);
  master().classList.remove('on'); pm().classList.remove('on');
  const oJson=_botPanelJson();
  _renderBotPanel(JSON.parse(b0)); await tick();
  const specs=[];
  for(const withD of [false,true]) for(const order of perms(['s1','s2','c1','c2','S1','S2','O'].concat(withD?['D']:[]))){
   const p=Object.fromEntries(order.map((e,i)=>[e,i]));
   if(!(p.s1<p.s2&&p.s1<p.c1&&p.s1<p.S1&&p.s2<p.c2&&p.s2<p.S2)) continue;
   for(const oPos of ['before','between','after']){
    if(oPos==='between'&&p.O<p.s1||oPos==='after'&&p.O<p.s2) continue;
    // A save sent before the drop whose answers all come after it may never have reached the
    // server (and the second reaching it means the first did).
    const lost=i=>withD&&p['s'+i]<p.D&&p['c'+i]>p.D&&p['S'+i]>p.D;
    const reaches=lost(1)&&lost(2)?[[1,1],[1,0],[0,0]]:lost(1)?(p.s2<p.D?[[1,1]]:[[1,1],[0,1]]):lost(2)?[[1,1],[1,0]]:[[1,1]];
    for(const [r1,r2] of reaches) specs.push({withD,order,p,oPos,r1,r2});
   }
  }
  const run=async({withD,order,p,oPos,r1,r2},real)=>{
   const rev=oPos==='before'?{O:11,1:12,2:13}:oPos==='between'?{1:11,O:12,2:13}:{1:11,2:12,O:13};
   // (A clean start: the panel drawn afresh, then the server's copy of it.)
   reset(); _renderBotPanel(JSON.parse(b0)); if(real) await tick();
   _toasts.length=0; _frames.length=0;
   handleEvent({type:'bot_config',config:b0,rev:10}); if(real) await tick();
   const sent={}, copies=[{rev:10,cfg:b0}]; let p2=null;
   const reached={1:r1,2:r2};
   const delivered=e=>{ const i=e[1]; if(!reached[i]) return false; return e[0]==='S'||!withD||p[e]<p.D||p['s'+i]>p.D; };
   for(const e of order){
    if(e==='s1'||e==='s2'){
     if(e==='s1') master().classList.remove('on'); else master().classList.add('on');
     saveBotConfig(); const f=_frames.filter(f=>f.type==='save_bot_config').pop();
     sent[e[1]]={req:f.req,cfg:f.config}; if(e==='s2') p2=f.config;   // (the panel as sent)
    } else if(e==='O'){ handleEvent({type:'bot_config',config:oJson,rev:rev.O}); copies.push({rev:rev.O,cfg:oJson}); }
    else if(e==='D'){ try{ handleEvent({type:'auth_ok',username:'demo'}); }catch(_){} }
    else if(delivered(e)){ const i=e[1]; handleEvent({type:'bot_config',config:sent[i].cfg,rev:rev[i],...(e[0]==='c'?{req:sent[i].req}:{})}); copies.push({rev:rev[i],cfg:sent[i].cfg}); }
    if(real) await tick();
   }
   // After the drop the panel's next load: whatever the server has (the newest stored).
   const stored=[{rev:10,cfg:b0},{rev:rev.O,cfg:oJson}].concat(r1?[{rev:rev[1],cfg:sent[1].cfg}]:[]).concat(r2?[{rev:rev[2],cfg:sent[2].cfg}]:[]);
   const L=stored.reduce((a,b)=>b.rev>a.rev?b:a);
   if(withD){ handleEvent({type:'bot_config',config:L.cfg,rev:L.rev}); if(real) await tick(); }
   const wantPanel=delivered('c2')&&oPos==='after'?oJson:p2;
   const wantCfg=withD?L.cfg:copies.reduce((a,b)=>b.rev>a.rev?b:a).cfg;
   const lastBeforeD=withD?(p.s2<p.D?'2':p.s1<p.D?'1':null):null;
   const wantDrop=!!lastBeforeD&&p['c'+lastBeforeD]>p.D;
   const wantSaved=['c1','c2'].filter(delivered).length;
   const why=[];
   const panel=_botPanelJson();
   if(panel!==wantPanel) why.push('panel shows '+(panel===oJson?'the other tab’s settings':panel===p2?'the latest choice':JSON.parse(panel||'{}').enabled?'on':'off')+', wanted '+(wantPanel===oJson?'the other tab’s':'the latest choice'));
   if(JSON.stringify(_botCfg)!==wantCfg) why.push('latest known config is not the newest copy');
   const saved=_toasts.filter(t=>t==='Bots saved').length;
   if(saved!==wantSaved) why.push('"Bots saved" '+saved+'×, wanted '+wantSaved);
   const drop=_toasts.some(t=>/before the save was confirmed/.test(t));
   if(drop!==wantDrop) why.push(wantDrop?'the drop of an unconfirmed save was not told':'a drop was told with nothing unconfirmed');
   if(_toasts.some(t=>/another tab/.test(t))) why.push('called another tab’s change');
   if(waiting()) why.push('still waiting');
   return why;
  };
  const bad=[]; const results=[];
  _renderBotPanel=quickRender;
  try{ for(const sp of specs){ const why=await run(sp,false); results.push(why.join('; ')); if(why.length) bad.push({order:sp.order.join(' '),oPos:sp.oPos,reached:sp.r1+''+sp.r2,why}); } }
  finally{ _renderBotPanel=realRender; }
  // The sample with the real renderer: the same verdict, case by case.
  const differ=[]; let sampled=0;
  for(let i=0;i<specs.length;i+=131){ sampled++; const why=await run(specs[i],true); if(why.join('; ')!==results[i]) differ.push({order:specs[i].order.join(' '),oPos:specs[i].oPos,quick:results[i],real:why.join('; ')}); }
  const byReason={}; for(const b of bad) for(const w of b.why){ const k=w.replace(/\d+×, wanted \d+/,'n×'); byReason[k]=(byReason[k]||0)+1; }
  const lostChoice=bad.filter(b=>b.why.some(w=>/^panel shows/.test(w))).slice(0,3);
  return {n:specs.length,bad:bad.length,byReason,lostChoice,first:bad.slice(0,4),sampled,differ:differ.slice(0,4)};
 })()`);
 ok(`Save bots twice: every order of both confirmations, both shared copies, another tab’s copy and a dropped connection (${table.n} cases)`,table.bad===0,table);
 ok(`…the quick panel stand-in gives the real panel’s verdicts (${table.sampled} cases spread over the table)`,table.sampled>50&&!table.differ.length,table.differ);
 await ev(`try{closeBotPanel();}catch(_){}`);
 // Translation: Save key, then Save settings before the reply. The key save is kept: reopened,
 // the window shows it still saving (the key back in its field); a drop says not confirmed; a
 // refusal says why beside the key; the confirmation, with the window closed, is told.
 await ev(`window._toasts=[];showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;window._aiKeysSet=['deepseek'];`);
 const openDeepseek=async()=>{ await ev(`openTranslationPanel(null)`);await sleep(250);
  await ev(`(()=>{const f=translationFields();if(f.provider.value!=='deepseek'){f.provider.value='deepseek';f.provider.dispatchEvent(new Event('change',{bubbles:true}));}})()`);await sleep(150); };
 const view=()=>ev(`({field:translationFields().credential.value,state:translationFields().keyState.textContent,notice:translationFields().notice.textContent,toasts:_toasts.slice()})`);
 await openDeepseek();
 await ev(`translationFields().credential.value='sk-replacement';_frames.length=0;saveTranslationCredential(false)`);await sleep(100);
 const kreq=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 await ev(`document.querySelector('#translation-panel .translation-save').click()`);await sleep(250);
 const closed=await ev(`!document.getElementById('translation-panel').open&&_toasts.includes('Translation settings saved')`);
 await openDeepseek();
 const v1=await view();
 ok('Translation: Save key, then Save settings before the reply — reopened, the key is back in its field and it still says saving (not just "Saved in vault")',closed&&v1.field==='sk-replacement'&&/saving/i.test(v1.state)&&/Saving credential/.test(v1.notice),{closed,...v1});
 await ev(`closeTranslationPanel();_toasts.length=0`);
 await ev(`try{ handleEvent({type:'auth_ok',username:'demo'}); }catch(_){}`);await sleep(150);
 const told=await ev(`_toasts.some(t=>/Translation key was confirmed|before the Translation key/.test(t))`);
 await openDeepseek();
 const v2=await view();
 ok('…the connection drops while the window is closed: told, and reopened it says not confirmed beside the key (the key in its field)',told&&v2.field==='sk-replacement'&&/not confirmed/i.test(v2.state)&&/Not confirmed/.test(v2.notice),{told,...v2});
 // Saved again, refused by the server: the reason beside the key, not "Saving credential".
 await ev(`_frames.length=0;_wsAuthed=true;saveTranslationCredential(false)`);await sleep(100);
 const kreqR=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 // (Its refusal: the plain error with the wording, and the numbered one naming this save.)
 await ev(`handleEvent({type:'error',message:'AI key: the vault is locked'});handleEvent({type:'save_refused',what:'ai_key',message:'AI key: the vault is locked',req:${JSON.stringify(kreqR)}})`);await sleep(150);
 const v3=await view();
 ok('…an explicit refusal: the window says why, beside the key field, and no longer "Saving credential"',/not saved/i.test(v3.state)&&/the vault is locked/.test(v3.notice)&&!/Saving credential/.test(v3.notice)&&v3.field==='sk-replacement',v3);
 // Saved again, Save settings, then its confirmation arrives with the window closed: told.
 await ev(`_frames.length=0;_toasts.length=0;saveTranslationCredential(false)`);await sleep(100);
 const kreq2=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 await ev(`document.querySelector('#translation-panel .translation-save').click()`);await sleep(250);
 await ev(`handleEvent({type:'ai_keys_set',providers:['deepseek'],req:${JSON.stringify(kreq2)}})`);await sleep(100);
 await openDeepseek();
 const v4=await view();
 ok('…its confirmation with the window closed is told ("Translation key saved"); reopened, the field is empty and it says "Saved in vault"',v4.toasts.includes('Translation key saved')&&!v4.field&&v4.state==='Saved in vault',{kreq,kreq2,...v4});
 await ev(`closeTranslationPanel()`);
 // Bots and Translation key saves waiting together: a refusal is the older one's.
 await openDeepseek();
 await ev(`(()=>{const b=document.getElementById('bot-body');if(b)b.innerHTML='';const w=document.createElement('div');w.id='t-ai3';w.innerHTML='<select data-ai="provider"><option value="openai">OpenAI</option></select><input id="ai-key-input" value="sk-bots-key">';document.body.appendChild(w);})()`);
 await ev(`translationFields().credential.value='sk-t2';_frames.length=0;_toasts.length=0;saveTranslationCredential(false);saveAiKey()`);await sleep(100);
 const reqs=await ev(`_frames.filter(f=>f.type==='save_ai_key').map(f=>f.req)`);
 await ev(`handleEvent({type:'error',message:'AI key: store failed'});handleEvent({type:'save_refused',what:'ai_key',message:'AI key: store failed',req:${JSON.stringify(reqs[0])}})`);await sleep(100);
 const v5=await ev(`({t:translationFields().notice.textContent,bots:!!_aiKeyBotPending})`);
 await ev(`handleEvent({type:'error',message:'AI key: store failed'});handleEvent({type:'save_refused',what:'ai_key',message:'AI key: store failed',req:${JSON.stringify(reqs[1])}})`);await sleep(100);
 const v6=await ev(`({bots:!!_aiKeyBotPending,field:document.getElementById('ai-key-input').value})`);
 ok('…a Translation and a Bots key save waiting: each refusal goes to the save it names (Translation, then Bots — its key stays in the field)',/store failed/.test(v5.t)&&v5.bots&&!v6.bots&&v6.field==='sk-bots-key',{v5,v6});
 await ev(`closeTranslationPanel();document.getElementById('t-ai3').remove();showToast=_origToast`);
}
}

if(!ONLY||ONLY==='32'){
// ── 32. Twenty-sixth review: @nick suggestions complete only the word they were made for (the
// cursor moved: they go away); "Load older messages" is a button that keeps focus; removing the
// last highlight word by a touch tap does not focus the word field. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev')`);await sleep(200);
 await ev(`(()=>{const net=networks.find(n=>n.config.id==='preview');const ch=net.channels.find(c=>c.name.toLowerCase()==='#dev');window._namesWas=ch.names;ch.names=['Alice','Bob','Carol'];})();
   window._sent=[];window._realHI=window._realHI||handleInput;handleInput=async raw=>{_sent.push(raw);return 'keep';};`);
 const draft='@Alice please send the updated schedule to @Bo';
 const nacShown=()=>ev(`(()=>{const n=document.getElementById('nick-autocomplete');return n&&n.style.display!=='none'?[...n.querySelectorAll('.emoji-ac-item')].map(e=>e.textContent):null;})()`);
 const res={};
 for(const k of ['Tab','Enter']){
  await ev(`{const i=${box};i.value='';i.focus();_sent.length=0;}`);
  await send('Input.insertText',{text:draft});await sleep(100);
  const before=await nacShown();
  for(let n=0;n<3;n++) await key('ArrowLeft');
  await sleep(100);
  await key(k);await sleep(200);
  res[k]={before,...await ev(`({v:${box}.value,sent:_sent.slice()})`)};
 }
 ok('@nick: the list made for "@Bo", then the cursor moved before it — Tab and Enter leave the draft as it is',
  ['Tab','Enter'].every(k=>res[k].before?.includes('Bob')&&res[k].v===draft&&res[k].sent.every(s=>s===draft)),res);
 // (The check at completion itself: the cursor moved and the key comes before the list could follow.)
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:draft});await sleep(100);
 const raced=await ev(`(()=>{const i=${box};i.setSelectionRange(3,3);i.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true,cancelable:true}));return i.value;})()`);
 ok('…even with the key pressed before the list could follow the cursor: nothing replaced',raced===draft,raced);
 // Typed in the middle of the text: that word only is completed, the text after it stays.
 await ev(`{const i=${box};i.value='@Bo please';i.focus();i.setSelectionRange(3,3);}`);await sleep(80);
 await key('Backspace');await sleep(120);
 const mid0=await nacShown();
 await key('Tab');await sleep(120);
 const mid=await ev(`({v:${box}.value,c:${box}.selectionStart})`);
 ok('…a word completed in the middle of the text: only it is replaced (one space after it, the cursor there)',mid0?.includes('Bob')&&mid.v==='Bob please'&&mid.c===4,{mid0,mid});
 await ev(`handleInput=_realHI;(()=>{const net=networks.find(n=>n.config.id==='preview');const ch=net.channels.find(c=>c.name.toLowerCase()==='#dev');ch.names=_namesWas;})();${box}.value=''`);
 // "Load older messages": a real button; Enter asks for older lines; focus stays on it once drawn.
 await ev(`window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;renderChat()`);await sleep(150);
 const lb=await ev(`(()=>{const b=document.querySelector('#chat-area .load-more-btn');return b?{tag:b.tagName,tab:b.tabIndex}:null;})()`);
 ok('"Load older messages" is a button in the Tab order',lb?.tag==='BUTTON'&&lb.tab===0,lb);
 await ev(`document.querySelector('#chat-area .load-more-btn')?.focus()`);
 await key('Enter');await sleep(150);
 const asked=await ev(`_frames.some(f=>f.type==='get_logs'&&f.target==='#dev')`);
 await ev(`(async()=>{const b=getBuf('preview','#dev');const ts=(b[0]?.ts||Math.floor(Date.now()/1000))-3600;await prependLogs('preview','#dev',[{id:0,ts,from:'Zed',text:'an older line here',kind:b[0]?.kind||'privmsg'}]);})()`);await sleep(200);
 const after=await ev(`({older:document.getElementById('chat-area').textContent.includes('an older line here'),focus:document.activeElement?.classList?.contains('load-more-btn')&&document.activeElement.isConnected,label:document.activeElement?.textContent})`);
 ok('…Enter on it asks for older lines, and once they are drawn the focus is still on it',asked&&after.older&&after.focus,{asked,...after});
 // Highlight words: the last one removed by a touch tap — the word field is not focused (that
 // would open a phone's keyboard); from the keyboard it still is.
 await ev(`localStorage.setItem('cryptirc_highlight_words',JSON.stringify(['solo']));showNotifModal()`);await sleep(300);
 await ev(`document.querySelector('#highlight-tags .hl-tag-x').focus()`);
 await tap('#highlight-tags .hl-tag-x');await sleep(200);
 const t1=await ev(`({words:getHighlightWords(),active:document.activeElement?.id||document.activeElement?.tagName})`);
 ok('removing the last highlight word with a touch tap does not focus the word field',!t1.words.length&&t1.active!=='notif-highlight-input',t1);
 await ev(`localStorage.setItem('cryptirc_highlight_words',JSON.stringify(['solo']));renderHighlightTags();document.querySelector('#highlight-tags .hl-tag-x').focus()`);
 await key('Enter');await sleep(150);
 const t2=await ev(`({words:getHighlightWords(),active:document.activeElement?.id})`);
 ok('…removed from the keyboard, focus goes on to the word field',!t2.words.length&&t2.active==='notif-highlight-input',t2);
 await ev(`closeNotifModal()`);
}
}

if(!ONLY||ONLY==='33'){
// ── 33. Twenty-seventh review: every suggestion list of the message box (:emoji, #channel, @nick,
// /command) completes only the word it was made for — the cursor moved or the text changed by
// other means: the list goes away and nothing is replaced; Tab completion works on the word at
// the cursor; a refusal of another device's save is not this tab's. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev')`);await sleep(200);
 await ev(`(()=>{const net=networks.find(n=>n.config.id==='preview');const ch=net.channels.find(c=>c.name.toLowerCase()==='#dev');window._namesWas=ch.names;ch.names=['Alice','Bob','Carol'];})();
   window._sent=[];window._realHI=window._realHI||handleInput;handleInput=async raw=>{_sent.push(raw);return 'keep';};`);
 const shown=id=>ev(`(()=>{const n=document.getElementById(${JSON.stringify(id)});return n&&n.style.display!=='none'&&n.children.length?[...n.children].map(e=>e.textContent):null;})()`);
 const lists=[
  {name:':emoji',id:'emoji-autocomplete',draft:'Note: please send the updated schedule :smi',left:4},
  {name:'#channel',id:'chan-autocomplete',draft:'meet in #lo or #mu',left:7},
  {name:'@nick',id:'nick-autocomplete',draft:'@Alice please send the updated schedule to @Bo',left:3},
 ];
 const res=[];
 for(const L of lists) for(const k of ['Tab','Enter']){
  await ev(`{const i=${box};i.value='';i.focus();_sent.length=0;}`);
  await send('Input.insertText',{text:L.draft});await sleep(100);
  const before=await shown(L.id);
  for(let n=0;n<L.left;n++) await key('ArrowLeft');
  await sleep(100);
  await key(k);await sleep(200);
  const r=await ev(`({v:${box}.value,sent:_sent.slice()})`);
  if(!before||r.v!==L.draft||!r.sent.every(x=>x===L.draft)) res.push({list:L.name,key:k,before,...r});
 }
 ok('each suggestion list (:emoji, #channel, @nick), the cursor moved before its word: Tab and Enter leave the draft as it is',!res.length,res);
 // The key pressed before the list could follow the cursor: the completion checks the word itself.
 const raced=[];
 for(const L of lists){
  await ev(`{const i=${box};i.value='';i.focus();}`);
  await send('Input.insertText',{text:L.draft});await sleep(100);
  const v=await ev(`(()=>{const i=${box};const p=i.value.length-${L.left};i.setSelectionRange(p,p);i.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true,cancelable:true}));return i.value;})()`);
  if(v!==L.draft) raced.push({list:L.name,v});
 }
 // /commands: the list is for the whole box; the box set to other text by other means (a draft
 // put back) is not replaced by a command.
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:'/jo'});await sleep(100);
 const slashBefore=await shown('slash-autocomplete');
 const slashV=await ev(`(()=>{const i=${box};i.value='/c';i.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true,cancelable:true}));return i.value;})()`);
 if(!slashBefore||slashV!=='/c') raced.push({list:'/command',before:!!slashBefore,v:slashV});
 ok('…even with Tab pressed before the list could follow (the cursor moved, or the box set to other text): nothing replaced',!raced.length,raced);
 // A word completed in the middle of the text: only it is replaced, the text after it stays.
 const mids=[];
 await ev(`{const i=${box};i.value=':smi please';i.focus();i.setSelectionRange(4,4);}`);await sleep(80);
 await key('Backspace');await sleep(120);
 const em=await ev(`EMOJIS.filter(e=>e.n.includes('sm'))[0]?.e`);
 await key('Tab');await sleep(120);
 const m1=await ev(`({v:${box}.value,c:${box}.selectionStart})`);
 if(m1.v!==em+' please'||m1.c!==em.length) mids.push({list:':emoji',want:em+' please',...m1});
 await ev(`{const i=${box};i.value='#lo please';i.focus();i.setSelectionRange(3,3);}`);await sleep(80);
 await key('Backspace');await sleep(120);
 await key('Tab');await sleep(120);
 const m2=await ev(`({v:${box}.value,c:${box}.selectionStart})`);
 if(m2.v!=='#lounge please'||m2.c!==8) mids.push({list:'#channel',...m2});
 ok('…a word completed in the middle of the text: only it is replaced (the cursor after it)',!mids.length,mids);
 // Tab completion (no list): the word at the cursor, never the last word of the box.
 await ev(`{const i=${box};i.value='Al and bo';i.focus();i.setSelectionRange(2,2);}`);await sleep(80);
 await key('Tab');await sleep(120);
 const t1=await ev(`({v:${box}.value,c:${box}.selectionStart})`);
 await ev(`{const i=${box};i.value='hey Al';i.focus();i.setSelectionRange(6,6);}`);await sleep(80);
 await key('Tab');await sleep(120);
 const t2=await ev(`({v:${box}.value,c:${box}.selectionStart})`);
 ok('Tab completion completes the word at the cursor (in the middle of the text too), not the last word of the box',t1.v==='Alice and bo'&&t1.c===5&&t2.v==='hey Alice '&&t2.c===10,{t1,t2});
 await ev(`handleInput=_realHI;(()=>{const net=networks.find(n=>n.config.id==='preview');const ch=net.channels.find(c=>c.name.toLowerCase()==='#dev');ch.names=_namesWas;})();${box}.value=''`);
 // Refusals: one for another device's save (a plain error, or a numbered refusal with another
 // id) changes nothing here; this tab's own reply still counts.
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;window._aiKeysSet=['deepseek'];`);
 await ev(`openTranslationPanel(null)`);await sleep(250);
 await ev(`(()=>{const f=translationFields();if(f.provider.value!=='deepseek'){f.provider.value='deepseek';f.provider.dispatchEvent(new Event('change',{bubbles:true}));}})()`);await sleep(150);
 await ev(`translationFields().credential.value='sk-valid-key';_frames.length=0;saveTranslationCredential(false)`);await sleep(100);
 const kr=await ev(`_frames.find(f=>f.type==='save_ai_key')?.req`);
 await ev(`handleEvent({type:'error',message:'AI key: the vault is locked'});handleEvent({type:'save_refused',what:'ai_key',message:'AI key: the vault is locked',req:${JSON.stringify(kr)}+7})`);await sleep(120);
 const a1=await ev(`({notice:translationFields().notice.textContent,state:translationFields().keyState.textContent})`);
 await ev(`handleEvent({type:'ai_keys_set',providers:['deepseek'],req:${JSON.stringify(kr)}})`);await sleep(120);
 const a2=await ev(`translationFields().notice.textContent`);
 ok('Translation: another device’s refusal does not mark this tab’s key save refused; its own confirmation says saved',/Saving credential/.test(a1.notice)&&!/not saved/i.test(a1.state)&&/Credential saved/.test(a2),{kr,a1,a2});
 await ev(`closeTranslationPanel()`);
 await ev(`showBotPanel()`);await sleep(300);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:false}),rev:10})`);await sleep(200);
 await ev(`_frames.length=0;_toasts.length=0;document.getElementById('bot-master').classList.add('on');saveBotConfig()`);
 const br=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
 await ev(`handleEvent({type:'error',message:'Bot config rejected: bad'});handleEvent({type:'save_refused',what:'bot_config',message:'Bot config rejected: bad',req:${JSON.stringify(br)}+3})`);await sleep(120);
 const b1=await ev(`_botSaves.some(s=>s.req===${JSON.stringify(br)}&&s.state==='wait')`);
 await ev(`handleEvent({type:'bot_config',config:JSON.stringify({enabled:true}),req:${JSON.stringify(br)},rev:11})`);await sleep(150);
 const b2=await ev(`({saved:_toasts.includes('Bots saved'),waiting:_botSaves.length,on:document.getElementById('bot-master').classList.contains('on')})`);
 ok('Bots: another device’s refusal leaves this tab’s save waiting; its own confirmation then says saved',b1&&b2.saved&&!b2.waiting&&b2.on,{br,b1,b2});
 // This tab's own numbered refusal is its save's.
 await ev(`_frames.length=0;_toasts.length=0;document.getElementById('bot-master').classList.remove('on');saveBotConfig()`);
 const br2=await ev(`_frames.find(f=>f.type==='save_bot_config')?.req`);
 await ev(`handleEvent({type:'error',message:'Bot config rejected: bad'});handleEvent({type:'save_refused',what:'bot_config',message:'Bot config rejected: bad',req:${JSON.stringify(br2)}})`);await sleep(120);
 ok('…its own numbered refusal is its save’s (no longer waiting; the choice kept in the panel)',await ev(`_botSaves.some(s=>s.req===${JSON.stringify(br2)}&&s.state==='refused')&&!document.getElementById('bot-master').classList.contains('on')`));
 await ev(`showToast=_origToast;try{closeBotPanel();}catch(_){}`);
}
}

if(!ONLY||ONLY==='34'){
// ── 34. Twenty-eighth review: a fresh browser reads no message out before it knows the saved
// read-out switch; a category of the emoji picker takes keyboard focus to its first emoji. ──
await load();
{
 const live=()=>ev(`document.getElementById('a11y-live')?.textContent||''`);
 // A fresh browser (no copy of the settings here) after signing in: the server's answer is awaited.
 const fresh=async()=>{
  await ev(`localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');invalidateAppearCache();try{handleEvent({type:'auth_ok',username:'demo'});}catch(_){}`);
  await sleep(150);
  await ev(`_pendingLogs.clear();_a11yAnnounce.quietUntil=0;_a11yAnnounce.queue=[];_a11yAnnounce.last=0;_a11yLive().textContent=''`);
 };
 const say=text=>ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:'Maya',text:${JSON.stringify(text)},kind:'privmsg',id:Math.floor(Math.random()*1e9)})`);
 // Control: the server says nothing is saved — read-out is on by default.
 await fresh();
 await ev(`handleEvent({type:'appearance',settings:''})`);
 await say('first line, nothing saved');await sleep(900);
 const c1=await live();
 // The saved "off" is slow to come: nothing is read out meanwhile, nor after it.
 await fresh();await sleep(2700);
 await say('private line before the settings');await sleep(900);
 const before=await live();
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:false,_ks:{srAnnounce:Date.now()}})})`);
 await say('private line after the settings');await sleep(900);
 const after=await live();
 ok('fresh browser: no message is read out before the saved read-out switch (or "nothing saved") arrives; a saved "off" then holds',
  c1.includes('first line, nothing saved')&&!before.includes('before the settings')&&!after.includes('after the settings'),{c1,before,after});
 // A browser holding the switch "on" reads out once this connection's answer has come (part 35:
 // not before it — read-out may have been turned off elsewhere meanwhile).
 await ev(`localStorage.setItem('cryptirc_appear',JSON.stringify({srAnnounce:true}));invalidateAppearCache();try{handleEvent({type:'auth_ok',username:'demo'});}catch(_){}`);await sleep(150);
 await ev(`_pendingLogs.clear();_a11yAnnounce.quietUntil=0;_a11yAnnounce.queue=[];_a11yAnnounce.last=0;_a11yLive().textContent='';handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:true})})`);
 await say('line with the switch kept here');await sleep(900);
 ok('…a browser holding the switch reads out once the answer has come',(await live()).includes('switch kept here'),await live());
 // Emoji picker of the message box: a category chosen from the keyboard moves focus to its first
 // emoji; after a touch tap focus stays.
 await ev(`document.getElementById('emoji-btn').focus()`);
 await key('Enter');
 for(let i=0;i<40&&!(await ev(`!!document.querySelector('#reaction-picker .rp-tabs [data-go="1"]')&&!!document.querySelector('#reaction-picker section[data-group="1"] .rp-emoji')`));i++) await sleep(100);
 await ev(`document.querySelector('#reaction-picker .rp-tabs [data-go="1"]').focus()`);
 await key('Enter');await sleep(150);
 const k1=await ev(`(()=>{const a=document.activeElement;return {emoji:a?.classList?.contains('rp-emoji'),section:a?.closest('section')?.dataset.group,first:a===document.querySelector('#reaction-picker section[data-group="1"] .rp-emoji')};})()`);
 ok('emoji picker: a category chosen from the keyboard moves focus to its first emoji',k1.emoji&&k1.first,k1);
 await ev(`document.querySelector('#reaction-picker .rp-tabs [data-go="2"]').focus()`);
 await tap('#reaction-picker .rp-tabs [data-go="2"]');await sleep(150);
 const t1=await ev(`(()=>{const a=document.activeElement;return {emoji:!!a?.classList?.contains('rp-emoji'),go:a?.dataset?.go};})()`);
 ok('…after a touch tap focus does not move into the emoji',!t1.emoji,t1);
 await key('Escape');await sleep(150);
}
}

if(!ONLY||ONLY==='35'){
// ── 35. Twenty-ninth review: a returning browser with read-out "on" kept here reads nothing out
// before this connection's settings answer (it may have been turned off elsewhere); a local "off"
// holds at once. Shift+Tab from a category's first emoji goes back to its category button. ──
await load();
{
 const live=()=>ev(`_a11yLive().textContent||''`);
 const say=text=>ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:'Maya',text:${JSON.stringify(text)},kind:'privmsg',id:Math.floor(Math.random()*1e9)})`);
 const back=async local=>{
  await ev(`localStorage.setItem('cryptirc_appear',${JSON.stringify(JSON.stringify(local))});localStorage.removeItem('cryptirc_appear_pending');invalidateAppearCache();try{handleEvent({type:'auth_ok',username:'demo'});}catch(_){}`);
  await sleep(150);
  await ev(`_pendingLogs.clear();_a11yAnnounce.quietUntil=0;_a11yAnnounce.queue=[];_a11yAnnounce.last=0;_a11yLive().textContent=''`);
 };
 // "On" kept here from before; turned off on another device meanwhile; the answer is slow.
 await back({srAnnounce:true,_ks:{srAnnounce:1000}});await sleep(2700);
 await say('private before the answer');await sleep(900);
 const r1=await live();
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:false,_ks:{srAnnounce:Date.now()}})})`);
 await say('private after the answer');await sleep(900);
 const r2=await live();
 ok('returning browser with "on" kept here: nothing read out before this connection’s answer, and the saved "off" then holds',!r1.includes('before the answer')&&!r2.includes('after the answer'),{r1,r2,on:await ev(`loadAppearance().srAnnounce`)});
 // Control: the answer says "on" — read out from then on.
 await back({srAnnounce:true,_ks:{srAnnounce:1000}});
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:true,_ks:{srAnnounce:1000}})})`);
 await say('read after an answer of on');await sleep(900);
 const r3=await live();
 // "Off" kept here: holds at once, before any answer.
 await back({srAnnounce:false,_ks:{srAnnounce:Date.now()}});
 await say('private with off kept here');await sleep(900);
 const r4=await live();
 ok('…the answer "on" reads out from then on; an "off" kept here holds at once',r3.includes('answer of on')&&!r4.includes('off kept here'),{r3,r4});
 await ev(`localStorage.removeItem('cryptirc_appear');invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
 // Emoji picker: Shift+Tab from the first emoji of a later category goes to its category button.
 await ev(`document.getElementById('emoji-btn').focus()`);
 await key('Enter');
 for(let i=0;i<40&&!(await ev(`!!document.querySelector('#reaction-picker .rp-tabs [data-go="3"]')&&!!document.querySelector('#reaction-picker section[data-group="3"] .rp-emoji')`));i++) await sleep(100);
 await ev(`document.querySelector('#reaction-picker .rp-tabs [data-go="3"]').focus()`);
 await key('Enter');await sleep(150);
 const f0=await ev(`document.activeElement===document.querySelector('#reaction-picker section[data-group="3"] .rp-emoji')`);
 await key('Tab',8);await sleep(100);
 const f1=await ev(`document.activeElement?.dataset?.go??(document.activeElement?.closest?.('section')?.dataset.group+':emoji')`);
 // (From an emoji further on, Shift+Tab is the emoji before it, as usual.)
 await ev(`document.querySelectorAll('#reaction-picker section[data-group="3"] .rp-emoji')[2].focus()`);
 await key('Tab',8);await sleep(100);
 const f2=await ev(`document.activeElement===document.querySelectorAll('#reaction-picker section[data-group="3"] .rp-emoji')[1]`);
 ok('emoji picker: Shift+Tab from the first emoji of a category goes back to its category button (from a later emoji, to the one before)',f0&&f1==='3'&&f2,{f0,f1,f2});
 await key('Escape');await sleep(150);
 // GIF results closed with ×: the search words stay in the box (as with Escape), the cursor there.
 await ev(`setActive('preview','#dev');_gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;_lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;
  giphyFetchList=async()=>[{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];
  {const i=document.getElementById('msg-input');i.value='';i.focus();}`);await sleep(100);
 await send('Input.insertText',{text:'/gif cats'});
 for(let i=0;i<30&&!(await ev(`document.getElementById('giphy-picker')?.classList.contains('open')`));i++) await sleep(100);
 const gOpen=await ev(`document.getElementById('giphy-picker')?.classList.contains('open')`);
 await click('#giphy-picker .giphy-close-btn');await sleep(300);
 const g=await ev(`({v:document.getElementById('msg-input').value,open:document.getElementById('giphy-picker').classList.contains('open'),focus:document.activeElement?.id})`);
 ok('GIF results closed with ×: the search words stay in the box and the results close',gOpen&&g.v==='/gif cats'&&!g.open&&g.focus==='msg-input',{gOpen,...g});
 await ev(`document.getElementById('msg-input').value=''`);
}
}

if(!ONLY||ONLY==='36'){
// ── 36. Thirtieth review: an Appearance save the server could not store stays waiting here — it
// carries its request id, its numbered refusal changes nothing confirmed, and it goes out again
// after reconnecting (the server's older copy does not undo it). ──
await load();
{
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};localStorage.removeItem('cryptirc_appear_pending')`);
 await ev(`showNotifModal()`);await sleep(300);
 await click('#a-sr-announce');await sleep(100);
 const sent=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>({req:f.req,off:JSON.parse(f.settings).srAnnounce===false}))`);
 const req=sent[sent.length-1]?.req;
 const msg='Appearance not saved: the server could not store it (disk full). The change stays on this device and is sent again when you reconnect.';
 await ev(`handleEvent({type:'error',message:${JSON.stringify(msg)}});handleEvent({type:'save_refused',what:'appearance',message:${JSON.stringify(msg)},req:${JSON.stringify(req)}})`);await sleep(100);
 const after=await ev(`({off:loadAppearance().srAnnounce===false,pending:!!JSON.parse(localStorage.getItem('cryptirc_appear_pending')||'null')?.keys?.srAnnounce,told:_toasts.some(t=>/Appearance not saved/.test(t))})`);
 ok('Appearance save refused (not stored): it carried its request id; read-out stays off here, the change still waiting, the user told',typeof req==='number'&&sent[sent.length-1].off&&after.off&&after.pending&&after.told,{sent,after});
 // Reconnect: the server's older copy (read-out on) comes back; the waiting change goes out again.
 await ev(`frames_.length=0;handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({...APPEAR_DEFAULTS,srAnnounce:true,_ts:1,_ks:{srAnnounce:1}})})`);await sleep(150);
 const again=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>({req:f.req,off:JSON.parse(f.settings).srAnnounce===false}))`);
 ok('…after reconnecting it goes out again (numbered), and the server’s older copy does not turn read-out back on',again.length>0&&again.every(f=>f.off&&typeof f.req==='number'&&f.req!==req)&&await ev(`loadAppearance().srAnnounce===false&&!a11yAnnouncementsOn()`),{again});
 // Stored this time: the server's copy confirms it.
 await ev(`handleEvent({type:'appearance',settings:localStorage.getItem('cryptirc_appear')})`);await sleep(100);
 ok('…its stored copy then confirms it (nothing waiting any more)',await ev(`!localStorage.getItem('cryptirc_appear_pending')`));
 await ev(`saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear_pending');closeNotifModal();showToast=_origToast`);
}
}

if(!ONLY||ONLY==='37'){
// ── 37. Thirty-first review: the browser's storage refusing the settings (full) never takes them
// back to an older value — the server's read-out "off" holds in the page, and what waits to be
// read out is dropped. ──
await load();
{
 const live=()=>ev(`_a11yLive().textContent||''`);
 const say=text=>ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:'Maya',text:${JSON.stringify(text)},kind:'privmsg',id:Math.floor(Math.random()*1e9)})`);
 // (The page's own setItem is a wrapper on localStorage itself: the refusal goes in front of it.)
 const full=`window._realSetItem=window._realSetItem||localStorage.setItem;localStorage.setItem=function(k,v){ if(String(k).startsWith('cryptirc_appear')) throw new DOMException('The quota has been exceeded.','QuotaExceededError'); return _realSetItem.call(this,k,v); };`;
 const fixed=`localStorage.setItem=_realSetItem;`;
 // A returning browser ("on" kept here); this connection's answer says "off"; storage is full.
 await ev(`localStorage.setItem('cryptirc_appear',JSON.stringify({srAnnounce:true,_ks:{srAnnounce:1000}}));localStorage.removeItem('cryptirc_appear_pending');invalidateAppearCache();try{handleEvent({type:'auth_ok',username:'demo'});}catch(_){}`);await sleep(150);
 await ev(`_pendingLogs.clear();_a11yAnnounce.quietUntil=0;_a11yAnnounce.queue=[];_a11yAnnounce.last=0;_a11yLive().textContent=''`);
 await ev(full+`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:false,_ks:{srAnnounce:Date.now()}})})`);
 await say('private after the answer, storage full');await sleep(900);
 const r1={live:await live(),off:await ev(`loadAppearance().srAnnounce===false&&!a11yAnnouncementsOn()`)};
 await ev(fixed);
 ok('storage full when the server’s “off” arrives: read-out is off in the page all the same, nothing read out',!r1.live.includes('storage full')&&r1.off,r1);
 // Read-out on and a line waiting to be read out; then "off" arrives with storage full: dropped.
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:true,_ks:{srAnnounce:Date.now()+5}})});_a11yAnnounce.quietUntil=0;_a11yAnnounce.last=0;_a11yLive().textContent=''`);
 await say('queued line before the off');
 await ev(full+`handleEvent({type:'appearance',settings:JSON.stringify({srAnnounce:false,_ks:{srAnnounce:Date.now()+10}})})`);await sleep(900);
 const r2={live:await live(),queue:await ev(`_a11yAnnounce.queue.length`)};
 await ev(fixed);
 ok('…a line waiting to be read out when that “off” arrives (storage full) is dropped',!r2.live.includes('queued line')&&!r2.queue,r2);
 await ev(`localStorage.removeItem('cryptirc_appear');invalidateAppearCache();if(typeof _appearMem!=='undefined')_appearMem=null;handleEvent({type:'appearance',settings:''})`);
}
}

if(!ONLY||ONLY==='38'){
// ── 38. Thirty-second review: another tab's write of the settings never replaces a newer change
// this page holds — the server's "off" kept in the page while storage was full, or the copy that
// write replaced — part by part, by change time. ──
await load();
{
 const live=()=>ev(`_a11yLive().textContent||''`);
 const say=text=>ev(`addMessage('preview','#dev',{ts:Math.floor(Date.now()/1000),from:'Maya',text:${JSON.stringify(text)},kind:'privmsg',id:Math.floor(Math.random()*1e9)})`);
 const full=`window._realSetItem=window._realSetItem||localStorage.setItem;localStorage.setItem=function(k,v){ if(String(k).startsWith('cryptirc_appear')) throw new DOMException('The quota has been exceeded.','QuotaExceededError'); return _realSetItem.call(this,k,v); };`;
 const fixed=`localStorage.setItem=_realSetItem;`;
 // The other tab: writes its (smaller) settings to storage, and this page hears of it.
 const otherTab=cfg=>ev(`(()=>{const oldValue=localStorage.getItem('cryptirc_appear'), newValue=${JSON.stringify(JSON.stringify(cfg))};
   _realSetItem.call(localStorage,'cryptirc_appear',newValue);
   window.dispatchEvent(new StorageEvent('storage',{key:'cryptirc_appear',oldValue,newValue,storageArea:localStorage}));})()`);
 const ready=async()=>{ await ev(`_pendingLogs.clear();_a11yAnnounce.quietUntil=0;_a11yAnnounce.queue=[];_a11yAnnounce.last=0;_a11yLive().textContent=''`); };
 const T=Date.now();
 // Storage holds "on" (older); the server's "off" arrives while storage is full: kept in the page.
 await ev(`window._realSetItem=window._realSetItem||localStorage.setItem;localStorage.setItem('cryptirc_appear',JSON.stringify({theme:'arctic',srAnnounce:true,_ks:{srAnnounce:${T-5000}}}));localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined')_appearMem=null;invalidateAppearCache();try{handleEvent({type:'auth_ok',username:'demo'});}catch(_){}`);await sleep(150);
 await ev(full+`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',srAnnounce:false,_ks:{srAnnounce:${T}}})})`);
 await ev(fixed);
 // A second tab, which still has "on", writes a smaller change (another font size).
 await otherTab({theme:'arctic',chatSize:15,srAnnounce:true,_ts:T-100,_ks:{srAnnounce:T-5000}});
 await ready();await say('private after the other tab wrote');await sleep(900);
 const r1={live:await live(),off:await ev(`loadAppearance().srAnnounce===false&&!a11yAnnouncementsOn()`),stored:await ev(`JSON.parse(localStorage.getItem('cryptirc_appear')).srAnnounce`),size:await ev(`loadAppearance().chatSize`)};
 ok('a second tab’s older “on” does not replace the newer “off” kept in the page (storage was full); its other change is taken, and “off” is written back',
  !r1.live.includes('other tab wrote')&&r1.off&&r1.stored===false&&r1.size===15,r1);
 // Storage working: a tab with an older "on" overwrites the stored newer "off" — it is put back.
 await otherTab({theme:'arctic',chatSize:15,srAnnounce:true,_ts:T-100,_ks:{srAnnounce:T-4000}});
 const r2=await ev(`({off:loadAppearance().srAnnounce===false,stored:JSON.parse(localStorage.getItem('cryptirc_appear')).srAnnounce})`);
 ok('…the same when storage works: a write with an older “on” over the stored newer “off” is put right',r2.off&&r2.stored===false,r2);
 // A newer "on" from the other tab (turned on there later) is taken.
 await otherTab({theme:'arctic',chatSize:15,srAnnounce:true,_ts:T+100,_ks:{srAnnounce:T+1000}});
 await ready();await say('private after a newer on');await sleep(900);
 const r3={live:await live(),on:await ev(`loadAppearance().srAnnounce===true`)};
 ok('…a newer “on” from the other tab is taken',r3.on&&r3.live.includes('newer on'),r3);
 await ev(`localStorage.removeItem('cryptirc_appear');invalidateAppearCache();if(typeof _appearMem!=='undefined')_appearMem=null;handleEvent({type:'appearance',settings:''})`);
}
}

if(!ONLY||ONLY==='39'){
// ── 39. Thirty-third review: a read-out change made offline with storage full keeps waiting until
// the server confirms it (or a newer one) — another tab finishing an unrelated save does not end
// the wait; after reconnecting it goes out. ──
await load();
{
 const full=`window._realSetItem=window._realSetItem||localStorage.setItem;localStorage.setItem=function(k,v){ if(String(k).startsWith('cryptirc_appear')) throw new DOMException('The quota has been exceeded.','QuotaExceededError'); return _realSetItem.call(this,k,v); };`;
 const fixed=`localStorage.setItem=_realSetItem;`;
 const T0=Date.now()-60000;
 await ev(`window._realSetItem=window._realSetItem||localStorage.setItem;localStorage.setItem('cryptirc_appear',JSON.stringify({theme:'arctic',chatSize:13,srAnnounce:true,_ts:${T0},_ks:{srAnnounce:${T0}}}));localStorage.removeItem('cryptirc_appear_pending');
  if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();`);
 // Offline, storage full: read-out turned off here.
 await ev(`ws={readyState:3,send(){}};`+full+`saveScreenReaderPref(false)`);
 const w0=await ev(`({off:loadAppearance().srAnnounce===false,waiting:!!_appearPending()?.keys?.srAnnounce})`);
 // Another tab finishes an unrelated save (the font): its settings and its (now empty) waiting list.
 await ev(`(()=>{const ev2=(key,oldValue,newValue)=>window.dispatchEvent(new StorageEvent('storage',{key,oldValue,newValue,storageArea:localStorage}));
   const oldS=localStorage.getItem('cryptirc_appear'), newS=JSON.stringify({theme:'arctic',chatSize:15,srAnnounce:true,_ts:${T0}+5000,_ks:{srAnnounce:${T0}}});
   _realSetItem.call(localStorage,'cryptirc_appear',newS); ev2('cryptirc_appear',oldS,newS);
   const oldP=JSON.stringify({ts:${T0}+5000,keys:{}}); _realSetItem.call(localStorage,'cryptirc_appear_pending',oldP); localStorage.removeItem('cryptirc_appear_pending'); ev2('cryptirc_appear_pending',oldP,null);})()`);
 const w1=await ev(`({off:loadAppearance().srAnnounce===false,waiting:!!_appearPending()?.keys?.srAnnounce,size:loadAppearance().chatSize})`);
 await ev(fixed);
 ok('read-out turned off offline with storage full: another tab finishing an unrelated save does not end its wait',w0.off&&w0.waiting&&w1.off&&w1.waiting&&w1.size===15,{w0,w1});
 // Reconnecting: the server's copy (still "on") comes back; the waiting "off" goes out again.
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:15,srAnnounce:true,_ts:${T0}+5000,_ks:{srAnnounce:${T0}}})})`);await sleep(150);
 const out=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>JSON.parse(f.settings).srAnnounce)`);
 ok('…after reconnecting the waiting “off” goes out to the server',out.length>0&&out.every(v=>v===false),{out});
 // Its stored copy confirms it: the wait ends.
 await ev(`handleEvent({type:'appearance',settings:frames_.filter(f=>f.type==='save_appearance').at(-1)?.settings||'{}'})`);await sleep(100);
 ok('…and the server’s copy of it ends the wait',await ev(`!_appearPending()?.keys?.srAnnounce&&loadAppearance().srAnnounce===false`));
 await ev(`saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache()`);
}
}

if(!ONLY||ONLY==='40'){
// ── 40. Thirty-fourth review: the theme gallery's Tab stop (a filter hiding the selected theme;
// a touch-only device with a hardware keyboard); a read-out change made offline is not stranded
// by a large setting (over the server's 4 KB). ──
await load();
{
 await ev(`showAppearanceModal()`);await sleep(400);
 const stop=()=>ev(`(()=>{const g=document.getElementById('theme-grid');const s=[...g.querySelectorAll('.theme-card')].filter(c=>c.tabIndex===0);return {n:s.length,shown:s.every(c=>!c.classList.contains('theme-card-hidden')&&c.getClientRects().length>0),active:s[0]?.classList.contains('active')};})()`);
 const before=await stop();
 // Filter so that the selected theme is hidden.
 await ev(`(()=>{const g=document.getElementById('theme-grid');const act=g.querySelector('.theme-card.active');const other=[...g.querySelectorAll('.theme-card:not(.active):not(.theme-card-create)')].find(c=>{const n=c.querySelector('.theme-name')?.textContent||'';return n&&!(act?.querySelector('.theme-name')?.textContent||'').toLowerCase().includes(n.toLowerCase());});
   const s=document.getElementById('theme-search');s.value=other.querySelector('.theme-name').textContent;s.dispatchEvent(new Event('input',{bubbles:true}));})()`);await sleep(200);
 const filtered=await stop();
 ok('theme gallery: filtering out the selected theme moves the one Tab stop to a theme still shown',before.n===1&&before.active&&filtered.n===1&&filtered.shown&&!filtered.active,{before,filtered});
 await ev(`{const s=document.getElementById('theme-search');s.value='';s.dispatchEvent(new Event('input',{bubbles:true}));}closeAppearanceModal()`);await sleep(200);
}
// A touch-only phone with a hardware keyboard: once a key is used, the gallery has its Tab stop.
await load(390,844,true);
{
 await ev(`showAppearanceModal()`);await sleep(400);
 const t0=await ev(`[...document.querySelectorAll('#theme-grid .theme-card')].filter(c=>c.tabIndex===0).length`);
 await key('Tab');await sleep(200);
 const t1=await ev(`[...document.querySelectorAll('#theme-grid .theme-card')].filter(c=>c.tabIndex===0).length`);
 ok('…on a touch-only device the gallery gets its Tab stop once a hardware keyboard is used (none before)',t0===0&&t1===1,{t0,t1});
 await ev(`closeAppearanceModal()`);
}
await load();
{
 // The server's copy is known; read-out turned off offline; then a long custom sound link makes
 // the settings here larger than the server keeps.
 await ev(`window.frames_=[];localStorage.removeItem('cryptirc_appear_pending');
  handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,srAnnounce:true,_ts:1000,_ks:{srAnnounce:1000}})});
  ws={readyState:3,send(){}};saveScreenReaderPref(false);
  {const c=loadAppearance();c.customThemes={big:{name:'Big',bg:'https://bg.example/'+'a'.repeat(4300)+'.png'}};saveAppearance(c);}`);
 const here=await ev(`({off:loadAppearance().srAnnounce===false,big:_utf8Len(localStorage.getItem('cryptirc_appear')||'')>4096,waiting:!!_appearPending()?.keys?.srAnnounce})`);
 // Reconnect: the server's copy (read-out still on) comes back.
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,srAnnounce:true,_ts:1000,_ks:{srAnnounce:1000}})})`);await sleep(150);
 const out=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>({fits:(()=>{const o=JSON.parse(f.settings);return typeof _appearFits==='function'?_appearFits(o):new TextEncoder().encode(f.settings).length<=4096;})(),off:JSON.parse(f.settings).srAnnounce===false,theme:JSON.parse(f.settings).theme,big:!!JSON.parse(f.settings).customThemes?.big}))`);
 ok('a read-out change made offline, then a setting too large for the server: on reconnecting the change still goes out (on the server’s copy of the rest)',
  here.off&&here.big&&here.waiting&&out.length>0&&out.every(f=>f.fits&&f.off&&f.theme==='arctic'&&!f.big),{here,out});
 // The server's copy of it ends that switch's wait (the large link stays here, still waiting).
 await ev(`handleEvent({type:'appearance',settings:frames_.filter(f=>f.type==='save_appearance').at(-1)?.settings||'{}'})`);await sleep(100);
 ok('…the server’s copy of it ends the wait for read-out; read-out stays off here',await ev(`!_appearPending()?.keys?.srAnnounce&&loadAppearance().srAnnounce===false`));
 // The server's copy nearly at its 4 KB (thirty-sixth review): read-out turned off offline still
 // goes out on reconnecting (the switches have room of their own), and the window says it waits
 // until then.
 await ev(`localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();
  window._full={theme:'arctic',chatSize:13,srAnnounce:true,_ts:1000,_ks:{srAnnounce:1000},customThemes:{t:{name:'T',bg:''}}};
  _full.customThemes.t.bg='https://bg.example/'+'a'.repeat(4090-JSON.stringify(_full).length-19);
  handleEvent({type:'appearance',settings:JSON.stringify(_full)});window.frames_=[];ws={readyState:3,send(){}};saveScreenReaderPref(false);showNotifModal()`);await sleep(300);
 const note=await ev(`({shown:document.getElementById('a-switch-sync')?.hidden===false,text:document.getElementById('a-switch-sync')?.textContent||''})`);
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify(_full)})`);await sleep(150);
 const full=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>({len:new TextEncoder().encode(f.settings).length,off:JSON.parse(f.settings).srAnnounce===false}))`);
 await ev(`handleEvent({type:'appearance',settings:frames_.filter(f=>f.type==='save_appearance').at(-1)?.settings||'{}'})`);await sleep(150);
 const after=await ev(`({waiting:!!_appearPending()?.keys?.srAnnounce,shown:document.getElementById('a-switch-sync')?.hidden===false})`);
 ok('…the server’s copy nearly at 4 KB: read-out turned off offline still goes out on reconnecting; the window says it waits until then',
  note.shown&&/Not synced/.test(note.text)&&full.length>0&&full.every(f=>f.off)&&!after.waiting&&!after.shown,{note,full,after});
 await ev(`closeNotifModal()`);
 await ev(`localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
}
}

if(!ONLY||ONLY==='41'){
// ── 41. Thirty-fourth review, THE RULE for Up/Down: words from an end-to-end encrypted chat — sent
// lines, held lines, canceled lookups and drafts set aside there, also while its encryption was
// not known yet — are recalled only in that very chat. Table: entry kind × the chat it was written
// in (#lounge: encryption on / not known / off) × Up/Down in the same chat and in another one
// (#dev) × before and after an update reload (the local marks stored and read back; a draft in the
// box saved for the reload and put back). ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;
  window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;window._realCC=window._realCC||customConfirm;
  (async()=>{ if(window.E2E&&!E2E.e2eEncKey) E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); })()`);await sleep(100);
 const state=st=>ev(`(()=>{E2E._krReceived=${JSON.stringify(st)}!=='unknown';E2E.keyReady=true;
   _isE2eConversation=${JSON.stringify(st)}==='on'?((t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u)):_realE;
   _lookupProtected=${JSON.stringify(st)}==='on'?((c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t)):_realL;})()`);
 const recallable=chat=>ev(`(()=>{setActive('preview',${JSON.stringify(chat)});const L=_histEntries();return Array.from({length:L.n},(_,i)=>L.at(i)?.text);})()`);
 const bad=[];let n=0;
 for(const st of ['on','unknown','off']){
  await state(st);
  await ev(`inputHistory.length=0;_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histSignalHeld.clear();_histDrafts.length=0;_histDraft=null;historyIdx=-1;_histShown=null;_composerOrigin=null;_boxEnc=undefined;_boxTyped=undefined;_heldSignalDraft=null;
   customConfirm=async()=>false;setActive('preview','#lounge');{const i=${box};i.value='';}`);await sleep(100);
  // Written in #lounge: a sent line, a canceled lookup, a held line, a draft set aside.
  await ev(`(async()=>{ try{ await handleInput('sent words ${st}'); }catch(_){} try{ await handleInput('/gif lookup words ${st}'); }catch(_){}
    if(${JSON.stringify(st)}!=='off'){ inputHistory.push('held words ${st}'); const a=_composerChatApproval({conn_id:'preview',target:'#lounge'},'held words ${st}',null); a.holdSignal('preview','#lounge'); saveInputHistory(); _heldSignalDraft=null; } })()`);await sleep(150);
  await ev(`{const i=${box};i.value='';i.focus();}`);
  await send('Input.insertText',{text:'draft words '+st});
  await key('ArrowUp');await send('Input.insertText',{text:'z'});
  await ev(`{const i=${box};i.value='';historyIdx=-1;_histShown=null;_histDraft=null;_composerOrigin=null;_boxEnc=undefined;_heldSignalDraft=null;}`);
  // (A lookup refused before it ran — encryption not known yet, say — is not in the history at
  // all: nothing to recall. Each entry checked is one that was kept.)
  const present=await ev(`[...inputHistory,..._histDrafts.map(d=>d.value)]`);
  const kinds=['sent words '+st,'/gif lookup words '+st,...(st!=='off'?['held words '+st]:[]),'draft words '+st].filter(k=>present.includes(k));
  if(st==='on'&&kinds.length!==4) bad.push({state:st,missing:'an entry kind was not kept',present});
  for(const reload of [false,true]){
   if(reload){
    // The update reload: the local marks (with their chats) are stored and read back; drafts set
    // aside are memory only (gone), so the draft goes through the box: typed in #lounge, carried to
    // #dev, saved for the reload and put back there.
    await ev(`(()=>{const snap=_histLocalSnapshot();_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histSignalHeld.clear();_histLoadLocalSnapshot(JSON.parse(JSON.stringify(snap)));_histDrafts.length=0;
      if(!inputHistory.includes('a plain line')) inputHistory.unshift('a plain line');})()`);   // (something to recall in #dev, so Up sets the draft aside there)
    await ev(`setActive('preview','#lounge');{const i=${box};i.value='';i.focus();}`);
    await send('Input.insertText',{text:'draft words '+st});
    await ev(`(async()=>{const real=_composerRealDraft();await _saveReloadDraft(active,real.value,real.held,real.origin);
      _reloadDraft=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft'));_composerOrigin=null;{const i=${box};i.value='';}
      _restoreReloadDraft('preview','#lounge');})()`);await sleep(300);
    // Put back in #lounge after the reload: set aside there with Up.
    await ev(`${box}.focus()`);await key('ArrowUp');await send('Input.insertText',{text:'z'});
    await ev(`{const i=${box};i.value='';historyIdx=-1;_histShown=null;_histDraft=null;_composerOrigin=null;_boxEnc=undefined;_heldSignalDraft=null;}`);
   }
   for(const chat of ['#lounge','#dev']){
    const list=await recallable(chat);
    for(const k of kinds){
     n++;
     const shown=list.includes(k);
     // (Bound to their chat: held lines; lines kept on this device only — sent in an encrypted chat;
     // drafts set aside while it was encrypted or not known yet. A line sent while it was not known
     // yet is not kept on this device only, as before.)
     const bound=k.startsWith('held')||st==='on'||(st==='unknown'&&k.startsWith('draft'));
     const want=chat==='#lounge'||!bound;
     if(shown!==want) bad.push({state:st,kind:k.split(' ')[0],chat,reload,shown,want});
    }
   }
  }
 }
 await ev(`customConfirm=_realCC;_isE2eConversation=_realE;_lookupProtected=_realL;inputHistory.length=0;_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histDrafts.length=0;setActive('preview','#dev');${box}.value=''`);
 ok(`Up/Down: entries from an encrypted chat (or one not known yet) only in that chat (${n} cases: kind × encryption × chat × reload)`,!bad.length,bad.slice(0,8));
 // The reported path with real keys: a canceled GIF lookup in encrypted #lounge; then Up in #dev.
 await state('on');
 await ev(`inputHistory.length=0;inputHistory.push('plain old line');_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histDrafts.length=0;historyIdx=-1;customConfirm=async()=>false;setActive('preview','#lounge')`);await sleep(100);
 await ev(`{const i=${box};i.value='';i.focus();}`);
 await send('Input.insertText',{text:'/gif secret plans'});await key('Enter');await sleep(400);
 await ev(`setActive('preview','#dev');{const i=${box};i.value='';i.focus();}`);await sleep(100);
 const seen=[];
 for(let k=0;k<4;k++){ await key('ArrowUp');await sleep(50);seen.push(await ev(`${box}.value`)); }
 ok('…a canceled GIF lookup in an encrypted chat never comes back with Up in another chat',!seen.some(v=>/secret plans/.test(v))&&seen.includes('plain old line'),{seen,hist:await ev(`inputHistory.slice()`)});
 await ev(`customConfirm=_realCC;_isE2eConversation=_realE;_lookupProtected=_realL;historyIdx=-1;_histShown=null;_histDraft=null;${box}.value=''`);
}
}

if(!ONLY||ONLY==='42'){
// ── 42. The settled policy (thirty-sixth review): outside services follow the chat on screen —
// in a plain chat the GIF picker searches the box's text as it is typed whatever its source
// (typed, recalled, put back after a reload, carried from another chat by the user); a plain
// chat's draft recalled in another chat is not searched (it asks "Send here" first). ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');_gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;_lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;
  window._gifAsked=[];giphyFetchList=async q=>{_gifAsked.push(q);return [{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];};
  inputHistory.length=0;inputHistory.push('/gif recalled words');historyIdx=-1;_histDraft=null;_histDrafts.length=0;_composerOrigin=null;{const i=${box};i.value='';i.focus();}`);await sleep(100);
 const asked=()=>ev(`_gifAsked.slice()`);
 await send('Input.insertText',{text:'/gif typed here'});await sleep(700);
 const a1=await asked();
 await ev(`{const i=${box};i.value='';i.dispatchEvent(new Event('input',{bubbles:true}));}_gifAsked.length=0`);
 await key('ArrowUp');await sleep(100);await send('Input.insertText',{text:' more'});await sleep(700);
 const a2=await asked();
 await ev(`historyIdx=-1;_histShown=null;_histDraft=null;{const i=${box};i.value='';i.dispatchEvent(new Event('input',{bubbles:true}));}_gifAsked.length=0;
  _reloadDraft={c:'preview',g:'#dev',t:Date.now(),v:'/gif reloaded words'};_restoreReloadDraft('preview','#dev');${box}.focus()`);await sleep(100);
 await send('Input.insertText',{text:'x'});await sleep(700);
 const a3=await asked();
 await ev(`{const i=${box};i.value='';i.dispatchEvent(new Event('input',{bubbles:true}));}_gifAsked.length=0;setActive('preview','#lounge');${box}.focus()`);await sleep(100);
 await send('Input.insertText',{text:'/gif typed in lounge'});await sleep(100);
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(100);
 await send('Input.insertText',{text:'s'});await sleep(700);
 const a4=await asked();
 // A plain chat's draft set aside in #lounge, recalled in #dev and edited: not searched.
 await ev(`{const i=${box};i.value='';i.dispatchEvent(new Event('input',{bubbles:true}));}_gifAsked.length=0;historyIdx=-1;_histShown=null;_histDraft=null;
  _histDrafts.push({value:'/gif lounge draft',start:17,end:17,held:null,user:currentUser,rev:-1,conv:{conn_id:'preview',target:'#lounge'},enc:null});${box}.focus()`);
 for(let k=0;k<3&&await ev(`${box}.value`)!=='/gif lounge draft';k++) await key('ArrowUp');
 await send('Input.insertText',{text:'s'});await sleep(700);
 const a5=await asked();
 ok('GIF picker follows the chat on screen: in a plain chat typed, recalled, reloaded and carried text is searched as it is typed; a draft recalled from another chat is not',
  a1.includes('typed here')&&a2.includes('recalled words more')&&a3.includes('reloaded wordsx')&&a4.includes('typed in lounges')&&!a5.length,{a1,a2,a3,a4,a5});
 await ev(`{const i=${box};i.value='';}_composerOrigin=null;historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0`);
}
}

if(!ONLY||ONLY==='43'){
// ── 43. The settled policy (thirty-sixth review), as a table: entry kind (a recalled sent line, a
// recalled held line, a recalled set-aside draft, a draft restored after an update reload, text
// typed there) × the chat's encryption when it was written (on / not known / plain) × what is done:
// switching chats yourself carries it and Send sends to the chat on screen, no question; Up in
// another chat never shows words from an encrypted chat (or one not known), while a plain chat's
// draft shown there asks "Send here"; with encryption turned off afterwards, a draft's history line
// and its reload copy follow the chat's state now. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 const q=`[..._confirmDialogs].at(-1)`;
 await ev(`window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;window._realCC=window._realCC||customConfirm;window._realHI=window._realHI||handleInput;
  window._frames=[];ws={readyState:1,send:s=>_frames.push(JSON.parse(s))};_wsAuthed=true;
  (async()=>{ if(window.E2E){ E2E.e2eEncKey=E2E.e2eEncKey||await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true; } })()`);await sleep(100);
 const state=st=>ev(`(()=>{E2E._krReceived=${JSON.stringify(st)}!=='unknown';E2E.keyReady=true;
   _isE2eConversation=${JSON.stringify(st)}==='on'?((t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u)):_realE;
   _lookupProtected=${JSON.stringify(st)}==='on'?((c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t)):_realL;})()`);
 const reset=()=>ev(`handleInput=_realHI;customConfirm=_realCC;inputHistory.length=0;inputHistory.push('a plain line');_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histSignalHeld.clear();_histSyncOk.clear();
   _histDrafts.length=0;_histDraft=null;historyIdx=-1;_histShown=null;_composerOrigin=null;_heldSignalDraft=null;sessionStorage.removeItem('cryptirc_reload_draft');_reloadDraft=null;
   setActive('preview','#lounge');{const i=${box};i.value='';}`);
 const bad=[];let n=0;
 for(const st of ['on','unknown','plain']) for(const kind of ['sent','held','draft','restored','typed']) for(const act of ['switch','elsewhere','off-history','off-reload']){
  if(kind==='held'&&st==='plain') continue;   // (a line is held only for an encrypted chat)
  if(act==='elsewhere'&&(kind==='typed'||kind==='restored')) continue;   // (Up in another chat: entries kept with Up)
  if(act.startsWith('off')&&st==='plain') continue;   // (nothing to turn off)
  n++;
  await state(st==='plain'?'off':st);
  await reset();await sleep(60);
  const text=`${kind} words ${st} ${act}`;
  if(kind==='sent') await ev(`(async()=>{ try{ await handleInput(${JSON.stringify(text)}); }catch(_){} })()`);
  if(kind==='held') await ev(`(()=>{ inputHistory.push(${JSON.stringify(text)}); _composerChatApproval({conn_id:'preview',target:'#lounge'},${JSON.stringify(text)},null).holdSignal('preview','#lounge'); _heldSignalDraft=null; })()`);
  if(kind==='draft'||kind==='typed'||kind==='restored'){ await ev(`${box}.focus()`); await send('Input.insertText',{text}); }
  if(kind==='draft'){ await key('ArrowUp'); await send('Input.insertText',{text:'z'}); await ev(`{const i=${box};i.value='';}historyIdx=-1;_histShown=null;_histDraft=null;_composerOrigin=null;`); }
  if(kind==='restored') await ev(`(async()=>{const real=_composerRealDraft();await _saveReloadDraft(active,real.value,real.held,real.origin);
    _reloadDraft=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft'));sessionStorage.removeItem('cryptirc_reload_draft');_composerOrigin=null;{const i=${box};i.value='';}
    _restoreReloadDraft('preview','#lounge');})()`);
  await sleep(250);
  if(act.startsWith('off')) await state('off');   // (encryption turned off for #lounge afterwards)
  await ev(`window._sent=[];window._asks=[];customConfirm=async(m)=>{_asks.push(m);return false;};
   handleInput=async(raw,c,d,opts)=>{_sent.push([active.target,raw]);if(opts){opts.historyLine=raw;opts.syncOk=true;opts.local=false;}return 'sent';};`);
  const why=[];
  if(act==='elsewhere'){
   // Up in #dev: words from an encrypted chat (or one not known) never come; a plain one's do.
   await ev(`historyIdx=-1;_histShown=null;_histDraft=null;setActive('preview','#dev');{const i=${box};i.value='';i.focus();}`);await sleep(100);
   const seen=[];for(let k=0;k<4;k++){ await key('ArrowUp'); seen.push(await ev(`${box}.value`)); }
   const shown=seen.includes(text);
   // (Lines sent while the encryption was not known are not kept on this device only: recalled
   // anywhere, as before; drafts set aside then are kept to their chat.)
   const want=st==='plain'||(st==='unknown'&&kind==='sent');
   if(shown!==want) why.push((shown?'shown':'not shown')+' in another chat');
   if(shown&&kind==='draft'){
    for(let k=0;k<4&&await ev(`${box}.value`)!==text;k++) await key('ArrowDown');
    await key('Enter');await sleep(250);
    const r=await ev(`({sent:_sent.slice(),asks:_asks.slice()})`);
    if(r.sent.length||!r.asks.some(m=>/written in #lounge/.test(m))) why.push('a plain chat’s draft recalled in #dev was not asked about: '+JSON.stringify(r));
   }
  } else {
   // Into the box in #lounge.
   if(kind==='sent'||kind==='held'||kind==='draft'){
    await ev(`historyIdx=-1;_histShown=null;_histDraft=null;{const i=${box};i.value='';i.focus();}`);
    for(let k=0;k<4&&await ev(`${box}.value`)!==text;k++) await key('ArrowUp');
   }
   if(await ev(`${box}.value`)!==text) why.push('setup: the text did not come back in the box');
   else if(act==='switch'){
    await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(100);
    await key('Enter');await sleep(250);
    const r=await ev(`({sent:_sent.slice(),asks:_asks.slice(),q:!!${q}})`);
    if(!(r.sent.length===1&&r.sent[0][0]==='#dev'&&r.sent[0][1]===text)||r.asks.length) why.push('switching chats yourself: not sent to the chat on screen without a question: '+JSON.stringify(r));
   } else if(act==='off-history'){
    await key('Enter');await sleep(250);
    const r=await ev(`({local:_histLocal.has(${JSON.stringify(text)})})`);
    // (A line once kept on this device stays so — its local-only mark; a draft's line follows
    // the chat's state now.)
    const wantLocal=kind==='held'||kind==='sent'&&st==='on';   // (a line sent while not known yet was not kept local)
    if(r.local!==wantLocal) why.push('history after encryption was turned off: local='+r.local);
   } else {
    if(kind==='sent'||kind==='held'||kind==='draft'){ await ev(`${box}.focus()`); await send('Input.insertText',{text:' x'}); }
    const rec=await ev(`(async()=>{try{const real=_composerRealDraft();await _saveReloadDraft(active,real.value,real.held,real.origin);return JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null');}catch(e){return {err:String(e.message||e)};}})()`);
    // (A held line keeps its hold — sealed; else the chat it belongs to decides, as it is now.)
    const wantSealed=kind==='held';
    if(!!(rec&&typeof rec.s==='string')!==wantSealed) why.push('reload copy after encryption was turned off: '+JSON.stringify(rec).slice(0,140));
   }
  }
  if(why.length) bad.push({kind,st,act,why});
 }
 await ev(`handleInput=_realHI;customConfirm=_realCC;_isE2eConversation=_realE;_lookupProtected=_realL;inputHistory.length=0;_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histDrafts.length=0;_composerOrigin=null;sessionStorage.removeItem('cryptirc_reload_draft');_reloadDraft=null;setActive('preview','#dev');${box}.value=''`);
 ok(`the settled policy: a chat switch carries the box (Send to the chat on screen); Up keeps encrypted chats’ words to them; a plain draft elsewhere asks; turned off, the chat’s state now decides (${n} cases)`,!bad.length,bad.slice(0,8));
}
}

if(!ONLY||ONLY==='44'){
// ── 44. Thirty-fifth review: a read-out change waiting with large settings goes out when the
// server's first copy comes later than the 3 s wait; completing /gif with Tab keeps the live
// search for a command typed here. ──
await load();
{
 await ev(`window.frames_=[];localStorage.removeItem('cryptirc_appear_pending');_appearServerCopy=null;
  ws={readyState:3,send(){}};saveScreenReaderPref(false);
  {const c=loadAppearance();c.customThemes={big:{name:'Big',bg:'https://bg.example/'+'a'.repeat(4300)+'.png'}};saveAppearance(c);}`);
 await ev(`window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);
 await sleep(3400);   // (the wait for the server's copy ends without it)
 const before=await ev(`frames_.filter(f=>f.type==='save_appearance').length`);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,srAnnounce:true,_ts:1000,_ks:{srAnnounce:1000}})})`);await sleep(150);
 const out=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>({fits:(()=>{const o=JSON.parse(f.settings);return typeof _appearFits==='function'?_appearFits(o):new TextEncoder().encode(f.settings).length<=4096;})(),off:JSON.parse(f.settings).srAnnounce===false}))`);
 ok('the server’s first copy comes after the 3 s wait: the read-out change waiting (large settings here) goes out then',before===0&&out.length>0&&out.every(f=>f.off&&f.fits),{before,out});
 await ev(`localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
 // /gi typed here, completed to /gif with Tab, then the search typed: searched as it is typed.
 const box=`document.getElementById('msg-input')`;
 await ev(`setActive('preview','#dev');_gifCfgOk=true;_gifCfg={..._gifCfg,mode:'shared'};_gifHasSource=()=>true;_lookupProtected=()=>false;if(window.E2E)E2E._krReceived=true;
  window._gifAsked=[];giphyFetchList=async q=>{_gifAsked.push(q);return [{preview:'data:image/gif;base64,R0lGODlhAQABAAAAACw=',url:'https://example.test/a.gif',title:'a'}];};
  {const i=${box};i.value='';i.focus();}`);await sleep(100);
 await send('Input.insertText',{text:'/gi'});await sleep(150);
 await key('Tab');await sleep(150);
 const completed=await ev(`${box}.value`);
 await send('Input.insertText',{text:'cats'});await sleep(700);
 const asked=await ev(`_gifAsked.slice()`);
 ok('…/gif completed with Tab, then the search typed: it is searched as it is typed',/^\/gif\s/.test(completed)&&asked.includes('cats'),{completed,asked});
 await ev(`{const i=${box};i.value='';}`);
}
}

if(!ONLY||ONLY==='45'){
// ── 45. Thirty-seventh review: a draft set aside, then another chat opened and the update taken —
// it comes back in its own chat (sealed when that chat is protected), not in the one open; Up after
// switching chats moves to this chat's first line (the text shown stays as the draft); a long
// custom sound link never leaves read-out off without room. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 // Up after switching chats: the line shown (recalled in encrypted #lounge) is not in #dev's list.
 await ev(`window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;
  E2E._krReceived=true;E2E.keyReady=true;_isE2eConversation=(t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u);_lookupProtected=(c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t);
  inputHistory.length=0;inputHistory.push('plain line','lounge secret line');_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histLocal.add('lounge secret line');
  if(typeof _histNoteChat==='function')_histNoteChat('lounge secret line',{conn_id:'preview',target:'#lounge'});
  _histDrafts.length=0;_histDraft=null;historyIdx=-1;_histShown=null;_composerOrigin=null;setActive('preview','#lounge');{const i=${box};i.value='';i.focus();}`);await sleep(150);
 await key('ArrowUp');
 const inLounge=await ev(`${box}.value`);
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(150);
 await key('ArrowUp');
 const up=await ev(`${box}.value`);
 await key('ArrowDown');
 const down=await ev(`${box}.value`);
 // (Set aside by that Up, the text keeps #lounge — Up's rule, thirty-eighth review: Down here
 // leaves the box empty; in #lounge Up brings it back.)
 await ev(`historyIdx=-1;_histShown=null;_histDraft=null;setActive('preview','#lounge');{const i=${box};i.value='';i.focus();}`);await sleep(150);
 await key('ArrowUp');
 const backInLounge=await ev(`${box}.value`);
 ok('after switching chats, Up moves to this chat’s first line; the text shown is set aside for its own chat (back with Up there)',inLounge==='lounge secret line'&&up==='plain line'&&down===''&&backInLounge==='lounge secret line',{inLounge,up,down,backInLounge});
 await ev(`historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0;{const i=${box};i.value='';}setActive('preview','#dev')`);
 // A draft set aside in encrypted #lounge, #dev opened while a recalled line shows, the update taken.
 await ev(`(async()=>{ if(window.E2E){ E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true; } })()`);
 await ev(`{const i=${box};i.value='';}historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0;_composerOrigin=null;sessionStorage.removeItem('cryptirc_reload_draft');setActive('preview','#lounge');${box}.focus()`);await sleep(150);
 await send('Input.insertText',{text:'parked secret words'});
 await key('ArrowUp');
 await ev(`setActive('preview','#dev')`);await sleep(150);
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 await click('#update-banner .ub-reload');
 let rec=null;
 for(let n=0;n<40&&!rec;n++){ await sleep(250); try{ rec=await ev(`JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null')`); }catch(_){} }
 ok('…a draft set aside in #lounge, the update taken while #dev is open: saved for #lounge (sealed), not for #dev',!!rec&&rec.g==='#lounge'&&typeof rec.s==='string'&&!('v' in rec),rec);
}
await load();
{
 const box=`document.getElementById('msg-input')`;
 // …and after the reload it comes back when #lounge opens, not in #dev.
 await ev(`(async()=>{ E2E._krReceived=true; E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true;
   window._realE=window._realE||_isE2eConversation;_isE2eConversation=(t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u);
   const r=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null'); if(r) _reloadDraft=r;
   {const i=${box};i.value='';} setActive('preview','#dev'); })()`);await sleep(400);
 const inDev=await ev(`${box}.value`);
 await ev(`setActive('preview','#lounge')`);await sleep(600);
 const inLounge=await ev(`${box}.value`);
 ok('…after the reload it comes back when #lounge opens, not in #dev',inDev===''&&inLounge==='parked secret words',{inDev,inLounge});
 await ev(`${box}.value='';_isE2eConversation=_realE;sessionStorage.removeItem('cryptirc_reload_draft');_reloadDraft=null`);
 // A long custom sound link that nearly fills the switches' former room (6 KB): read-out off still
 // goes out.
 await ev(`window.frames_=[];localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();
  handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,_ts:1000})});
  ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};
  window._swLen=o=>{const sw={};for(const [k,v] of Object.entries(o)) if(_APPEAR_KEPT_KEYS.includes(k)||k==='_ks') sw[k]=v; return _utf8Len(JSON.stringify(sw));};
  window._setLink=L=>{const c=loadAppearance();c.notifSound='custom';c.notifSoundUrl='https://s.example/'+'a'.repeat(L)+'.mp3';saveAppearance(c);};
  _setLink(6000);
  { const now=_swLen(JSON.parse(localStorage.getItem('cryptirc_appear'))); _setLink(6000+(6144-15-now)); }
  { const f=frames_.filter(x=>x.type==='save_appearance').at(-1); if(f) handleEvent({type:'appearance',settings:f.settings}); }
  frames_.length=0;saveScreenReaderPref(false);`);await sleep(150);
 const out=await ev(`({sw:_swLen(JSON.parse(localStorage.getItem('cryptirc_appear'))),off:frames_.filter(f=>f.type==='save_appearance').map(f=>JSON.parse(f.settings).srAnnounce)})`);
 ok('a long custom sound link that synced: turning read-out off still goes out (the switches have room of their own)',out.off.includes(false),out);
 await ev(`saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
}
}

if(!ONLY||ONLY==='46'){
// ── 46. Thirty-eighth review: a line recalled in an encrypted chat, set aside again after a chat
// switch (Up there, then an edit of what Up shows), keeps its chat and restriction — never
// recalled in a third chat; the fallback Appearance save keeps the sound choice with its link;
// a partly saved Appearance is told. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;
  E2E._krReceived=true;E2E.keyReady=true;_isE2eConversation=(t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u);_lookupProtected=(c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t);
  inputHistory.length=0;inputHistory.push('plain line','lounge secret line');_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histLocal.add('lounge secret line');
  if(typeof _histNoteChat==='function')_histNoteChat('lounge secret line',{conn_id:'preview',target:'#lounge'});
  _histDrafts.length=0;_histDraft=null;historyIdx=-1;_histShown=null;_composerOrigin=null;setActive('preview','#lounge');{const i=${box};i.value='';i.focus();}`);await sleep(150);
 await key('ArrowUp');
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(150);
 await key('ArrowUp');
 const shown=await ev(`${box}.value`);
 await send('Input.insertText',{text:' edited'});await sleep(100);
 const list=chat=>ev(`(()=>{setActive('preview',${JSON.stringify(chat)});const L=_histEntries();return Array.from({length:L.n},(_,i)=>L.at(i)?.text);})()`);
 const inMusic=await list('#music'), inLounge=await list('#lounge');
 ok('a line recalled in encrypted #lounge, set aside after switching to #dev (Up, then an edit): never recalled in a third chat, still in #lounge',
  shown==='plain line'&&!inMusic.includes('lounge secret line')&&inLounge.includes('lounge secret line'),{shown,inMusic,inLounge});
 await ev(`_isE2eConversation=_realE;_lookupProtected=_realL;{const i=${box};i.value='';}historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0;inputHistory.length=0;_histLocal.clear()`);
 // The fallback save (settings here over the server's limit): "Custom" never goes without its link.
 await ev(`window.frames_=[];localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();
  handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,notifSound:'lounge',srAnnounce:true,_ts:1000,_ks:{notifSound:1000,srAnnounce:1000}})});
  ws={readyState:3,send(){}};
  {const c=loadAppearance();c.notifSound='custom';c.notifSoundUrl='https://sounds.example/'+'a'.repeat(4300)+'.mp3';saveAppearance(c);}
  saveScreenReaderPref(false);
  window.frames_=[];ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};handleEvent({type:'auth_ok',username:'demo'})`);await sleep(150);
 await ev(`handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,notifSound:'lounge',srAnnounce:true,_ts:1000,_ks:{notifSound:1000,srAnnounce:1000}})})`);await sleep(150);
 const sent=await ev(`frames_.filter(f=>f.type==='save_appearance').map(f=>{const o=JSON.parse(f.settings);return {sound:o.notifSound,link:(o.notifSoundUrl||'').length,off:o.srAnnounce===false};})`);
 ok('the fallback save never sends the “Custom” sound without its link (read-out off still goes)',sent.length>0&&sent.every(f=>!(f.sound==='custom'&&!f.link))&&sent.some(f=>f.off),sent);
 // A save partly stored by the server (the switches; the rest over 4 KB with another device's): told.
 await ev(`window._toasts=[];window._origToast=showToast;showToast=t=>{_toasts.push(t);};
  handleEvent({type:'error',message:'Appearance partly saved: read-out, sounds and pop-ups were saved; the other settings would be over 4 KB together with what another device saved. Remove a custom theme or a long background link and try again.'})`);
 ok('…a partly saved Appearance is told',await ev(`_toasts.some(t=>/partly saved/.test(t))`),await ev(`_toasts`));
 await ev(`showToast=_origToast;saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
}
}

if(!ONLY||ONLY==='47'){
// ── 47. Thirty-ninth review: text from an encrypted chat keeps that chat for Up's rule across an
// update reload and through a pasted line break being taken out; a setting too large to sync stays
// on this device when the server's reply confirms only the switches. ──
await load();
{
 const box=`document.getElementById('msg-input')`;
 const setup=`window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;
  E2E._krReceived=true;E2E.keyReady=true;_isE2eConversation=(t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u);_lookupProtected=(c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t);`;
 const list=chat=>ev(`(()=>{setActive('preview',${JSON.stringify(chat)});const L=_histEntries();return Array.from({length:L.n},(_,i)=>L.at(i)?.text);})()`);
 // A pasted line break taken out of a line recalled in encrypted #lounge.
 await ev(setup+`inputHistory.length=0;inputHistory.push('plain line','lounge secret line');_histLocal.clear();if(typeof _histLocalChats!=='undefined')_histLocalChats.clear();_histLocal.add('lounge secret line');
  if(typeof _histNoteChat==='function')_histNoteChat('lounge secret line',{conn_id:'preview',target:'#lounge'});
  _histDrafts.length=0;_histDraft=null;historyIdx=-1;_histShown=null;_composerOrigin=null;setActive('preview','#lounge');{const i=${box};i.value='';i.focus();}`);await sleep(150);
 await key('ArrowUp');
 await send('Input.insertText',{text:' and\nmore'});await sleep(100);
 const pasted=await ev(`${box}.value`);
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(150);
 await key('ArrowUp');await send('Input.insertText',{text:'z'});await sleep(100);
 const inMusic=await list('#music'), inLounge=await list('#lounge');
 ok('a line break pasted into a line recalled in encrypted #lounge (taken out): set aside after a chat switch, never recalled in a third chat',
  pasted==='lounge secret line andmore'&&!inMusic.includes(pasted)&&inLounge.includes(pasted),{pasted,inMusic,inLounge});
 // A draft set aside in encrypted #lounge, then the update reload taken there.
 await ev(`(async()=>{ E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true; })()`);
 await ev(`{const i=${box};i.value='';}historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0;inputHistory.length=0;inputHistory.push('plain line');_composerOrigin=null;sessionStorage.removeItem('cryptirc_reload_draft');setActive('preview','#lounge');${box}.focus()`);await sleep(150);
 await send('Input.insertText',{text:'reloaded secret words'});
 await key('ArrowUp');
 await ev(`_showUpdateBanner()`);
 await click('#update-banner .ub-reload');await sleep(300);
 await click('#update-banner .ub-reload');
 let rec=null;
 for(let n=0;n<40&&!rec;n++){ await sleep(250); try{ rec=await ev(`JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null')`); }catch(_){} }
 ok('…the reload saves it for #lounge',!!rec&&rec.g==='#lounge',rec);
}
await load();
{
 const box=`document.getElementById('msg-input')`;
 await ev(`(async()=>{ E2E._krReceived=true; E2E.e2eEncKey=await crypto.subtle.importKey('raw',new Uint8Array(32).fill(7),'AES-GCM',false,['encrypt','decrypt']); E2E.keyReady=true;
   window._realE=window._realE||_isE2eConversation;window._realL=window._realL||_lookupProtected;
   _isE2eConversation=(t,c,u)=>String(t).toLowerCase()==='#lounge'||_realE(t,c,u);_lookupProtected=(c,t)=>String(t).toLowerCase()==='#lounge'||_realL(c,t);
   inputHistory.length=0;inputHistory.push('plain line');_histDrafts.length=0;
   const r=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null'); if(r) _reloadDraft=r;
   {const i=${box};i.value='';} setActive('preview','#lounge'); })()`);await sleep(600);
 const back=await ev(`${box}.value`);
 // #dev opened by the user (the box follows); set aside there with Up, then an edit of what Up shows.
 await ev(`setActive('preview','#dev');${box}.focus()`);await sleep(150);
 await key('ArrowUp');await send('Input.insertText',{text:'z'});await sleep(100);
 const list=chat=>ev(`(()=>{setActive('preview',${JSON.stringify(chat)});const L=_histEntries();return Array.from({length:L.n},(_,i)=>L.at(i)?.text);})()`);
 const inMusic=await list('#music'), inLounge=await list('#lounge');
 ok('…restored by the update reload in #lounge, then set aside after a chat switch: never recalled in a third chat',back==='reloaded secret words'&&!inMusic.includes(back)&&inLounge.includes(back),{back,inMusic,inLounge});
 await ev(`_isE2eConversation=_realE;_lookupProtected=_realL;{const i=${box};i.value='';}historyIdx=-1;_histShown=null;_histDraft=null;_histDrafts.length=0;sessionStorage.removeItem('cryptirc_reload_draft');_reloadDraft=null`);
 // A background too large to sync stays here; read-out off syncs; the server's reply confirms only
 // the switches: the background stays on this device.
 await ev(`window.frames_=[];localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();
  handleEvent({type:'appearance',settings:JSON.stringify({theme:'arctic',chatSize:13,srAnnounce:true,_ts:1000,_ks:{srAnnounce:1000}})});
  ws={readyState:1,send:s=>frames_.push(JSON.parse(s))};
  {const c=loadAppearance();c.customThemes={big:{name:'Big',bg:'https://bg.example/'+'a'.repeat(4300)+'.png'}};saveAppearance(c);}
  frames_.length=0;saveScreenReaderPref(false);`);await sleep(100);
 const reply=await ev(`frames_.filter(f=>f.type==='save_appearance').at(-1)?.settings||null`);
 if(reply) await ev(`handleEvent({type:'appearance',settings:${JSON.stringify(reply)}})`);await sleep(100);
 const kept=await ev(`({off:loadAppearance().srAnnounce===false,big:!!loadAppearance().customThemes?.big,waiting:!!_appearPending()?.keys?.srAnnounce})`);
 ok('a background too large to sync, then read-out off synced: the server’s reply (switches only) leaves the background on this device',!!reply&&kept.off&&kept.big&&!kept.waiting,{reply:!!reply,kept});
 await ev(`saveScreenReaderPref(true);localStorage.removeItem('cryptirc_appear');localStorage.removeItem('cryptirc_appear_pending');if(typeof _appearMem!=='undefined'){_appearMem=null;_appearPendingMem=undefined;}invalidateAppearCache();handleEvent({type:'appearance',settings:''})`);
}
}

ok('no runtime exceptions',errors.length===0,errors.slice(0,3).map(e=>e.exception?.description||e.text));
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass),errors:errors.length};console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
