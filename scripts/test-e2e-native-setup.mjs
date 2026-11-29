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

async function clickVisible(browser, selector, touch = false, beforeTouch) {
  const point = await browser.evaluate(`(() => {
    const el = document.querySelector(${q(selector)});
    if (!el) throw new Error('Missing control: ' + ${q(selector)});
    el.scrollIntoView({block:'nearest',inline:'nearest'});
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    const top = document.elementFromPoint(x, y);
    if (!el.contains(top)) throw new Error('Control is covered: ' + ${q(selector)} + ' by ' + (top?.id || top?.className || top?.tagName || 'viewport'));
    return {x, y};
  })()`);
  console.log('NATIVE-POINT',selector,point,await ev('({viewport:[innerWidth,innerHeight],scroll:[scrollX,scrollY],scale:visualViewport.scale,offset:[visualViewport.offsetLeft,visualViewport.offsetTop]})'));
  if (touch) {
    if (beforeTouch) await beforeTouch(point);
    await browser.send('Input.dispatchTouchEvent', {type:'touchStart',touchPoints:[point]});
    await browser.send('Input.dispatchTouchEvent', {type:'touchEnd',touchPoints:[]});
    return;
  }
  await browser.send('Input.dispatchMouseEvent', {type:'mousePressed', button:'left', clickCount:1, ...point});
  await browser.send('Input.dispatchMouseEvent', {type:'mouseReleased', button:'left', clickCount:1, ...point});
}


const q=JSON.stringify,browser={evaluate:ev,send};
for (const nativeInstall of [true,false]) {
await load(390,844,true);
await send('Emulation.clearDeviceMetricsOverride');
await send('Emulation.setTouchEmulationEnabled',{enabled:false});
await ev(`window.instructions=[];ws={readyState:1,send:s=>instructions.push(JSON.parse(s))};_wsAuthed=true;
  E2E.keyReady=true;E2E.identityReady=true;E2E._bootPhase='ready';E2E._vaultUp=true;E2E._resyncPending=false;
  E2E._krReceived=true;E2E.state=_e2eEmptyState();setActive('preview','ordinary');
  sysMsg('preview','ordinary','Explicit ordinary IRC fixture','system',{
    e2eSetupAction:'send',e2eSetupConn:'preview',e2eSetupNick:'ordinary'});
  window.events=[];for(const type of ['pointerdown','pointerup','mousedown','mouseup','click'])document.addEventListener(type,e=>events.push({type,target:e.target.id||e.target.className,trusted:e.isTrusted}),true);
  window.installPrompts=0;
  // Model install availability, not the browser chrome; native page input and
  // the real banner/dismiss handlers remain under test in both branches.
  _bipEvent=${nativeInstall}?{prompt:()=>{installPrompts++;},userChoice:Promise.resolve({outcome:'dismissed'})}:null;
  _showPwaBanner();`);
await sleep(350);
const action=await ev(`({nativeInstall:!!_bipEvent,text:document.querySelector('#pwa-banner .pwa-b-btn').textContent})`);
if(action.nativeInstall!==nativeInstall||action.text!==(nativeInstall?'Install':'Got it'))throw new Error('wrong install availability fixture');
await clickVisible(browser,'#pwa-banner .pwa-b-x, #pwa-banner .pwa-b-btn:last-child');await sleep(350);
const dismissed=await ev(`({prompted:installPrompts,dismissed:_pwaDismissedRecently(),trusted:events.some(e=>e.type==='click'&&e.trusted&&e.target===${q(nativeInstall?'pwa-b-x':'pwa-b-btn')})})`);
if(dismissed.prompted!==0||!dismissed.dismissed||!dismissed.trusted)throw new Error('native dismissal selected Install or bypassed the visible dismiss control');

await clickVisible(browser,'#chat-area .e2e-setup-button');await sleep(100);
const result=await ev(`({nativeSetupClick:events.some(e=>e.type==='click'&&e.target==='e2e-setup-button'),noticeCount:instructions.filter(f=>f.type==='send'&&f.raw.startsWith('NOTICE ordinary :')).length,bannerGone:!document.getElementById('pwa-banner')})`);
console.log('NATIVE-SETUP',JSON.stringify({nativeInstall,...result,...dismissed}));
if(!result.nativeSetupClick||result.noticeCount!==1||!result.bannerGone)throw new Error('native setup action was not delivered exactly once');
}
socket.close();
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
