import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// Back stack (Android Back, Escape): a fresh tab, so the history the test sees is only its own.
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
// One window closed and the next opened in the same moment (the encryption setup's "Copy this
// code" answered, "Paste your code" asked). Before, the step back of the closed window was
// carried out after the next window's history entry was added, and a later close went back
// past the app's own page: the app was left (a blank page). Also: Back closes the top window
// and stays in the app; everything closed leaves the app's own entry current.
await load(1280,800,false);
const origin=await ev('performance.timeOrigin');
let r;
try{
 r=await ev(`(async()=>{
  const tick=()=>new Promise(r=>setTimeout(r,80)), okBtn=()=>document.getElementById('custom-prompt-ok').click();
  const base=JSON.stringify(history.state), len=history.length;
  const p1=customPrompt('first',''); await tick();
  okBtn(); const p2=customPrompt('second',''); await tick();
  const one=_overlayStack.length===1&&history.state?._overlay===1;
  okBtn(); await tick();
  const p3=customPrompt('third',''); await tick(); okBtn(); await p3; const p4=customPrompt('fourth',''); await tick(); okBtn(); await tick();
  _overlayOpen('qa',()=>{}); _overlayClose('qa'); _overlayOpen('qb',()=>{}); await tick(); _overlayClose('qb'); await tick();
  const atBase=JSON.stringify(history.state)===base&&_overlayStack.length===0;
  let closed=false; _overlayOpen('qe',()=>{closed=true;}); await tick(); history.back(); await tick();
  return {one,atBase,closed,empty:_overlayStack.length===0,state:JSON.stringify(history.state)===base,grew:history.length-len};
 })()`);
 await sleep(400);
 r.stay=(await ev('performance.timeOrigin'))===origin;
}catch(error){ r={error:String(error.message||error)}; }
ok('a question answered as the next one opens: the app is never left',r.stay);
// The step back already asked for (the close's timer ran) but not yet done when the next
// window opens: that window still gets its own entry, and Back then closes it, in the app.
let g;
try{
 g=await ev(`(async()=>{
  const tick=()=>new Promise(r=>setTimeout(r,80)), base=JSON.stringify(history.state);
  _overlayOpen('ga',()=>{}); await tick();
  _overlayClose('ga'); await new Promise(r=>setTimeout(r,0)); await new Promise(r=>setTimeout(r,0));
  const asked=typeof _overlayGoPending==='undefined'?null:_overlayGoPending>0;
  let closed=false; _overlayOpen('gb',()=>{closed=true;}); await tick();
  const own=_overlayStack.length===1&&history.state?._overlay===1;
  history.back(); await tick();
  _overlayOpen('gc',()=>{}); await tick(); _overlayClose('gc'); await new Promise(r=>setTimeout(r,0)); await new Promise(r=>setTimeout(r,0));
  _overlayOpen('gd',()=>{}); _overlayClose('gd'); await tick();
  return {asked,own,closed,empty:_overlayStack.length===0,state:JSON.stringify(history.state)===base};
 })()`);
 await sleep(400);
 g.stay=(await ev('performance.timeOrigin'))===origin;
}catch(error){ g={error:String(error.message||error)}; }
ok('a window opened while the step back is under way gets its own entry; Back closes it in the app',
 g.own&&g.closed&&g.empty&&g.state&&g.stay);
if(!checks.at(-1).pass)console.error('GAP',JSON.stringify(g));
// A step back that never reports back (nothing to go back to): after the wait, the next Back
// is not ignored; it closes the window on top.
let f;
try{
 f=await ev(`(async()=>{
  const tick=()=>new Promise(r=>setTimeout(r,80)), go=history.go;
  _overlayOpen('fa',()=>{}); await tick();
  history.go=()=>{};
  try{ _overlayClose('fa'); await new Promise(r=>setTimeout(r,1300)); }finally{ history.go=go; }
  const reset=_popSkipCount===0&&_overlayGoPending===0;
  let closed=false; _overlayOpen('fb',()=>{closed=true;}); await tick(); history.back(); await tick();
  return {reset,closed,empty:_overlayStack.length===0};
 })()`);
 await sleep(400);
 f.stay=(await ev('performance.timeOrigin'))===origin;
}catch(error){ f={error:String(error.message||error)}; }
ok('a step back that never reports back does not swallow the next Back',f.reset&&f.closed&&f.empty&&f.stay);
// A tapped notification waiting behind a window with unsaved work (e.g. Edit Network) runs when
// that window is closed with Back, not only with its own close button.
let w;
try{
 w=await ev(`(async()=>{
  const tick=()=>new Promise(r=>setTimeout(r,120));
  let ran=false; _overlayOpen('networkModal',()=>{}); await tick();
  _afterCoverGone(()=>{ran=true;}); const waited=!ran;
  history.back(); await tick(); await tick(); await new Promise(r=>setTimeout(r,400));   // (the tap runs a moment after)
  return {waited,ran,empty:_overlayStack.length===0};
 })()`);
}catch(error){ w={error:String(error.message||error)}; }
ok('a tap waiting behind a window runs when Back closes that window',w.waited&&w.ran&&w.empty);
if(!checks.at(-1).pass)console.error('TAPBACK',JSON.stringify(w));
if(!checks.at(-1).pass)console.error('NOREPORT',JSON.stringify(f));
ok('history stays in step: one entry per open window, none left when all are closed',r.one&&r.atBase&&r.empty&&r.state&&r.grew<=2);
ok('Back closes the window on top and stays in the app',r.closed);
if(checks.some(c=>!c.pass))console.error('BACKSTACK',JSON.stringify(r));
const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass),errors};console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
