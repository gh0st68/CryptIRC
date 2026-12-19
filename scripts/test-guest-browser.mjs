// Headless Chromium acceptance against linked UnrealIRCd loopback listeners.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import * as fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, IRC_PORT, IRC_LEAF_PORT, CHROMIUM} = process.env;
const uploads=process.env.GUEST_TEST_UPLOADS==='1';
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set both test binaries');
for (const port of [IRC_PORT, IRC_LEAF_PORT]) assert(Number(port)>1024 && Number(port)<=65535, 'Set both linked loopback IRC listener ports');
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'gc.'));
const stamp=randomBytes(3).toString('hex');
const guest='g'+stamp, observerNick='o'+stamp, channel='#guest-'+stamp;
const children=[];
const errors=[];
let debuggerSocket, observer, downloadLink;

async function until(name,fn,timeout=15000) {
  const end=Date.now()+timeout;
  while(Date.now()<end){const value=await fn();if(value){console.log('ok '+name);return value;}await sleep(100);}
  throw new Error('Timed out: '+name);
}
function start(binary,args,env=process.env) {
  const child=spawn(binary,args,{env,detached:true,stdio:['ignore','ignore','pipe']});
  child.stderr.on('data',data=>{child.logs=((child.logs||'')+data).slice(-6000);});
  child.on('error',err=>{child.logs=String(err);});
  children.push(child);
  return child;
}
async function open(ws){await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});}
function inputValue(selector,value){return `document.querySelector(${JSON.stringify(selector)}).value=${JSON.stringify(value)}`;}
const displayed=id=>`(()=>{const el=document.getElementById(${JSON.stringify(id)});return !!el?.getClientRects().length&&!el.hidden;})()`;

try {
  const allocator=net.createServer();
  await new Promise((resolve,reject)=>{allocator.once('error',reject);allocator.listen(0,'127.0.0.1',resolve);});
  const port=allocator.address().port;
  await new Promise((resolve,reject)=>allocator.close(e=>e?reject(e):resolve()));
  const base=`http://127.0.0.1:${port}/cryptirc`;
  const data=path.join(tmp,'data');
  await fs.mkdir(data);
  await fs.writeFile(path.join(data,'admin_settings.json'),JSON.stringify({registration_open:false,guest_chat_enabled:true,...(uploads?{guest_uploads_enabled:true}:{})}));
  const env={...process.env,CRYPTIRC_DATA:data,CRYPTIRC_PORT:String(port),CRYPTIRC_BASE_PATH:'/cryptirc',
    CRYPTIRC_BASE_URL:base,CRYPTIRC_HSTS:'off',CRYPTIRC_GUEST_IRC_ADDR:'127.0.0.1:'+IRC_PORT};
  start(CRYPTIRC_CORE_BIN,[],env);
  await until('isolated core is listening',()=>fs.stat(path.join(data,'irc-core.sock')).catch(()=>null));
  start(CRYPTIRC_BIN,[],env);
  const status=await until('isolated web server is ready',()=>fetch(base+'/auth/status').then(r=>r.ok&&r.json()).catch(()=>null));
  assert.equal(status.guest_networks.length,1,'persisted guest access enabled on isolated web instance');
  assert.equal(status.guest_chat_enabled,true,'older pages can join the host server too');

  observer=net.createConnection(Number(IRC_LEAF_PORT),'127.0.0.1');
  const wire=[];
  let partial='';
  const sendIRC=line=>observer.write(line+'\r\n');
  observer.setEncoding('utf8');
  observer.on('error',error=>errors.push(String(error)));
  observer.on('data',chunk=>{
    const incoming=(partial+chunk).split('\r\n');partial=incoming.pop();
    for(const line of incoming){wire.push(line);if(line.startsWith('PING '))sendIRC('PONG '+line.slice(5));}
  });
  await new Promise((resolve,reject)=>{observer.once('connect',resolve);observer.once('error',reject);});
  sendIRC('NICK '+observerNick);
  sendIRC(`USER ${observerNick} 0 * :Guest browser test observer`);
  await until('observer registers on linked IRC leaf',()=>wire.some(l=>l.includes(' 001 '+observerNick+' ')));
  sendIRC('JOIN '+channel);
  await until('observer joins throwaway channel',()=>wire.some(l=>l.includes(' 366 '+observerNick+' '+channel+' ')));

  const profile=path.join(tmp,'profile');
  const browser=start(CHROMIUM||'/usr/bin/chromium',['--headless=new','--no-sandbox','--disable-gpu',
    '--no-first-run','--disable-background-networking','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank']);
  const cdpPort=await until('Chromium DevTools listening',async()=>Number((await fs.readFile(path.join(profile,'DevToolsActivePort'),'utf8').catch(()=>'' )).split('\n')[0]));
  const target=(await (await fetch('http://127.0.0.1:'+cdpPort+'/json')).json()).find(x=>x.type==='page');
  debuggerSocket=new WebSocket(target.webSocketDebuggerUrl);
  await open(debuggerSocket);
  let seq=0;
  const pending=new Map();
  debuggerSocket.onmessage=event=>{
    const m=JSON.parse(event.data);
    if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);
    const reply=pending.get(m.id);
    if(reply){pending.delete(m.id);clearTimeout(reply.timer);if(m.error)reply.reject(new Error(m.error.message));else reply.resolve(m.result);}
  };
  const cdp=(method,params={})=>new Promise((resolve,reject)=>{
    const id=++seq;
    const timer=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout: '+method));},5000);
    pending.set(id,{resolve,reject,timer});debuggerSocket.send(JSON.stringify({id,method,params}));
  });
  const evalPage=async expression=>{
    const r=await cdp('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});
    if(r.exceptionDetails)throw new Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);
    return r.result.value;
  };
  await cdp('Runtime.enable');await cdp('Network.enable');await cdp('Page.enable');
  await cdp('Network.setBypassServiceWorker',{bypass:true});
  await cdp('Network.setBlockedURLs',{urls:['https://*','wss://*']});
  await cdp('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
  await cdp('Page.addScriptToEvaluateOnNewDocument',{source:`window.guestCsp=[];document.addEventListener('securitypolicyviolation',e=>{if(/^(script|connect)-src/.test(e.effectiveDirective))window.guestCsp.push(e.effectiveDirective)})`});
  await cdp('Page.navigate',{url:base+'/'});
  await until('guest entry visible with registration closed',()=>evalPage(displayed('guest-open')+'&& !'+displayed('tab-register')));
  await evalPage("document.getElementById('guest-open').click()");
  await until('guest nickname and channel form visible',()=>evalPage(displayed('guest-nick')+'&&'+displayed('guest-channel')));
  assert.equal(await evalPage("document.getElementById('guest-ip-live').textContent"),'','no forwarding notice without WEBIRC configuration');
  assert.equal(await evalPage(displayed('guest-ip-notice')),false,'the notice older scripts use stays hidden');
  await evalPage([inputValue('#guest-nick',guest),inputValue('#guest-channel',channel),"document.querySelector('#guest-connect').click()"].join(';'));
  const hostmask=new RegExp(`^:${guest}!`);
  try {
    await until('browser guest JOIN crosses the link',()=>wire.some(l=>hostmask.test(l)&&l.includes(' JOIN ')&&l.endsWith(channel)));
  } catch(e) {
    console.error('Guest status:',await evalPage("document.querySelector('#guest-status')?.textContent"));
    console.error('Observer wire (tail):',wire.slice(-15));
    throw e;
  }
  await until('guest chat composer ready',()=>evalPage(displayed('guest-input')+" && !document.querySelector('#guest-input').disabled && !document.querySelector('#guest-send').disabled"));
  await evalPage([inputValue('#guest-input','browser-'+stamp),"document.querySelector('#guest-send').click()"].join(';'));
  await until('browser message reaches linked IRC observer',()=>wire.some(l=>hostmask.test(l)&&l.includes(' PRIVMSG '+channel+' :browser-'+stamp)));
  sendIRC(`PRIVMSG ${channel} :<b>leaf-${stamp}</b>`);
  await until('observer message displays literally inside CryptIRC',()=>evalPage(`document.querySelector('#guest-log')?.textContent.includes('<b>leaf-${stamp}</b>')`));
  assert.equal(await evalPage(displayed('guest-upload')),uploads,'attachment UI reflects guest upload policy');
  if(uploads){
    await evalPage(`(()=>{const dt=new DataTransfer(); dt.items.add(new File(['browser-attachment-${stamp}'],'browser.txt')); const input=document.getElementById('guest-file'); input.files=dt.files; input.dispatchEvent(new Event('change'));})()`);
    const line=await until('Chromium attachment link reaches IRC',()=>wire.find(l=>hostmask.test(l)&&l.includes(' PRIVMSG '+channel+' :'+base+'/guest/files/')));
    const link=line.split(' :').at(-1);
    downloadLink=link;
    await until('Chromium renders a download link',()=>evalPage('Array.from(document.querySelectorAll("#guest-log a")).some(a=>a.href==='+JSON.stringify(link)+')'));
    const download=await fetch(link);
    assert.equal(await download.text(),'browser-attachment-'+stamp);
  }
  assert(await evalPage('document.documentElement.scrollWidth<=innerWidth'), 'guest chat fits a mobile viewport');
  assert.equal(await evalPage("localStorage.getItem('cryptirc_token')"),null);
  assert(!await evalPage("document.cookie.includes('cryptirc_token=')"));
  assert.deepEqual(await evalPage('window.guestCsp'),[]);
  assert.deepEqual(errors,[]);
  assert.deepEqual(await fs.readdir(path.join(data,'users')).catch(e=>{if(e.code==='ENOENT')return [];throw e;}),[]);
  console.log('ok guest chat leaves no account, token, or browser script/connect policy violation');

  if(!uploads){
    assert(await evalPage(`(()=>{
      const by=id=>document.getElementById('guest-'+id);
      by('input').value='unsent guest draft';
      window.dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true}));
      return !by('log').childElementCount && ['input','nick','channel','file'].every(id=>!by(id).value);
    })()`),'guest data must be cleared even if the page is cached for back navigation');
    console.log('ok pagehide clears guest chat, nickname, channel, draft and file input');
  }
  process.kill(-browser.pid,'SIGTERM');
  await until('app close causes the linked IRC observer to see guest QUIT',()=>wire.some(l=>hostmask.test(l)&&l.includes(' QUIT ')));
  if(downloadLink){
    const revoked=await fetch(downloadLink);
    assert.equal(revoked.status,404,'guest attachment must be purged when its uploader leaves');
    console.log('ok guest attachment is gone after its uploader closes the app');
  }
} catch(e) {
  for(const child of children)if(child.logs)console.error(child.logs);
  throw e;
} finally {
  debuggerSocket?.close();observer?.destroy();
  for(const child of children)if(child.pid&&child.exitCode===null&&child.signalCode===null){try{process.kill(-child.pid,'SIGTERM');}catch(e){if(e.code!=='ESRCH')throw e;}}
  await fs.rm(tmp,{recursive:true,force:true,maxRetries:5});
}
