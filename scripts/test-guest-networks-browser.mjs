// Headless Chromium: the Admin ▸ Guest Chat network list and the guest network picker.
// Two throwaway TLS IRC fixtures on 127.0.0.1; nothing leaves the machine.
// Set CRYPTIRC_BIN, CRYPTIRC_CORE_BIN and (optionally) CHROMIUM. SHOTS=<dir> saves screenshots.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import * as fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import {setTimeout as sleep} from 'node:timers/promises';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM, SHOTS} = process.env;
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set both test binaries');
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'gnb.'));
const LAB='netlab.lab.invalid';
const children=[], errors=[], fixtures=[];
let debuggerSocket;
const say=m=>console.log('ok '+m);

async function until(name,fn,timeout=15000) {
  const end=Date.now()+timeout;
  while(Date.now()<end){const value=await fn().catch(()=>null);if(value)return value;await sleep(100);}
  throw new Error('Timed out: '+name);
}
function start(binary,args,env=process.env) {
  const child=spawn(binary,args,{env,detached:true,stdio:['ignore','ignore','pipe']});
  child.stderr.on('data',data=>{child.logs=((child.logs||'')+data).slice(-6000);});
  children.push(child);
  return child;
}
async function freePort(){
  const s=net.createServer();
  await new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',resolve);});
  const port=s.address().port;
  await new Promise(resolve=>s.close(resolve));
  return port;
}
// A TLS IRC server that welcomes, echoes the JOIN and records what each connection sent.
async function fixture(cert,key){
  const sessions=[];
  let accepts=0;
  const server=tls.createServer({cert,key},socket=>{
    const lines=[];sessions.push(lines);
    let nick='*', rest='';
    socket.setEncoding('utf8');
    socket.on('error',()=>{});
    socket.on('data',chunk=>{
      const rows=(rest+chunk).split('\r\n');rest=rows.pop();
      for(const row of rows){
        lines.push(row);
        const [verb,...args]=row.split(' ');
        if(verb==='NICK')nick=args[0];
        if(verb==='USER')socket.write(`:lab 001 ${nick} :Welcome\r\n`);
        if(verb==='JOIN')socket.write(`:${nick}!guest@lab.invalid JOIN :${args[0]}\r\n`);
        if(verb==='PING')socket.write(`PONG ${args.join(' ')}\r\n`);
      }
    });
  });
  server.on('tlsClientError',()=>{});
  // Every TCP connection, including any that never finishes TLS.
  server.on('connection',()=>{accepts++;});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  fixtures.push(server);
  return {port:server.address().port,sessions,accepts:()=>accepts};
}

try {
  const certFile=path.join(tmp,'lab.pem'), keyFile=path.join(tmp,'lab.key');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+LAB,
    '-addext','subjectAltName=DNS:'+LAB,'-keyout',keyFile,'-out',certFile],{stdio:'ignore'});
  const [cert,key]=await Promise.all([fs.readFile(certFile),fs.readFile(keyFile)]);
  const labA=await fixture(cert,key), labB=await fixture(cert,key);
  const port=await freePort();
  const base=`http://127.0.0.1:${port}/cryptirc`;
  const data=path.join(tmp,'data');
  await fs.mkdir(data);
  await fs.writeFile(path.join(data,'admin_settings.json'),JSON.stringify({registration_open:true,captcha_enabled:false,email_required:false}));
  const env={...process.env,CRYPTIRC_DATA:data,CRYPTIRC_PORT:String(port),CRYPTIRC_BASE_PATH:'/cryptirc',
    CRYPTIRC_BASE_URL:base,CRYPTIRC_HSTS:'off',CRYPTIRC_REAL_IP_HEADER:'x-real-ip',SSL_CERT_FILE:certFile,
    // Connection pacing has its own tests; this guest joins several times from one address.
    CRYPTIRC_GUEST_CONNECTS_PER_MINUTE:'120'};
  for(const name of ['CRYPTIRC_GUEST_IRC_ADDR','CRYPTIRC_GUEST_IRC_TLS_NAME','CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE'])delete env[name];
  start(CRYPTIRC_CORE_BIN,[],env);
  await until('core',()=>fs.stat(path.join(data,'irc-core.sock')));
  start(CRYPTIRC_BIN,[],env);
  await until('web',()=>fetch(base+'/auth/status').then(r=>r.ok));
  const request=async(route,{token,body,method}={})=>{
    const r=await fetch(base+route,{method:method||(body?'PUT':'GET'),headers:{...(body?{'content-type':'application/json'}:{}),...(token?{authorization:'Bearer '+token}:{})},body:body&&JSON.stringify(body)});
    return {status:r.status,data:await r.json().catch(()=>null)};
  };
  const admin='a'+randomBytes(3).toString('hex'), password='Test-only-'+randomBytes(12).toString('hex');
  assert.equal((await request('/auth/register',{method:'POST',body:{username:admin,password}})).status,200);
  const record=path.join(data,'users',admin+'.json');
  await fs.writeFile(record+'.fixture',JSON.stringify({...JSON.parse(await fs.readFile(record,'utf8')),admin:true}),{mode:0o600});
  await fs.rename(record+'.fixture',record);
  const token=(await request('/auth/login',{method:'POST',body:{username:admin,password}})).data.token;
  assert(token);

  const profile=path.join(tmp,'profile');
  const browser=start(CHROMIUM||'/usr/bin/chromium',['--headless=new','--no-sandbox','--disable-gpu','--no-first-run',
    '--disable-background-networking','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank']);
  const cdpPort=await until('devtools',async()=>Number((await fs.readFile(path.join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0]));
  const target=(await (await fetch('http://127.0.0.1:'+cdpPort+'/json')).json()).find(x=>x.type==='page');
  debuggerSocket=new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{debuggerSocket.onopen=resolve;debuggerSocket.onerror=reject;});
  let seq=0;const pending=new Map();
  debuggerSocket.onmessage=event=>{
    const m=JSON.parse(event.data);
    if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text);
    const reply=pending.get(m.id);
    if(reply){pending.delete(m.id);clearTimeout(reply.timer);if(m.error)reply.reject(new Error(m.error.message));else reply.resolve(m.result);}
  };
  const cdp=(method,params={})=>new Promise((resolve,reject)=>{
    const id=++seq;const timer=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout: '+method));},8000);
    pending.set(id,{resolve,reject,timer});debuggerSocket.send(JSON.stringify({id,method,params}));
  });
  const page=async expression=>{
    const r=await cdp('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});
    if(r.exceptionDetails)throw new Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);
    return r.result.value;
  };
  // Rendered, not just "not marked hidden": a CSS rule can override [hidden].
  const shown=id=>`(()=>{const el=document.getElementById(${JSON.stringify(id)});return !!el&&el.getClientRects().length>0&&getComputedStyle(el).visibility!=='hidden';})()`;
  const shot=async name=>{
    if(!SHOTS)return;
    await fs.mkdir(SHOTS,{recursive:true});
    const {data:png}=await cdp('Page.captureScreenshot',{format:'png'});
    await fs.writeFile(path.join(SHOTS,name+'.png'),Buffer.from(png,'base64'));
  };
  const viewport=(width,height,mobile)=>cdp('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile});
  // A real key press, as a keyboard user makes it (not a scripted click).
  const press=async key=>{
    const code={Enter:13,Tab:9,Escape:27}[key];
    const keys={key,code:key,windowsVirtualKeyCode:code,nativeVirtualKeyCode:code};
    await cdp('Input.dispatchKeyEvent',{type:'keyDown',...keys,...(key==='Enter'?{text:'\r'}:{})});
    await cdp('Input.dispatchKeyEvent',{type:'keyUp',...keys});
  };
  // '' if every visible control in `area` lies inside `box` (a scroll container, or
  // 'viewport' for the page itself) and `box` does not scroll sideways; else what sticks out.
  const fits=(box,area)=>page(`(()=>{
    const page=${JSON.stringify(box)}==='viewport';
    const area=document.querySelector(${JSON.stringify(area)}), box=page?null:document.querySelector(${JSON.stringify(box)});
    if(!area||!page&&!box)return 'missing';
    const sideways=box?box.scrollWidth>box.clientWidth+1:document.documentElement.scrollWidth>innerWidth;
    if(sideways)return 'scrolls sideways';
    const b=box?box.getBoundingClientRect():{left:0,right:innerWidth};
    if(b.left<-1||b.right>innerWidth+1)return 'container wider than the screen';
    for(const el of area.querySelectorAll('input,select,button,b,span,label,p')){
      if(!el.getClientRects().length)continue;
      const r=el.getBoundingClientRect();
      if(r.width&&(r.left<b.left-1||r.right>b.right+1))return (el.id||el.textContent.trim()).slice(0,40)+': '+Math.round(r.left)+'..'+Math.round(r.right)+' outside '+Math.round(b.left)+'..'+Math.round(b.right);
    }
    return '';
  })()`);
  const ADMIN_CARD='.adm-card:has(#admin-guest-networks)';
  // Remove a network from the panel with the keyboard: focus its Remove, press Enter, confirm with Enter.
  const removeByKeyboard=async name=>{
    await page(`Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Remove '+${JSON.stringify(name)}).focus()`);
    await press('Enter');
    await until('confirm dialog',()=>page("!!document.querySelector('[role=alertdialog]')"));
    await page("Array.from(document.querySelectorAll('[role=alertdialog] button')).find(b=>b.textContent==='Remove').focus()");
    await press('Enter');
  };
  await cdp('Runtime.enable');await cdp('Page.enable');await cdp('Network.enable');
  await cdp('Network.setBypassServiceWorker',{bypass:true});
  await cdp('Network.setBlockedURLs',{urls:['https://*','wss://*']});
  await viewport(390,844,true);
  await cdp('Page.navigate',{url:base+'/'});
  await until('page loaded',()=>page("document.readyState==='complete'"));
  await page(`localStorage.setItem('cryptirc_token',${JSON.stringify(token)})`);
  await cdp('Page.navigate',{url:base+'/'});
  await until('signed in',()=>page("typeof sessionToken==='string'&&sessionToken.length>0"),20000);
  // A new account is asked about auto-encrypt first; answer it as an admin would.
  await until('auto-encrypt question answered',()=>page("(()=>{const b=Array.from(document.querySelectorAll('#e2e-dm-question button')).find(b=>b.textContent.trim()==='Keep it off'&&b.getClientRects().length);if(b){b.click();return true;}return false;})()"),8000).catch(()=>{});
  await sleep(300);
  // Keep every admin settings response the page receives, to check for passwords.
  await page("(()=>{const f=window.fetch;window._adminBodies=[];window.fetch=async(...a)=>{const r=await f(...a);if(String(a[0]).includes('/admin/settings'))window._adminBodies.push(await r.clone().text());return r;};})()");
  await page('showAdminPanel()');
  await until('Guest Chat card',()=>page(shown('admin-guest-net-add')));
  assert.match(await page("document.getElementById('admin-guest-networks').textContent"),/No networks yet/);
  assert.equal(await page("document.getElementById('admin-guest-chat').disabled"),true,'cannot enable without a network');
  assert.match(await page("document.getElementById('admin-guest-webirc-hint').textContent"),/X-Real-IP/);
  await page("document.getElementById('admin-guest-chat').scrollIntoView({block:'center'})");
  await shot('admin-empty-phone');
  say('the empty card explains what to do and keeps Guest Chat off');

  const fill=(id,value)=>`(()=>{const el=document.getElementById('admin-guest-net-${id}');el.value=${JSON.stringify(value)};el.dispatchEvent(new Event('input'));})()`;
  const save=async()=>{
    // The button stays disabled until the previous attempt has fully finished.
    await until('save enabled',()=>page("!document.getElementById('admin-guest-net-save').disabled"));
    await page("document.getElementById('admin-guest-net-save').click()");
    await until('saved',()=>page("document.getElementById('admin-guest-net-form').hidden"));
  };
  const secret='pw-'+randomBytes(8).toString('hex');
  await page("document.getElementById('admin-guest-net-add').click()");
  assert(await page(shown('admin-guest-net-host')),'custom server fields shown by default');
  assert.equal(await page(shown('admin-guest-net-webirc-clear-row')),false,'no Remove-password option when adding');
  assert.equal(await page("document.activeElement.id"),'admin-guest-net-name');
  await page(fill('name','Lab A')+';'+fill('host','127.0.0.1')+';'+fill('port',String(labA.port))+';'+fill('webirc',secret));
  await page("document.getElementById('admin-guest-net-save').click()");
  await until('IP without a certificate name is explained',()=>page("/certificate name/.test(document.getElementById('admin-guest-net-hint').textContent)"));
  await page(fill('tls',LAB));
  await shot('admin-form-phone');
  assert.equal(await fits('#admin-body',ADMIN_CARD),'','the open form fits a phone');
  await save();
  // One network and Guest Chat on: it cannot be removed, and the row says why.
  await page("document.getElementById('admin-guest-chat').click()");
  await until('Guest Chat on with one network',()=>page("document.getElementById('admin-guest-chat').getAttribute('aria-checked')==='true'&&!document.getElementById('admin-guest-chat').disabled"));
  assert.equal(await page("document.querySelector('#admin-guest-networks button[data-remove-network]').disabled"),true,'the last network cannot be removed while Guest Chat is on');
  assert.equal(await page("document.querySelector('#admin-guest-networks button[data-remove-network]').getAttribute('aria-describedby')"),'admin-guest-last-network');
  assert.match(await page("document.getElementById('admin-guest-last-network').textContent"),/Turn off Guest Chat to remove its last network/);
  await page("document.getElementById('admin-guest-chat').click()");
  await until('Guest Chat off again',()=>page("document.getElementById('admin-guest-chat').getAttribute('aria-checked')==='false'&&!document.getElementById('admin-guest-chat').disabled"));
  assert.equal(await page("document.querySelector('#admin-guest-networks button[data-remove-network]').disabled"),false);
  assert.equal(await page("document.getElementById('admin-guest-last-network')"),null);
  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('name','Lab B')+';'+fill('host','localhost')+';'+fill('port',String(labB.port))+';'+fill('tls',LAB));
  await save();
  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('webirc','typed-for-a-custom-server'));
  await page("(()=>{const k=document.getElementById('admin-guest-net-kind');k.value='twistednet';k.dispatchEvent(new Event('change'));})()");
  assert.equal(await page("document.getElementById('admin-guest-net-webirc').value"),'','a typed password does not follow a change of destination');
  assert.match(await page("document.getElementById('admin-guest-net-hint').textContent"),/password you typed was cleared/);
  await page("(()=>{const k=document.getElementById('admin-guest-net-kind');k.value='custom';k.dispatchEvent(new Event('change'));k.value='twistednet';k.dispatchEvent(new Event('change'));})()");
  assert.equal(await page(shown('admin-guest-net-host')),false,'the preset has no server fields');
  assert.equal(await page("document.getElementById('admin-guest-net-name').value"),'TwistedNET');
  await save();
  const rows=()=>page("Array.from(document.querySelectorAll('#admin-guest-networks .adm-gnet')).map(r=>r.querySelector('b').textContent+' | '+r.querySelector('span').textContent)");
  const listed=await rows();
  assert.deepEqual(listed.map(r=>r.split(' | ')[0]),['Lab A','Lab B','TwistedNET']);
  assert.match(listed[0],/shares guest IPs \(WEBIRC\)/);
  assert.doesNotMatch(listed[1],/WEBIRC/);
  assert.equal(await page("document.body.innerHTML.includes("+JSON.stringify(secret)+")"),false,'the password never comes back to the page');
  await page("document.getElementById('admin-guest-net-add').click()");
  assert.equal(await page("document.querySelector('#admin-guest-net-kind option[value=twistednet]').disabled"),true,'one TwistedNET preset');
  await page("document.getElementById('admin-guest-net-cancel').click()");
  say('admins add custom networks and the TwistedNET preset from the panel; the WEBIRC password is never shown again');

  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('name','Loop')+';'+fill('host','127.0.0.1')+';'+fill('port','6697')+';'+fill('tls','127.0.0.1'));
  await save();
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Edit Loop').click()");
  assert.equal(await page("document.getElementById('admin-guest-net-tls').value"),'127.0.0.1','an IP server keeps its certificate name in the form');
  await page(fill('name','Loop renamed'));
  await save();
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Remove Loop renamed').click()");
  await until('confirm dialog',()=>page("!!document.querySelector('[role=alertdialog]')"));
  await page("Array.from(document.querySelectorAll('[role=alertdialog] button')).find(b=>b.textContent==='Remove').click()");
  await until('Loop removed',async()=>!(await rows()).some(r=>r.startsWith('Loop')));
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Remove TwistedNET').click()");
  await until('confirm dialog',()=>page("!!document.querySelector('[role=alertdialog]')"));
  assert.match(await page("document.querySelector('[role=alertdialog]').textContent"),/Remove TwistedNET from Guest Chat\?/);
  await page("Array.from(document.querySelectorAll('[role=alertdialog] button')).find(b=>b.textContent==='Remove').click()");
  await until('preset removed',async()=>(await rows()).length===2);
  // An IPv6 server is shown with its address in brackets, so the port is unambiguous.
  assert.equal((await request('/admin/settings',{token,body:{guest_network:{op:'add',name:'Six',host:'::1',port:6697,tls_name:LAB}}})).status,200);
  await page('adminGuestRefresh()');
  assert((await rows()).some(r=>r==='Six | [::1]:6697 · certificate '+LAB),JSON.stringify(await rows()));
  const six=(await request('/admin/settings',{token})).data.guest_networks.find(n=>n.name==='Six');
  assert.equal((await request('/admin/settings',{token,body:{guest_network:{op:'remove',id:six.id,rev:six.rev}}})).status,200);
  await page('adminGuestRefresh()');
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Edit Lab B').click()");
  assert.equal(await page("document.getElementById('admin-guest-net-host').value"),'localhost');
  assert.equal(await page("document.getElementById('admin-guest-net-tls').value"),LAB);
  assert.equal(await page(shown('admin-guest-net-webirc-clear-row')),false,'no Remove option without a saved password');
  await page(fill('name','Lab Bee'));
  await save();
  assert.deepEqual((await rows()).map(r=>r.split(' | ')[0]),['Lab A','Lab Bee']);
  await page("document.getElementById('admin-guest-chat').click()");
  await until('Guest Chat on',()=>page("document.getElementById('admin-guest-chat').getAttribute('aria-checked')==='true'"));
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Edit Lab A').click()");
  assert(await page(shown('admin-guest-net-webirc-clear-row')),'a saved password can be removed');
  assert.match(await page("document.getElementById('admin-guest-net-webirc').placeholder"),/Leave blank to keep/);
  assert.match(await page("document.getElementById('admin-guest-net-hint').textContent"),/disconnects guests/);
  assert.match(await page("document.getElementById('admin-guest-net-hint').textContent"),/If you change the server, its WEBIRC password is removed/);
  assert.equal(await page("document.getElementById('admin-guest-net-webirc').value"),'','the saved password is never put back into the form');
  assert.equal(await page("Array.from(document.querySelectorAll('input')).some(i=>i.value===%s)".replace('%s',JSON.stringify(secret))),false);
  await page("document.getElementById('admin-guest-net-form').scrollIntoView({block:'start'})");
  await shot('admin-edit-phone');
  assert.equal(await fits('#admin-body',ADMIN_CARD),'','the edit form and the list fit a phone');
  const labAId=(await request('/admin/settings',{token})).data.guest_networks.find(n=>n.name==='Lab A').id;
  await page("document.getElementById('admin-guest-net-cancel').click()");
  assert.equal(await page('document.activeElement.dataset.network'),labAId,'closing returns focus to the edited row');
  await page('adminGuestRefresh()');
  assert.equal(await page('document.activeElement.dataset.network'),labAId,'a redraw keeps focus on the same button');

  // Moving a network that has a password: saved without it, and the panel says so.
  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('name','Temp')+';'+fill('host','temp.lab.invalid')+';'+fill('webirc','temp-pass-1'));
  await save();
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Edit Temp').click()");
  await page(fill('port','7000'));
  await save();
  await until('told the password was removed',()=>page("document.body.textContent.includes('Its WEBIRC password was removed because the server changed')"));
  assert.doesNotMatch((await rows()).find(r=>r.startsWith('Temp')),/WEBIRC/);
  // Escape on the confirmation: nothing is removed and focus is back on Remove.
  await page("Array.from(document.querySelectorAll('#admin-guest-networks button')).find(b=>b.getAttribute('aria-label')==='Remove Temp').focus()");
  await press('Enter');
  await until('confirm dialog',()=>page("!!document.querySelector('[role=alertdialog]')"));
  await press('Escape');
  await until('dialog closed',()=>page("!document.querySelector('[role=alertdialog]')"));
  await until('focus back on Remove',()=>page("document.activeElement?.getAttribute('aria-label')==='Remove Temp'"));
  assert((await rows()).some(r=>r.startsWith('Temp')),'cancelled: still listed');
  await removeByKeyboard('Temp');
  await until('Temp removed',async()=>!(await rows()).some(r=>r.startsWith('Temp')));
  await until('focus lands on a row or Add network after removing',()=>page("!!document.activeElement?.dataset?.network||document.activeElement?.id==='admin-guest-net-add'"));
  await viewport(1280,860,false);
  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('name','A rather long network name for layout')+';'+fill('host','irc.a-rather-long-hostname-for-layout.lab.invalid'));
  await page("document.getElementById('admin-guest-networks').scrollIntoView({block:'center'})");
  await shot('admin-list-desktop');
  assert.equal(await fits('#admin-body',ADMIN_CARD),'','the list and the open form fit on desktop');
  await page("document.getElementById('admin-guest-net-cancel').click()");
  say('edit keeps the saved password unless changed, a server change drops it (and says so), removal works from the keyboard, and the card fits');

  // Closing and reopening the panel while a save is on its way: the reopened panel
  // shows the save (even if its own view is older), and nothing throws.
  await page(`(()=>{const f=window.fetch;window._hold={};
    window.fetch=async(...a)=>{const gate=String(a[1]?.body||'').includes('guest_network')?'put':String(a[0]).endsWith('/admin/users')?'users':'';
      if(gate&&window._hold[gate])await window._hold[gate].promise;return f(...a);};
    window._gate=name=>{let release;const promise=new Promise(r=>{release=r;});window._hold[name]={promise,release};};
    window._open=name=>{const h=window._hold[name];delete window._hold[name];h.release();};})()`);
  await page("window._gate('put')");
  await page("document.getElementById('admin-guest-net-add').click()");
  await page(fill('name','Slow')+';'+fill('host','slow.lab.invalid')+';'+fill('webirc','slow-pass-1'));
  await until('save enabled',()=>page("!document.getElementById('admin-guest-net-save').disabled"));
  await page("document.getElementById('admin-guest-net-save').click()");
  assert.equal(await page("Array.from(document.querySelectorAll('#admin-guest-networks button[data-network]')).every(b=>b.disabled)"),true,'Edit waits while the form saves');
  assert.equal(await page("document.getElementById('admin-guest-net-add').disabled"),true,'and so does Add network');
  await page('closeAdminPanel()');
  assert.equal(await page("document.getElementById('admin-guest-net-webirc').value"),'','closing the panel clears a typed password, even while its save runs');
  await page("window._gate('users')");
  const seen=await page('window._adminBodies.length');
  await page('void showAdminPanel()');
  await until('the reopened panel has its (older) view',()=>page(`window._adminBodies.length>${seen}`));
  assert.equal(await page("window._adminBodies.at(-1).includes('slow.lab.invalid')"),false,'the reopened panel read the list before the save');
  await page("window._open('put')");
  await until('the save answered',()=>page("window._adminBodies.some(b=>b.includes('slow.lab.invalid'))"));
  await sleep(300);
  await page("window._open('users')");
  await until('Guest Chat card',()=>page(shown('admin-guest-net-add')));
  assert((await rows()).some(r=>r.startsWith('Slow')),'the reopened panel shows the save that finished while it loaded');
  assert.equal(await page(shown('admin-guest-net-form')),false,'the old form does not open in the new panel');
  assert.deepEqual(errors,[]);
  await removeByKeyboard('Slow');
  await until('Slow removed',async()=>!(await rows()).some(r=>r.startsWith('Slow')));
  say('a save that finishes while the panel is reopened is shown there, without errors');

  const bodies=await page('window._adminBodies');
  assert(bodies.length>10,'admin responses were recorded');
  for(const credential of [secret,'temp-pass-1','typed-for-a-custom-server','slow-pass-1'])
    assert(!bodies.some(b=>b.includes(credential)),'a WEBIRC password appears in an admin settings response');
  assert(!JSON.stringify((await request('/admin/settings',{token})).data).includes(secret));
  say('no admin settings response the page received (saves included) carries a WEBIRC password');

  // A newer view in which the host manages the list (as after a restart with a host
  // override) closes an open Add form. (Last admin step: the page reloads below.)
  await page("document.getElementById('admin-guest-net-add').click()");
  assert(await page(shown('admin-guest-net-form')));
  await page("adminGuestShow({..._adminGuest,guest_networks_locked:true,guest_settings_version:_adminGuest.guest_settings_version+1})");
  assert.equal(await page(shown('admin-guest-net-form')),false,'the form closes when the host takes over the list');
  assert.equal(await page(shown('admin-guest-net-add')),false);
  // A view from an older server (no list token, as after a rollback): reload first;
  // only switching off is offered.
  await page("adminGuestShow({..._adminGuest,guest_networks_locked:false,guest_networks_rev:undefined,guest_chat_enabled:false,guest_settings_version:_adminGuest.guest_settings_version+1})");
  assert.match(await page("document.getElementById('admin-guest-server-hint').textContent"),/older version of CryptIRC\. Reload the page/);
  assert.equal(await page(shown('admin-guest-net-add')),false,'no Add network on an older server');
  assert.equal(await page("document.querySelectorAll('#admin-guest-networks button').length"),0,'no Edit or Remove either');
  assert.equal(await page("document.getElementById('admin-guest-chat').disabled"),true,'and no switch-on');
  // Older servers number none of their views: only the newest read is current then.
  assert.equal(await page("adminGuestShow({..._adminGuest,guest_settings_run:'',guest_settings_version:0,guest_chat_enabled:true},true)"),true);
  assert.equal(await page("adminGuestShow({..._adminGuest,guest_settings_run:'',guest_settings_version:0,guest_chat_enabled:false},false)"),false,'an unversioned view from an older read is not applied');
  assert.equal(await page("document.getElementById('admin-guest-chat').getAttribute('aria-checked')"),'true');
  say('a list the host takes over closes the open form; an older server\'s view asks for a reload');

  // The guest side: signed out, same browser.
  await viewport(390,844,true);
  await page("localStorage.removeItem('cryptirc_token')");
  await cdp('Network.setExtraHTTPHeaders',{headers:{'X-Real-IP':'10.9.0.9'}});
  await cdp('Page.navigate',{url:base+'/'});
  await until('guest entry',()=>page(shown('guest-open')));
  await page("document.getElementById('guest-open').click()");
  await until('network picker',()=>page(shown('guest-network')));
  assert.equal(await page('document.activeElement.id'),'guest-network','with a choice, focus starts at the network');
  assert.equal(await page("document.getElementById('guest-connect').getAttribute('aria-describedby')"),'guest-network-only guest-ip-live','Join is described by the destination and the IP notice');
  assert.equal(await page("document.getElementById('guest-nick').getAttribute('aria-describedby')"),'guest-network-only guest-ip-live','so is the nickname field, where focus starts with one network');
  assert.equal(await page(shown('guest-ip-notice')),false,'the notice older scripts use stays hidden');
  assert.equal(await page("document.getElementById('guest-ip-notice').textContent"),'Your IP address is shared with the IRC network.','and keeps its text for them');
  assert.deepEqual(await page("Array.from(document.querySelectorAll('#guest-network option')).map(o=>o.textContent)"),['Lab A','Lab Bee']);
  assert.equal(await page("document.getElementById('guest-ip-live').textContent"),'Your IP address is shared with Lab A.');
  await shot('guest-picker-phone');
  assert.equal(await fits('viewport','#guest-panel'),'','the picker and form fit a phone');
  await page("(()=>{const s=document.getElementById('guest-network');s.value=s.options[1].value;s.dispatchEvent(new Event('change'));})()");
  assert.equal(await page("document.getElementById('guest-ip-live').textContent"),'','no notice for a network without WEBIRC');
  assert.equal(await page("document.getElementById('guest-ip-live').getAttribute('aria-live')"),'polite','the notice region stays mounted to be announced');
  await page("(()=>{const s=document.getElementById('guest-network');s.value=s.options[0].value;s.dispatchEvent(new Event('change'));})()");
  await page("document.getElementById('guest-nick').value='browserguest';document.getElementById('guest-channel').value='#netlab';document.getElementById('guest-connect').click()");
  await until('guest joined Lab A',()=>page("/Connected to #netlab on Lab A as browserguest/.test(document.getElementById('guest-status').textContent)"));
  const wire=labA.sessions.at(-1);
  assert.deepEqual(wire[0].split(' ').slice(0,1).concat(wire[0].split(' ').slice(2)),['WEBIRC','cgiirc','10.9.0.9','10.9.0.9']);
  assert.equal(wire[0].split(' ')[1],secret);
  assert.equal(await page("document.getElementById('guest-network').disabled"),true,'the network is fixed while connected');
  say('the guest picks a network by name, sees when its IP is shared, and joins it with WEBIRC');

  const labANet=(await request('/admin/settings',{token})).data.guest_networks.find(n=>n.name==='Lab A');
  assert.equal((await request('/admin/settings',{token,body:{guest_network:{op:'remove',id:labANet.id,rev:labANet.rev}}})).status,200);
  await until('guest told why',()=>page("/changed or removed this IRC network/.test(document.getElementById('guest-status').textContent)"));
  await until('picker refreshed',()=>page("Array.from(document.querySelectorAll('#guest-network option')).map(o=>o.textContent).join()==='Lab Bee'"));
  assert.equal(await page(shown('guest-network')),false,'one network: no picker');
  assert.equal(await page("document.getElementById('guest-network-only').textContent"),'IRC network: Lab Bee','the destination is still named');
  assert.match(await page("document.getElementById('guest-status').textContent"),/no longer offered; Lab Bee is selected now/);
  assert.equal(await page("document.getElementById('guest-ip-live').textContent"),'');
  await shot('guest-after-removal-phone');
  const bee=(await request('/admin/settings',{token})).data.guest_networks.find(n=>n.name==='Lab Bee');
  const beeSecret='pw-'+randomBytes(8).toString('hex');
  assert.equal((await request('/admin/settings',{token,body:{guest_network:{op:'update',id:bee.id,rev:bee.rev,name:bee.name,host:bee.host,port:bee.port,tls_name:bee.tls_name,webirc:'set',webirc_password:beeSecret}}})).status,200);
  const beforeB=labB.accepts();
  await page("document.getElementById('guest-nick').value='browserguest2';document.getElementById('guest-channel').value='#netlab';document.getElementById('guest-connect').click()");
  await until('told the settings changed',()=>page("/The settings for Lab Bee changed: it now receives your IP address/.test(document.getElementById('guest-status').textContent)"));
  assert.equal(labB.accepts(),beforeB,'a join made with the old settings never opens a connection to the server');
  assert.equal(await page("document.getElementById('guest-ip-live').textContent"),'Your IP address is shared with Lab Bee.');
  await page("document.getElementById('guest-nick').value='browserguest2';document.getElementById('guest-channel').value='#netlab';document.getElementById('guest-connect').click()");
  await until('joined after seeing the notice',()=>page("/Connected to #netlab on Lab Bee/.test(document.getElementById('guest-status').textContent)"));
  assert.equal(labB.sessions.at(-1)[0].split(' ')[1],beeSecret);
  say('a join is refused when the network\'s settings changed after the page showed them; the page explains and shows the new notice');
  // Two WEBIRC networks listed together; the guest picks the second.
  await page("document.getElementById('guest-disconnect').click()");
  const seaSecret='pw-'+randomBytes(8).toString('hex');
  assert.equal((await request('/admin/settings',{token,body:{guest_network:{op:'add',name:'Lab Sea',host:'127.0.0.1',port:labA.port,tls_name:LAB,webirc_password:seaSecret}}})).status,200);
  await page("document.getElementById('guest-back').click()");
  await page("document.getElementById('guest-open').click()");
  await until('both listed',()=>page("Array.from(document.querySelectorAll('#guest-network option')).map(o=>o.textContent).join()==='Lab Bee,Lab Sea'"));
  await page("(()=>{const s=document.getElementById('guest-network');s.value=s.options[1].value;s.dispatchEvent(new Event('change'));})()");
  assert.equal(await page("document.getElementById('guest-ip-live').textContent"),'Your IP address is shared with Lab Sea.');
  const beforeSea=[labA.sessions.length,labB.accepts()];
  await page("document.getElementById('guest-nick').value='seaguest';document.getElementById('guest-channel').value='#netlab';document.getElementById('guest-connect').click()");
  await until('joined Lab Sea',()=>page("/Connected to #netlab on Lab Sea/.test(document.getElementById('guest-status').textContent)"));
  assert.equal(labA.sessions.length,beforeSea[0]+1);
  assert.equal(labB.accepts(),beforeSea[1],'the other WEBIRC network got no connection');
  assert.equal(labA.sessions.at(-1)[0].split(' ')[1],seaSecret,'the chosen network gets its own password');
  say('with two WEBIRC networks listed, the second one chosen receives only its own password');
  assert.equal(await fits('viewport','#guest-panel'),'','the conversation fits a phone');
  assert.equal((await request('/admin/settings',{token,body:{guest_chat_enabled:false}})).status,200);
  await until('guest told Guest Chat was turned off',()=>page("/disabled by an administrator/.test(document.getElementById('guest-status').textContent)"));
  await until('nothing to join',()=>page("document.getElementById('guest-connect').disabled"));
  assert.match(await page("document.getElementById('guest-status').textContent"),/disabled by an administrator/,'the reason stays on screen');
  // Opened again while unavailable: the panel says so and offers Check again.
  await page("document.getElementById('guest-back').click()");
  await page("document.getElementById('guest-open').click()");
  await until('unavailable panel',()=>page(shown('guest-retry')));
  assert.match(await page("document.getElementById('guest-status').textContent"),/not available right now/);
  assert.equal(await page('document.activeElement.id'),'guest-retry');
  assert.deepEqual(errors,[]);
  say('removing the network ends the guest session with a reason and refreshes the list');
  process.kill(-browser.pid,'SIGTERM');
} catch(e) {
  for(const child of children)if(child.logs)console.error(child.logs.slice(-2000));
  throw e;
} finally {
  debuggerSocket?.close();
  for(const server of fixtures)server.close();
  for(const child of children)if(child.pid&&child.exitCode===null&&child.signalCode===null){try{process.kill(-child.pid,'SIGTERM');}catch(e){if(e.code!=='ESRCH')throw e;}}
  await sleep(300);
  await fs.rm(tmp,{recursive:true,force:true,maxRetries:5});
}
