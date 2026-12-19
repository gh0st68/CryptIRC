// Guest policy and lifecycle against the disposable CryptIRC + linked IRC lab.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import * as fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, IRC_PORT, IRC_LEAF_PORT}=process.env;
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN && Number(IRC_PORT)>1024 && Number(IRC_LEAF_PORT)>1024, 'Set the binary paths and lab’s linked IRC ports');
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'gp.'));
const suffix=randomBytes(3).toString('hex');
const admin='a'+suffix, user='u'+suffix, guest='g'+suffix, observer='o'+suffix, channel='#guest-'+suffix;
const password='Test-only-'+randomBytes(12).toString('hex');
const children=[], clients=[];
let peer, base, stall, stallPeer;
const file=path.join(tmp,'admin_settings.json');
async function until(label, test, ms=15000) {
  const expires=Date.now()+ms;
  while(Date.now()<expires){const value=await test();if(value){return value;}await delay(50);}
  throw new Error('Timed out: '+label);
}
async function request(route,options={}) {
  const {token,body,method='GET'}=options;
  const res=await fetch(base+route,{method,headers:{...(body?{'content-type':'application/json'}:{}),...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});
  return {status:res.status,data:await res.json().catch(()=>null)};
}
function start(binary,env) {
  const child=spawn(binary,[],{env,stdio:['ignore','ignore','pipe'],detached:true});
  child.stderr.on('data',chunk=>{child.logs=((child.logs||'')+chunk).slice(-4000);});
  child.on('error',e=>{child.logs=String(e);});
  children.push(child);
  return child;
}
async function stop(child) {
  if(!child.pid||child.exitCode!==null||child.signalCode!==null)return;
  process.kill(-child.pid,'SIGTERM');
  await until('server exits',()=>child.exitCode!==null||child.signalCode!==null);
}
async function socket(route) {
  const ws=new WebSocket(base.replace('http:','ws:')+route);
  clients.push(ws);
  const messages=[];
  ws.onmessage=e=>messages.push(JSON.parse(e.data));
  await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=()=>reject(new Error('WS upgrade refused'));});
  return {ws,messages,send:m=>ws.send(JSON.stringify(m)),wait:type=>until(type,()=>messages.find(m=>m.type===type))};
}
const say=message=>console.log('ok '+message);
try {
  const holder=net.createServer();
  await new Promise((resolve,reject)=>{holder.once('error',reject);holder.listen(0,'127.0.0.1',resolve);});
  const port=holder.address().port;
  await new Promise((resolve,reject)=>holder.close(e=>e?reject(e):resolve()));
  base=`http://127.0.0.1:${port}/lab-chat`;
  const settings={registration_open:true,captcha_enabled:false,email_required:false};
  await fs.writeFile(file,JSON.stringify(settings));
  const env={...process.env,CRYPTIRC_DATA:tmp,CRYPTIRC_PORT:String(port),CRYPTIRC_BASE_PATH:'/lab-chat',
    CRYPTIRC_BASE_URL:base,CRYPTIRC_HSTS:'off',CRYPTIRC_GUEST_IRC_ADDR:'127.0.0.1:'+IRC_PORT};
  delete env.CRYPTIRC_GUEST_IRC_TLS_NAME;
  const boot=async (envOverride=env)=>{
    const web=start(CRYPTIRC_BIN,envOverride);
    await until('web ready',()=>request('/auth/status').then(x=>x.status===200).catch(()=>false));
    return web;
  };
  start(CRYPTIRC_CORE_BIN,env);
  await until('core ready',()=>fs.stat(path.join(tmp,'irc-core.sock')).catch(()=>null));
  let web=await boot();
  // What this version's guest page offers (pages before 0.5.52 read guest_chat_enabled).
  const status=async()=> (await request('/auth/status')).data.guest_networks.length>0;
  const legacyStatus=async()=> (await request('/auth/status')).data.guest_chat_enabled;
  // As the panel does: a switch-on names the network list it was shown.
  const listRev=async token=>(await request('/admin/settings',{token})).data?.guest_networks_rev;
  // (`revToken` reads the token: a non-admin is refused with a valid body too.)
  const set=async(on,token,revToken=token)=>request(on?'/admin/settings/guest-on':'/admin/settings',{method:'PUT',token,body:{guest_chat_enabled:on,...(on?{guest_networks_rev:await listRev(revToken)}:{})}});
  assert.equal(await status(),false);
  assert.equal((await request('/auth/status')).data.guest_uploads_enabled,false);
  await assert.rejects(socket('/guest/ws'),/upgrade refused/);
  assert.equal((await set(true)).status,401);
  say('guest chat defaults to off and unauthenticated writes are denied');
  for(const username of [admin,user]){
    assert.equal((await request('/auth/register',{method:'POST',body:{username,password}})).status,200);
  }
  const adminRecord=path.join(tmp,'users',admin+'.json');
  await fs.writeFile(adminRecord+'.fixture',JSON.stringify({...JSON.parse(await fs.readFile(adminRecord,'utf8')),admin:true}),{mode:0o600});
  await fs.rename(adminRecord+'.fixture',adminRecord);
  const login=async username=>{
    const result=await request('/auth/login',{method:'POST',body:{username,password}});
    assert.equal(result.status,200);assert(result.data.token);
    return result.data.token;
  };
  let adminToken=await login(admin);
  const userToken=await login(user);
  assert.equal((await set(true,userToken,adminToken)).status,403);
  const setUploads=async(on,token,revToken=token)=>request(on?'/admin/settings/guest-on':'/admin/settings',{method:'PUT',token,body:{guest_uploads_enabled:on,...(on?{guest_networks_rev:await listRev(revToken)}:{})}});
  assert.equal((await setUploads(true,userToken,adminToken)).status,403);
  assert.equal((await set(true,adminToken)).status,200);
  assert.equal(await status(),true);
  assert.equal(await legacyStatus(),true,'older pages can join the host server without WEBIRC through /guest/ws');
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_chat_enabled,true);
  say('only administrators can enable Guest Chat; enable is persisted');

  await stop(web);
  web=await boot();
  assert.equal(await status(),true);
  adminToken=await login(admin);
  assert.equal((await request('/admin/settings',{method:'PUT',token:adminToken,body:{registration_open:false}})).status,200);
  assert.equal(await status(),true);
  say('Guest Chat remains enabled after web restart and closing account registration');

  const lines=[];
  peer=net.createConnection(Number(IRC_LEAF_PORT),'127.0.0.1');
  let partial='';
  const sendIrc=line=>peer.write(line+'\r\n');
  peer.setEncoding('utf8');
  peer.on('error',()=>{});
  peer.on('data',chunk=>{
    const rows=(partial+chunk).split('\r\n');partial=rows.pop();
    for(const row of rows){lines.push(row);if(row.startsWith('PING '))sendIrc('PONG '+row.slice(5));}
  });
  await new Promise((resolve,reject)=>{peer.once('connect',resolve);peer.once('error',reject);});
  sendIrc(`NICK ${observer}`);sendIrc('USER guesttest 0 * :Disposable observer');
  await until('leaf registers',()=>lines.some(l=>l.includes(` 001 ${observer} `)));
  sendIrc('JOIN '+channel);
  await until('leaf joins',()=>lines.some(l=>l.includes(` 366 ${observer} ${channel} `)));
  const room=await socket('/guest/ws');
  room.send({type:'connect',nick:guest,channel});
  assert.equal((await room.wait('ready')).nick,guest);
  await until('guest join crosses link',()=>lines.some(l=>l.startsWith(':'+guest+'!')&&l.includes(' JOIN ')&&l.endsWith(channel)));
  const accounts=(await fs.readdir(path.join(tmp,'users'))).filter(n=>n.endsWith('.json')).sort();
  assert.deepEqual(accounts,[admin+'.json',user+'.json'].sort());
  assert.equal((await request('/auth/me')).status,401);
  assert.equal((await request('/auth/register',{method:'POST',body:{username:guest,password}})).status,403);
  const accountSocket=await socket('/ws');
  await accountSocket.wait('auth_required');
  accountSocket.send({type:'connect',nick:guest,channel});
  await until('account WS closes',()=>accountSocket.ws.readyState===WebSocket.CLOSED);
  assert(!accountSocket.messages.some(m=>m.type==='auth_ok'));
  say('guest has no account identity and cannot authenticate to the account WebSocket');

  const other=await socket('/guest/ws');
  other.send({type:'connect',nick:guest,channel});
  assert.match((await other.wait('error')).message,/nickname/i);
  await until('duplicate nick guest WS closes',()=>other.ws.readyState===WebSocket.CLOSED);
  const unsupported=await socket('/guest/ws');
  unsupported.send({type:'raw',line:'WHO'});
  await until('unrecognized guest handshake closes',()=>unsupported.ws.readyState===WebSocket.CLOSED);
  say('nickname conflicts report an error and raw commands are not part of the guest protocol');

  const persisted=await fs.readFile(file,'utf8');
  await fs.writeFile(file,'{invalid');
  const failedDisable=await set(false,adminToken);
  assert.equal(failedDisable.status,500);
  assert.equal(await status(),false);
  assert.match(failedDisable.data.message,/off now.*not.*saved/i);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_chat_unsaved,true);
  assert.match((await room.wait('error')).message,/disabled/i);
  await until('active guest WebSocket closes after disable',()=>room.ws.readyState===WebSocket.CLOSED);
  await until('IRC observer sees guest QUIT after disable',()=>lines.some(l=>l.startsWith(':'+guest+'!')&&l.includes(' QUIT ')));
  await assert.rejects(socket('/guest/ws'),/upgrade refused/);
  say('admin disable revokes live access even when settings cannot be saved');
  await fs.writeFile(file,persisted);
  await stop(web);
  web=await boot();
  assert.equal(await status(),false,'failed disable must survive restart even with the old enabled settings restored');
  adminToken=await login(admin);
  assert.equal((await set(false,adminToken)).status,200);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_chat_unsaved,false);
  assert.equal((await set(true,adminToken)).status,200);
  const second=await socket('/guest/ws');
  const secondNick='h'+suffix;
  second.send({type:'connect',nick:secondNick,channel});
  await second.wait('ready');
  second.ws.send(new Uint8Array([1,2,3]));
  assert.match((await second.wait('notice')).message,/uploads.*off/i);
  second.messages.splice(0);
  sendIrc('MODE '+channel+' +m');
  await until('channel is moderated',()=>lines.some(l=>l.includes(` MODE ${channel} +m`)));
  second.send({type:'msg',text:'moderated-'+suffix});
  assert.equal((await second.wait('queued')).text,'moderated-'+suffix);
  assert.match((await second.wait('notice')).message,/rejected/i);
  assert(!lines.some(l=>l.includes(` PRIVMSG ${channel} :moderated-`)));
  say('channel send refusal is surfaced and local echo does not claim delivery');
  sendIrc('MODE '+channel+' -m');
  await until('channel is unmoderated',()=>lines.some(l=>l.includes(` MODE ${channel} -m`)));
  assert.equal((await setUploads(true,adminToken)).status,200);
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_uploads_enabled,true);
  const uploader=await socket('/guest/ws');
  const uploaderNick='j'+suffix;
  uploader.send({type:'connect',nick:uploaderNick,channel});
  assert.equal((await uploader.wait('ready')).uploads,true);
  const payload='guest attachment '+suffix;
  uploader.ws.send(new TextEncoder().encode('note.txt\n'+payload));
  const link=(await uploader.wait('message')).text;
  assert(link.startsWith(base+'/guest/files/'));
  await until('attachment link crosses IRC',()=>lines.some(l=>l.startsWith(':'+uploaderNick+'!')&&l.endsWith(' :'+link)));
  for(let i=0;i<12;i++) {
    const missing=await fetch(base+'/guest/files/00000000-0000-0000-0000-000000000000');
    assert.equal(missing.status,404,'missing files do not consume a download bucket');
  }
  const download=await fetch(link);
  assert.equal(download.status,200);
  assert.equal(download.headers.get('content-type'),'application/octet-stream');
  assert.equal(download.headers.get('content-disposition'),'attachment; filename="note.txt"');
  assert.equal(await download.text(),payload);
  for(let i=0;i<9;i++) assert.equal((await fetch(link,{method:'HEAD'})).status,200);
  assert.equal((await fetch(link,{method:'HEAD'})).status,429);
  uploader.ws.send(new TextEncoder().encode('second.txt\nanother attachment'));
  assert.match((await uploader.wait('notice')).message,/wait 30 seconds/i);
  const uploadsSaved=await fs.readFile(file,'utf8');
  await fs.writeFile(file,'null');
  assert.equal((await setUploads(false,adminToken)).status,500);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_uploads_unsaved,true);
  assert.equal((await fetch(link)).status,404);
  await fs.writeFile(file,uploadsSaved);
  assert.equal(uploader.ws.readyState,WebSocket.OPEN);
  await stop(web);
  web=await boot();
  assert.equal(await status(),true);
  assert.equal((await request('/auth/status')).data.guest_uploads_enabled,false,'upload disable remains off after a failed settings write and restart');
  adminToken=await login(admin);
  assert.equal((await setUploads(false,adminToken)).status,200);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_uploads_unsaved,false);
  assert.equal((await request('/auth/status')).data.guest_uploads_enabled,false);
  say('only admins can enable guest uploads; download bytes match and disable revokes the link without disconnecting chat');
  assert.equal((await set(false,adminToken)).status,200);
  await until('linked IRC observer sees second guest QUIT',()=>lines.some(l=>l.startsWith(':'+secondNick+'!')&&l.includes(' QUIT ')));

  await stop(web);
  web=await boot();
  assert.equal(await status(),false);
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_chat_enabled,false);
  say('disabling remains in effect after restart');

  // A loopback TCP fixture accepts the TLS ClientHello but never answers. The
  // guest transport must close promptly when the browser leaves, not after the
  // configured eight-second network setup timeout.
  await stop(web);
  let greeted=false, tcpClosed=false;
  stall=net.createServer(s=>{
    stallPeer=s;
    s.on('error',()=>{});
    s.on('data',()=>{greeted=true;});
    s.on('close',()=>{tcpClosed=true;});
  });
  await new Promise((resolve,reject)=>{stall.once('error',reject);stall.listen(0,'127.0.0.1',resolve);});
  web=await boot({...env,CRYPTIRC_GUEST_IRC_ADDR:`127.0.0.1:${stall.address().port}`,CRYPTIRC_GUEST_IRC_TLS_NAME:'localhost'});
  assert.equal((await set(true,await login(admin))).status,200);
  const pending=await socket('/guest/ws');
  pending.send({type:'connect',nick:guest,channel});
  await until('fixture sees pending IRC TLS handshake',()=>greeted);
  pending.ws.close();
  await until('pending IRC transport closes before the dial timeout',()=>tcpClosed,2500);
  say('closing a guest cancels an in-progress IRC TLS setup');
  await stop(web);
  await new Promise(resolve=>stall.close(resolve));
  let heartbeat=false;
  stall=net.createServer(s=>{
    stallPeer=s;
    let remaining='';
    s.setEncoding('utf8');
    s.on('error',()=>{});
    s.on('data',chunk=>{
      const rows=(remaining+chunk).split('\r\n'); remaining=rows.pop();
      for(const row of rows){
        if(row.startsWith('USER '))s.write(`:guest-lab 001 ${guest} :Welcome\r\n`);
        if(row.startsWith('JOIN '))s.write(`:${guest}!guest@lab.invalid JOIN :${channel}\r\n`);
        if(row.startsWith('PING '))heartbeat=true;
      }
    });
  });
  await new Promise((resolve,reject)=>{stall.once('error',reject);stall.listen(0,'127.0.0.1',resolve);});
  web=await boot({...env,CRYPTIRC_GUEST_IRC_ADDR:`127.0.0.1:${stall.address().port}`});
  const silent=await socket('/guest/ws');
  silent.send({type:'connect',nick:guest,channel});
  assert.equal((await silent.wait('ready')).nick,guest);
  assert.match((await until('nonresponsive IRC is disconnected',()=>silent.messages.find(m=>m.type==='error'),110000)).message,/IRC network stopped responding/i);
  assert(heartbeat);
  await until('silent IRC guest WebSocket closes',()=>silent.ws.readyState===WebSocket.CLOSED);
  say('IRC PING timeout releases a joined guest even while its WebSocket stays alive');

  await stop(web);
  const guiEnv={...env}; delete guiEnv.CRYPTIRC_GUEST_IRC_ADDR;
  web=await boot(guiEnv);
  adminToken=await login(admin);
  const edit=(op,token)=>request('/admin/settings',{method:'PUT',token,body:{guest_network:op}});
  const preset={op:'add',name:'TwistedNET',preset:'twistednet'};
  const revOf=async id=>(await request('/admin/settings',{token:adminToken})).data.guest_networks.find(n=>n.id===id).rev;
  assert.equal((await edit(preset,await login(user))).status,403);
  assert.equal((await edit({op:'add',name:'Elsewhere',preset:'unlisted'},adminToken)).status,400,'presets are a fixed list');
  assert.equal((await request('/admin/settings',{method:'PUT',token:adminToken,body:{guest_irc_server:'twistednet'}})).status,400,'0.5.51 panels are asked to refresh');
  assert.equal((await set(true,adminToken)).status,409,'a network must be added before enabling Guest Chat');
  assert.equal((await edit(preset,adminToken)).status,200);
  const selectable=(await request('/admin/settings',{token:adminToken})).data;
  assert.deepEqual(selectable.guest_networks.map(n=>[n.id,n.kind,n.webirc_set,n.usable]),[['twistednet','twistednet',false,true]]);
  assert.equal(selectable.guest_chat_available,true);
  assert.equal(selectable.guest_networks_locked,false);
  assert.equal(await status(),false,'adding a network does not enable Guest Chat');
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_irc_server,'none','the saved "on" was made under the removed host override: an older build must not switch on the preset');
  await stop(web);
  web=await boot(guiEnv);
  adminToken=await login(admin);
  assert.deepEqual((await request('/admin/settings',{token:adminToken})).data.guest_networks.map(n=>n.id),['twistednet']);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_chat_enabled,false,'an "on" made for the host override does not apply to the panel list');
  assert.equal((await set(true,adminToken)).status,200);
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_irc_server,'twistednet','switched on here, an older build offers the same preset after a rollback');
  assert.deepEqual((await request('/auth/status')).data.guest_networks.map(({id,name,webirc})=>({id,name,webirc})),[{id:'twistednet',name:'TwistedNET',webirc:false}]);
  assert.equal(await legacyStatus(),false,'older pages offer no join their endpoint would refuse (a panel network)');
  assert.equal((await edit({op:'remove',id:'twistednet',rev:await revOf('twistednet')},adminToken)).status,409,'the last network stays while Guest Chat is on');
  assert.equal((await edit({op:'add',name:'Lab',host:'irc.lab.invalid',port:6697},adminToken)).status,200,'networks can be added while Guest Chat is on');
  assert.equal((await edit({op:'remove',id:'twistednet',rev:await revOf('twistednet')},adminToken)).status,200);
  assert.equal(JSON.parse(await fs.readFile(file,'utf8')).guest_irc_server,'panel','an older build offers nothing it cannot reach');
  assert.equal((await set(false,adminToken)).status,200);
  const lab=(await request('/admin/settings',{token:adminToken})).data.guest_networks[0];
  assert.equal(lab.kind,'custom');
  assert.equal((await edit({op:'remove',id:lab.id,rev:lab.rev},adminToken)).status,200);
  assert.equal((await request('/admin/settings',{token:adminToken})).data.guest_chat_available,false);
  assert.deepEqual(JSON.parse(await fs.readFile(file,'utf8')).guest_networks,[]);
  say('admin-only network list persists, stays off until enabled, and keeps one network while in use');
} catch(error) {
  for(const child of children)if(child.logs)console.error(child.logs);
  throw error;
} finally {
  peer?.destroy();
  stallPeer?.destroy();
  stall?.close();
  for(const ws of clients)if(ws.readyState<WebSocket.CLOSING)ws.close();
  await Promise.all(children.map(stop));
  await fs.rm(tmp,{recursive:true,force:true,maxRetries:5});
}
