// Real IndexedDB and WebCrypto in a disposable Chromium profile; no IRC or account server.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';

const source = await readFile(new URL('../static/e2e.js', import.meta.url));
const profile = await mkdtemp(path.join(os.tmpdir(), 'cryptirc-psk-'));
const server = http.createServer((req, res) => {
  if (req.url === '/e2e.js') res.writeHead(200, {'Content-Type':'application/javascript; charset=utf-8'}).end(source);
  else res.writeHead(200, {'Content-Type':'text/html; charset=utf-8'}).end('<script src="/e2e.js"></script>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
let chrome, socket;
async function stopBrowser() {
  socket?.close();
  if (chrome && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = once(chrome, 'exit');
    chrome.kill();
    await exited;
  }
  await rm(path.join(profile, 'DevToolsActivePort'), {force:true});
}
async function startBrowser() {
  chrome = spawn(process.env.CHROMIUM || '/usr/bin/chromium', ['--headless', '--no-sandbox',
    '--disable-background-networking', '--disable-component-update', '--no-first-run',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], {stdio:'inherit'});
  const ready = path.join(profile, 'DevToolsActivePort');
  const signal = AbortSignal.timeout(10000);
  let port;
  while (!port) {
    if (chrome.exitCode !== null) throw new Error('Chromium exited');
    port = await readFile(ready,'utf8').then(s=>Number(s.split('\n')[0]),()=>null);
    if (!port) await delay(50, null, {signal});
  }
  const tabs = await (await fetch(`http://127.0.0.1:${port}/json`, {signal})).json();
  socket = new WebSocket(tabs.find(tab=>tab.type==='page').webSocketDebuggerUrl);
  await Promise.race([once(socket,'open'),once(socket,'error').then(()=>{throw new Error('CDP connection failed');})]);
  const pending = new Map();
  let seq = 0;
  socket.addEventListener('message', ({data}) => {
    const msg = JSON.parse(data);
    pending.get(msg.id)?.(msg);
  });
  const send = (method,params) => new Promise((resolve,reject) => {
    const id = ++seq;
    const timer = setTimeout(()=>{pending.delete(id);reject(new Error(`CDP timeout: ${method}`));},15000);
    pending.set(id,msg=>{
      clearTimeout(timer);
      pending.delete(id);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    });
    socket.send(JSON.stringify({id,method,params}));
  });
  const run = async expr => {
    const r = await send('Runtime.evaluate',{expression:expr,awaitPromise:true,returnByValue:true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Page.enable');
  const loaded = new Promise(resolve => {
    const listener = ({data}) => {
      if (JSON.parse(data).method !== 'Page.loadEventFired') return;
      socket.removeEventListener('message',listener);
      resolve(true);
    };
    socket.addEventListener('message',listener);
  });
  await send('Page.navigate',{url:origin});
  assert(await Promise.race([loaded,delay(5000,false,{ref:false})]),'fixture failed to load');
  assert.equal(await run('E2E._engineLoaded'),true);
  run.send = send;
  return run;
}

try {
  let run = await startBrowser();
  assert.deepEqual(await run(`(()=>{
    const body=document.createElement('div'); document.body.appendChild(body);
    e2eAppendTroubleshooting(body);
    const help=body.querySelector('details'); help.open=true;
    return {summary:help.querySelector('summary').textContent,paragraphs:help.querySelectorAll('p').length,
      safe:!help.querySelector('script,input,button,a'),visible:help.getBoundingClientRect().height>0};
  })()`),{summary:'Troubleshooting',paragraphs:9,safe:true,visible:true});
  assert.equal(await run(`(async()=>{
    window.currentUser = 'disposable';
    window.networks = [{config:{id:'lab'},network_name:'lab',nick:'bob'}];
    window.getNick = ()=>'bob';
    E2E.keyReady = true;
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},true,['encrypt','decrypt']);
    await _e2eRecordPskKey(key,raw);
    E2E.channelKeys['#lab'] = key;
    const wire = await channelEncrypt('#lab','hello','alice',false,'lab');
    const r = await e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',live:true});
    return r.encrypted && r.reactionReady && r.plaintext === 'hello';
  })()`),true,'a valid live channel message opens');
  const count = `_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound(['psk-live:v1'],['psk-live:v1',[]])))`;
  assert.equal(await run(count),1,'live acceptance is checkpointed before plaintext is returned');
  await stopBrowser();
  run = await startBrowser();
  assert.equal(await run(count),1,'new browser process retains acceptance metadata');
  console.log('PASS: fresh authenticated live admission survives browser process restart');

  await run(`(async()=>{
    window.currentUser = 'disposable';
    window.networks = [{config:{id:'lab'},network_name:'lab',nick:'bob'}];
    window.getNick = ()=>'bob';
    E2E.keyReady = true;
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},true,['encrypt','decrypt']);
    await _e2eRecordPskKey(key,raw);
    for (const slot of ['#lab','alice','bob']) E2E.channelKeys[slot]=key;
    window.receive = (wire, target='#lab', from='alice', opts={})=>
      e2eDecryptIncoming(from,target,wire,{conn_id:'lab',live:true,...opts});
    window.seal = (target='#lab', from='alice', reaction=false)=>
      channelEncrypt(target,'disposable message',from,reaction,'lab');
  })()`);
  const admits = await run(`(async()=>{
    const dm = await receive(await seal('bob'),'alice');
    const reaction = await receive(await seal('#lab','alice',true),'#lab','alice',{reaction:true});
    return [dm.reactionReady, reaction.reactionReady];
  })()`);
  assert.deepEqual(admits,[true,true]);
  assert.equal(await run(count),3,'fresh DM and reaction each checkpoint a separate admission');
  console.log('PASS: fresh authenticated DM and encrypted reaction');

  // History, replay and older-format copies are not admission exemptions; an explicit
  // archive view needs a grant from a trusted user gesture (native CDP input below).
  const button = await run(`(async()=>{
    window.historyWire = await seal();
    const key = E2E.channelKeys['#lab'], nonce = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},key,new TextEncoder().encode('legacy copy'));
    const env = {v:1,n:bytesToBase64(nonce),c:bytesToBase64(new Uint8Array(cipher)),i:'test',t:1};
    env.m = bytesToBase64(await _e2ePskMac(key,_e2ePskBinding('#lab','alice'),env));
    window.legacyWire = E2E_CHAN_PREFIX+btoa(JSON.stringify(env));
    window.grants = [];
    const b = document.createElement('button');
    b.textContent = 'View archived copy (freshness not verified)';
    b.style.cssText = 'position:fixed;left:0;top:0;width:200px;height:40px';
    b.onclick = e=>{ grants.push(e2ePskArchiveGrant(e,[historyWire,legacyWire][grants.length])); };
    document.body.appendChild(b);
    return {x:100,y:20};
  })()`);
  for (let i=0; i<2; i++) for (const type of ['mousePressed','mouseReleased'])
    await run.send('Input.dispatchMouseEvent',{type,x:button.x,y:button.y,button:'left',clickCount:1});
  assert.equal(await run('grants.filter(Boolean).length'),2,'two native clicks produced two archive grants');
  const unavailable = await run(`(async()=>{
    const original = window.indexedDB;
    Object.defineProperty(window,'indexedDB',{value:undefined,configurable:true});
    try {
      const incoming = await receive(await seal());
      const reaction = await receive(await seal('#lab','alice',true),'#lab','alice',{reaction:true});
      const own = await receive(await seal('#lab','bob'),'#lab','bob');
      // This page's own send: its local-send proof (not the server's nick) opens the echo.
      const sent = await seal('#lab','bob');
      const echo = await channelDecrypt('#lab',sent,'bob',{conn_id:'lab',history:true,proof:e2ePskKnownProof(sent)});
      const history = await channelDecrypt('#lab',historyWire,'alice',{conn_id:'lab',history:true});
      const replayedHistory = await receive(await seal(),'#lab','alice',{live:false});
      const legacy = await channelDecrypt('#lab',legacyWire,'alice',{conn_id:'lab',history:true});
      const legacyLive = await receive(legacyWire);
      const archived = await channelDecrypt('#lab',historyWire,'alice',{conn_id:'lab',history:true,archive:grants[0]});
      const archivedAgain = await channelDecrypt('#lab',historyWire,'alice',{conn_id:'lab',history:true,archive:grants[0]});
      const legacyArchived = await channelDecrypt('#lab',legacyWire,'alice',{conn_id:'lab',history:true,archive:grants[1]});
      const scripted = e2ePskArchiveGrant(new MouseEvent('click'),historyWire);
      return {incoming,reaction,own:own.plaintext,echo,history,replayedHistory:replayedHistory.plaintext,legacy,legacyLive,
        archived,archivedAgain,legacyArchived,scripted};
    } finally { Object.defineProperty(window,'indexedDB',{value:original,configurable:true}); }
  })()`);
  assert.equal(unavailable.legacyLive.pskStatus,'refused');
  assert.equal(unavailable.legacyLive.encrypted,false);
  assert.match(unavailable.legacyLive.plaintext,/older format.*sender of this message.*Encryption.*Troubleshooting/);
  assert.doesNotMatch(unavailable.legacyLive.plaintext,/legacy copy/);
  assert.equal(unavailable.incoming.pskStatus,'storage');
  assert.match(unavailable.incoming.plaintext,/storage is unavailable/);
  assert.equal(unavailable.incoming.reactionReady,undefined);
  assert.deepEqual(unavailable.reaction,{plaintext:null,encrypted:false});
  assert.match(unavailable.own,/storage is unavailable/);
  assert.equal(unavailable.echo,'disposable message','a local echo opens by local send provenance');
  for (const copy of ['history','replayedHistory']) {
    assert.match(unavailable[copy],/storage is unavailable/,copy);
    assert.doesNotMatch(unavailable[copy],/disposable message/,copy);
  }
  assert.match(unavailable.legacy,/older format/);
  assert.doesNotMatch(unavailable.legacy,/legacy copy/);
  assert.equal(unavailable.scripted,null,'a script-created event grants nothing');
  assert.equal(unavailable.archived,'disposable message','an explicit archive view still authenticates history');
  assert.match(unavailable.archivedAgain,/storage is unavailable/,'an archive grant is single-use');
  assert.equal(unavailable.legacyArchived,'⚠️ (legacy encrypted history) legacy copy');
  assert.equal(await run(count),3,'storage failure, self, echo, history and archive did not write any receipt');
  console.log('PASS: unavailable storage withholds live, replayed and history plaintext; local echo and explicit archive stay readable');

  const aborted = await run(`(async()=>{
    const add = IDBObjectStore.prototype.add;
    IDBObjectStore.prototype.add = function(...args) {
      const req = add.apply(this,args);
      this.transaction.abort();
      return req;
    };
    try { return await receive(await seal()); } finally { IDBObjectStore.prototype.add = add; }
  })()`);
  assert.equal(aborted.pskStatus,'storage');
  assert.equal(await run(count),3,'an aborted commit left no receipt');
  console.log('PASS: aborted IndexedDB commit fails closed');

  const competition = await run(`(async()=>{
    const now = Math.floor(Date.now()/1000);
    const statuses = await Promise.all([1,2,3].map(()=>_e2ePskAdmitLive('same-test-marker',now,()=>true)));
    return statuses.sort();
  })()`);
  assert.deepEqual(competition,['accepted','duplicate','duplicate']);
  assert.equal(await run(count),4);
  console.log('PASS: simultaneous claims on one disposable marker commit once');

  const ownAdmissions = await run(`(async()=>{
    const own = await receive(await seal('#lab','bob'),'#lab','bob');
    const reaction = await receive(await seal('#lab','bob',true),'#lab','bob',{reaction:true});
    return [own.reactionReady,reaction.reactionReady];
  })()`);
  assert.deepEqual(ownAdmissions,[true,true]);
  assert.equal(await run(count),6,'fresh own live message and reaction each checkpoint admission');
  console.log('PASS: fresh self-labelled live traffic commits admission before display');

  const limits = await run(`(async()=>{
    const now = Date.now(), seconds = Math.floor(now/1000);
    const range = IDBKeyRange.bound([E2E_PSK_LIVE_PREFIX],[E2E_PSK_LIVE_PREFIX,[]]);
    await _e2eIdbOp('readwrite',s=>{
      s.delete(range);
      for (let i=0; i<E2E_PSK_LIVE_CAP; i++) s.add(1,[E2E_PSK_LIVE_PREFIX,
        i===0 ? now+1000 : now+3600000,'seed-'+i]);
    });
    const originalNow = Date.now;
    Date.now = ()=>now;
    try {
      const full = await receive(await seal());
      const atCapacity = await _e2eIdbOp('readonly',s=>s.count(range));
      const originalKept = await _e2eIdbOp('readonly',s=>s.get([E2E_PSK_LIVE_PREFIX,now+1000,'seed-0']));
      const boundaryOld = await _e2ePskAdmitLive('old',seconds-3601,()=>true);
      const boundaryFuture = await _e2ePskAdmitLive('future',seconds+3602,()=>true);
      Date.now = ()=>now+1001;
      const afterExpiry = await receive(await seal());
      const expired = await _e2eIdbOp('readonly',s=>s.get([E2E_PSK_LIVE_PREFIX,now+1000,'seed-0']));
      // Even after a clock correction, the trimmed interval stays closed.
      Date.now = ()=>now;
      const clockRollback = await _e2ePskAdmitLive('past-pruned-interval',seconds-3599,()=>true);
      return {full,atCapacity,cap:E2E_PSK_LIVE_CAP,originalKept,boundaryOld,boundaryFuture,afterExpiry,expired,clockRollback};
    } finally { Date.now = originalNow; }
  })()`);
  assert.match(limits.full.plaintext,/at capacity/);
  assert.equal(limits.full.reactionReady,undefined);
  assert.equal(limits.atCapacity,limits.cap);
  assert.equal(limits.originalKept,1);
  assert.equal(limits.boundaryOld,'old');
  assert.equal(limits.boundaryFuture,'old');
  assert.equal(limits.afterExpiry.plaintext,'disposable message');
  assert.equal(limits.expired,undefined);
  assert.equal(limits.clockRollback,'old');
  assert.equal(await run(count),limits.cap);
  console.log('PASS: hard cap preserves active entries; expiration restores capacity without reopening a pruned window');

  // E3: a plaintext line in a shared-key channel is flagged like one in an encrypted DM;
  // ordinary channels, server lines and our own lines are not.
  const plain = await run(`(async()=>{
    const r = (from,target,text='plain words',kind='Privmsg')=>e2eDecryptIncoming(from,target,text,{conn_id:'lab',live:true,kind});
    return {psk:await r('alice','#lab'), ctcp:await r('alice','#lab','\\x01VERSION\\x01'), notice:await r('alice','#lab','hi','Notice'),
      open:await r('alice','#open'), server:await r('irc.lab.test','#lab','hi','Notice'), star:await r('*','#lab'),
      self:await r('bob','#lab'), selfCase:await r('BOB','#lab'), stray:await r('alice','#Lab')};
  })()`);
  assert.equal(plain.psk.plaintext,'⚠️ [NOT ENCRYPTED] plain words');
  assert.equal(plain.psk.encrypted,false);
  assert.equal(plain.ctcp.plaintext,'⚠️ [NOT ENCRYPTED] CTCP VERSION');
  assert.equal(plain.notice.plaintext,'⚠️ [NOT ENCRYPTED] hi');
  assert.equal(plain.stray.plaintext,'⚠️ [NOT ENCRYPTED] plain words','channel names fold case');
  for (const k of ['open','server','star','self','selfCase']) assert.equal(plain[k].plaintext,null,k);
  console.log('PASS: plaintext in a shared-key channel is flagged; plain channels, server and own lines are not');

  // E4: a long gap of lost Signal lines is skipped (bounded buffer); past the limit the
  // user gets one clear /encrypt restart hint, then a short line — not repeated errors.
  const skip = await run(`(async()=>{
    const ck = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
    const s = {CKr:ck,Nr:0,DHr:'d'.repeat(44),skipped:{},skippedMeta:{},rgen:0};
    await skipMessageKeys(s,'alice',1500);
    let tooMany = null;
    const t = structuredClone(s);
    try { await skipMessageKeys(t,'alice',1500+E2E_MAX_CHAIN_SKIP+1); } catch (e) { tooMany = e.name; }
    const fk = _e2eDmKey(_e2eK('alice'),'lab');
    E2E.identityReady = true; E2E.identityKeys = E2E.identityKeys || {};
    E2E.dmSessions[fk] = {...s,RK:ck,connId:'lab',startEph:'e'.repeat(44),recent:{}};
    const env = n => '[e2edm2]'+btoa(JSON.stringify({h:{d:'d'.repeat(44),p:0,n},c:'c'.repeat(32)}));
    const lines = [];
    for (const n of [9000,9001,9002,9003]) lines.push((await e2eDecryptIncoming('alice','bob',env(n),{conn_id:'lab',live:true,kind:'Privmsg'})).plaintext);
    delete E2E.dmSessions[fk];
    return {nr:s.Nr,buffered:Object.keys(s.skipped).length,cap:E2E_MAX_SKIP,newest:!!s.skipped['alice/'+'d'.repeat(44)+'/1499'],
      oldestGone:!s.skipped['alice/'+'d'.repeat(44)+'/0'],untouched:t.Nr===1500,tooMany,lines};
  })()`);
  assert.equal(skip.nr,1500);
  assert.equal(skip.buffered,skip.cap,'skipped keys stay bounded');
  assert(skip.newest && skip.oldestGone,'the newest skipped keys are kept');
  assert.equal(skip.untouched,true);
  assert.equal(skip.tooMany,'E2ETooManySkipped');
  // FB2-2-6: such a line is not authenticated: the first two in a row say what is known and
  // advise nothing; the third gives the restart hint once, then the short line.
  for (const line of skip.lines.slice(0,2)) {
    assert.match(line,/may not be from alice/);
    assert.doesNotMatch(line,/\/encrypt restart|Restart Signal Session/);
  }
  assert.match(skip.lines[2],/Too many messages from alice were lost.*\/encrypt restart alice/);
  for (const line of skip.lines.slice(3)) {
    assert.match(line,/out of step: \/encrypt restart alice/);
    assert.doesNotMatch(line,/decryption failed|Too many/);
  }
  console.log('PASS: Signal skips long gaps with a bounded key buffer; beyond the limit one restart hint is shown');
} finally {
  await stopBrowser();
  await new Promise(resolve=>server.close(resolve));
  await rm(profile,{recursive:true,force:true,maxRetries:10,retryDelay:100});
}
