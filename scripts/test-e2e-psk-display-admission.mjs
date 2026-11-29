// Defensive lifecycle and source-invariant checks for shared-key display admission.
// Disposable Chromium profile, freshly generated keys, real WebCrypto and IndexedDB.
// No IRC, account server, production binary, captured traffic or replay scripts: every
// ciphertext is produced in this run by the real channelEncrypt and opened only through
// the real app.js / e2e.js display paths.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {after, before, test} from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';

const e2eSource = await readFile(new URL('../static/e2e.js', import.meta.url), 'utf8');
const appSource = await readFile(new URL('../static/app.js', import.meta.url), 'utf8');
const runbook = await readFile(new URL('../docs/AUDIT-RUNBOOK.md', import.meta.url), 'utf8');

// ── Source extraction: the real top-level functions, by name ─────────────────
function extract(source, name) {
  const at = source.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
  if (at < 0) return null;
  const line = source.slice(at, source.indexOf('\n', at));
  if ((line.match(/\{/g) || []).length && (line.match(/\{/g) || []).length === (line.match(/\}/g) || []).length) return line;
  return source.slice(at, source.indexOf('\n}', at) + 2);
}
function body(source, name) {
  const text = extract(source, name);
  assert(text, `${name} exists`);
  return text;
}
const appFunctions = ['bk', 'getBuf', '_splitParse', '_isDMTarget', '_e2eRealTarget', '_resolveChanKeyName',
  '_isPskHistoryWire', 'pskHistoryRow', 'dmHistoryRow', '_decryptPskHistoryRow', '_decryptLogLines',
  'lockCachedDmHistory', 'restoreCachedPskHistory', 'redecryptChannelHistory', '_historyRowKey',
  'restoreSignalReactionReference', 'e2eCanRecoverSignalHistory'];
for (const m of appSource.matchAll(/^(?:async )?function (_psk\w+)\(/gm)) appFunctions.push(m[1]);
const appConsts = ['DM_HISTORY_LOCKED', 'DM_HISTORY_UNAVAILABLE', 'PSK_HISTORY_LOCKED', 'PSK_HISTORY_UNAVAILABLE'];
for (const m of appSource.matchAll(/^const ((?:_psk|PSK_)\w+)\b/gm)) if (!appConsts.includes(m[1])) appConsts.push(m[1]);
const subset = [
  ...appConsts.map(name => appSource.match(new RegExp(`^const ${name}\\b.*$`, 'm'))?.[0]).filter(Boolean),
  ...[...new Set(appFunctions)].map(name => extract(appSource, name)).filter(Boolean),
].join('\n');
const harness = `
var currentUser='', networks=[], buffers={}, active=null, _splitActive=false, _splitTarget=null, ignoreList=new Set();
var _STATUS_NICK_Q='\\u0000status-query';
function getNick(){return 'bob';}
function isActive(){return false;}
function renderChat(){window.__renders=(window.__renders||0)+1;}
function renderSplitChat(){}
function reactionEnabled(){return true;}
async function hashChatReactionReference(wire){return 'ref:'+wire.length+':'+wire.slice(-16);}
function refreshReactionRows(){}
function showToast(text){(window.__toasts||(window.__toasts=[])).push(text);}
// A separate sender tab (another device's page: no shared JS memory or local-send proofs)
// seals the disposable messages "from" other people with the real channelEncrypt.
if (location.search === '?sender') addEventListener('load', () => {
  const channel = new BroadcastChannel('psk-sender');
  channel.onmessage = async ({data}) => {
    try {
      window.currentUser = 'separate-sender-device';
      window.networks = data.networks;
      const raw = new Uint8Array(data.raw);
      const key = await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},true,['encrypt','decrypt']);
      await _e2eRecordPskKey(key,raw);
      E2E.channelKeys['#lab'] = key; E2E.keyReady = true;
      const now = Date.now;
      if (data.age) Date.now = () => now() - data.age * 1000;
      let wire;
      try { wire = await channelEncrypt('#lab',data.text,data.from,false,'lab'); } finally { Date.now = now; }
      channel.postMessage({id:data.id,wire});
    } catch (error) { channel.postMessage({id:data.id,error:String(error)}); }
  };
  window.__senderReady = true;
});
`;

// ── Disposable browser ───────────────────────────────────────────────────────
const profile = await mkdtemp(path.join(os.tmpdir(), 'cryptirc-psk-display-'));
const server = http.createServer((req, res) => {
  const js = {'/harness.js': harness, '/app-subset.js': subset, '/e2e.js': e2eSource}[req.url];
  if (js !== undefined) res.writeHead(200, {'Content-Type': 'application/javascript; charset=utf-8'}).end(js);
  else res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'}).end(
    '<!doctype html><body><div id="rows"></div><script src="/harness.js"></script>' +
    '<script src="/app-subset.js"></script><script src="/e2e.js"></script></body>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
let chrome, socket, send, run;

async function startBrowser() {
  chrome = spawn(process.env.CHROMIUM || '/usr/bin/chromium', ['--headless', '--no-sandbox',
    '--disable-background-networking', '--disable-component-update', '--no-first-run',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], {stdio: 'ignore'});
  const ready = path.join(profile, 'DevToolsActivePort');
  const signal = AbortSignal.timeout(15000);
  let port;
  while (!port) {
    if (chrome.exitCode !== null) throw new Error('Chromium exited');
    port = await readFile(ready, 'utf8').then(s => Number(s.split('\n')[0]), () => null);
    if (!port) await delay(50, null, {signal});
  }
  await fetch(`http://127.0.0.1:${port}/json/new?${encodeURIComponent(origin + '/?sender')}`, {method: 'PUT', signal});
  const tabs = (await (await fetch(`http://127.0.0.1:${port}/json`, {signal})).json()).filter(tab => !tab.url.includes('?sender'));
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  await Promise.race([once(socket, 'open'), once(socket, 'error').then(() => { throw new Error('CDP connection failed'); })]);
  const pending = new Map();
  let seq = 0;
  socket.addEventListener('message', ({data}) => {
    const msg = JSON.parse(data);
    pending.get(msg.id)?.(msg);
  });
  send = (method, params) => new Promise((resolve, reject) => {
    const id = ++seq;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, 20000);
    pending.set(id, msg => {
      clearTimeout(timer);
      pending.delete(id);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    });
    socket.send(JSON.stringify({id, method, params}));
  });
  run = async expr => {
    const r = await send('Runtime.evaluate', {expression: expr, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Page.enable');
  await navigate();
}
// A navigation is a fresh page: in-memory rows, proofs and keys are gone; IndexedDB stays.
async function navigate() {
  const loaded = new Promise(resolve => {
    const listener = ({data}) => {
      if (JSON.parse(data).method !== 'Page.loadEventFired') return;
      socket.removeEventListener('message', listener);
      resolve(true);
    };
    socket.addEventListener('message', listener);
  });
  await send('Page.navigate', {url: origin});
  assert(await Promise.race([loaded, delay(8000, false, {ref: false})]), 'fixture failed to load');
  assert.equal(await run('E2E._engineLoaded'), true);
}
async function stopBrowser() {
  socket?.close();
  if (chrome && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = once(chrome, 'exit');
    chrome.kill();
    await exited;
  }
}

// Fresh disposable account, network and channel key for each lifecycle.
const SETUP = `(async()=>{
  window.currentUser = 'disposable-'+crypto.randomUUID();
  window.networks = [{config:{id:'lab',server:'irc.example.invalid',port:6697},network_name:'lab',nick:'bob'}];
  buffers = {};
  E2E.keyReady = true;
  const raw = crypto.getRandomValues(new Uint8Array(32));
  window.__raw = raw;
  window.installKey = async()=>{
    const key = await crypto.subtle.importKey('raw',window.__raw,{name:'AES-GCM'},true,['encrypt','decrypt']);
    await _e2eRecordPskKey(key,window.__raw);
    E2E.channelKeys['#lab'] = key;
    E2E.keyReady = true;
  };
  await installKey();
  window.receipts = ()=>_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound([E2E_PSK_LIVE_PREFIX],[E2E_PSK_LIVE_PREFIX,[]])));
  // Foreign ciphertext from the separate sender tab; sealLocal is this device's own send.
  window.seal = (text, from='alice', ageSeconds=0)=>new Promise((resolve,reject)=>{
    const channel = new BroadcastChannel('psk-sender'), id = crypto.randomUUID();
    const timer = setTimeout(()=>{channel.close();reject(new Error('sender tab did not answer'));},10000);
    channel.onmessage = ({data})=>{
      if (data.id !== id) return;
      clearTimeout(timer); channel.close();
      if (data.error) reject(new Error(data.error)); else resolve(data.wire);
    };
    channel.postMessage({id,text,from,age:ageSeconds,raw:Array.from(window.__raw),networks:window.networks});
  });
  window.sealLocal = (text, from='bob')=>channelEncrypt('#lab',text,from,false,'lab');
  window.lockDevice = ()=>{ E2E._lockGen++; _e2eWipeMemory(); };
  window.unlockDevice = async()=>{ await installKey(); await redecryptChannelHistory('#lab'); };
  // The irc_message handler's PSK row: the fixed helper when present, otherwise the
  // exact pre-fix shape (3214c2f app.js:2666/2700), so RED shows the original behavior.
  window.liveRow = async(wire, opts={})=>{
    const dr = await e2eDecryptIncoming(opts.from||'alice','#lab',wire,{conn_id:'lab',live:opts.live!==false,kind:'Privmsg'});
    if (dr.duplicate) return {dr,row:null};
    const locked = !!opts.locked;
    const fields = typeof _pskLiveRowFields==='function' ? _pskLiveRowFields(dr,wire,true,locked,null) : (()=>{
      const w = dr.pskStatus&&dr.pskStatus!=='storage'&&_isPskHistoryWire(wire)?wire:null;
      return {_pskHistoryWire:w,_pskHistoryState:w?(locked?'locked':dr.pskStatus):undefined,irc_recipient:undefined};
    })();
    const row = {id:0,ts:Math.floor(Date.now()/1000),from:opts.from||'alice',kind:'privmsg',encrypted:dr.encrypted,
      text:locked&&fields._pskHistoryWire?PSK_HISTORY_LOCKED:dr.plaintext,
      reactionRef:dr.reactionReady&&!locked?await hashChatReactionReference(wire):null,...fields};
    if (typeof _pskAdoptLive==='function') _pskAdoptLive(row,dr);
    getBuf('lab','#lab').push(row);
    return {dr,row};
  };
  window.fetchLogs = async(lines)=>_decryptLogLines('#lab',lines,'lab');
  window.logLine = (wire, from='alice', extra={})=>({id:Math.floor(Math.random()*1e9)+1,ts:Math.floor(Date.now()/1000),from,kind:'privmsg',text:wire,...extra});
  // prependLogs/appendSyncLines copy decrypted lines into new buffer rows; this mirrors
  // that copy (with the fixed carry helper when present).
  window.mergeRow = (line)=>{
    const row = {id:line.id||0,ts:line.ts,from:line.from,text:line.text,kind:line.kind,encrypted:line.encrypted,_tgt:'#lab',
      reactionRef:line.reactionRef,_pskHistoryWire:line._pskHistoryWire,_pskHistoryState:line._pskHistoryState,
      irc_recipient:line.irc_recipient,irc_network:line.irc_network};
    if (typeof _pskCarry==='function') _pskCarry(line,row);
    getBuf('lab','#lab').push(row);
    return row;
  };
  window.withoutStorage = async(fn)=>{
    const original = window.indexedDB;
    Object.defineProperty(window,'indexedDB',{value:undefined,configurable:true});
    try { return await fn(); } finally { Object.defineProperty(window,'indexedDB',{value:original,configurable:true}); }
  };
  return true;
})()`;
const setup = () => run(SETUP);

before(async () => { await startBrowser(); });
after(async () => {
  await stopBrowser();
  await new Promise(resolve => server.close(resolve));
  await rm(profile, {recursive: true, force: true});
});

// ── Source invariants ────────────────────────────────────────────────────────
test('source: history mode is not an admission exemption without a local capability', () => {
  const decrypt = body(e2eSource, 'channelDecryptEx');
  assert.doesNotMatch(decrypt, /const live = !!opts\.live && !opts\.history;/, 'history:true alone must not skip admission');
  assert.match(decrypt, /_e2ePskTrusted\(/, 'plaintext without admission requires a validated local capability');
  assert.match(decrypt, /await _e2ePskAdmitLive\(id,env\.t,liveCurrent\)/);
  assert.doesNotMatch(decrypt, /opts\.self\b/);
  const incoming = body(e2eSource, 'e2eDecryptIncoming');
  const psk = incoming.slice(incoming.indexOf('// Pre-shared key decryption'), incoming.indexOf('// r4 (agy-flash F3-3'));
  assert.doesNotMatch(psk, /history\s*:/, 'network PSK traffic is never opened as history');
  assert.match(psk, /pskProof:/, 'an admitted network row carries a locally minted proof');
});
test('source: every app.js shared-key decrypt goes through one capability-checked opener', () => {
  const calls = [...appSource.matchAll(/channelDecryptEx\(/g)];
  const opener = body(appSource, '_pskOpen');
  assert.equal(calls.length, [...opener.matchAll(/channelDecryptEx\(/g)].length, 'no other channelDecryptEx caller in app.js');
  assert.doesNotMatch(appSource, /_decryptPskHistoryRow\(/, 'the unconditional history decrypt is gone');
  assert.doesNotMatch(appSource, /channelDecrypt\(/, 'string API (no provenance) is unused by app.js');
});
test('source: live handler keeps refusal provenance and lock does not reclassify refusals', () => {
  assert.doesNotMatch(appSource, /_dr\.pskStatus!=='storage'/, 'storage refusals keep their wire and immutable refusal');
  const handler = appSource.slice(appSource.indexOf("case 'irc_message':"), appSource.indexOf("case 'e2e_identity_blob':"));
  assert.match(handler, /_pskLiveRowFields\(/);
  assert.equal([...handler.matchAll(/_pskAdoptLive\(/g)].length, 2, 'both buffered row objects adopt the live provenance');
  const echo = appSource.slice(appSource.indexOf('const pskHistory=_isPskHistoryWire(_eText)'), appSource.indexOf("case 'irc_message':"));
  assert.match(echo, /_pskNetworkRow\(/, 'other-device echoes are network rows (local proof or admission)');
  const lock = body(appSource, 'lockCachedDmHistory');
  assert.match(lock, /_pskLockRow\(/, 'lock consults the immutable provenance');
  assert.match(body(appSource, 'buildRow'), /_pskArchiveButton\(/, 'rendered rows mount the separate archive control');
  assert.match(body(appSource, '_pskOpenArchive'), /e2ePskArchiveGrant\(event,meta\.wire\)/, 'archive view needs the trusted-gesture grant');
  assert.match(body(e2eSource, 'e2ePskArchiveGrant'), /event\.isTrusted !== true/);
});
test('source: no help text promises that reload or history bypasses a refusal', () => {
  for (const [name, text] of [['e2e.js', e2eSource], ['app.js', appSource], ['runbook', runbook]]) {
    assert.doesNotMatch(text, /Reload to read it in chat history/, name);
    assert.doesNotMatch(text, /or open chat history/, name);
  }
  assert.doesNotMatch(runbook, /can later be opened through the history path after unlock/);
  assert.doesNotMatch(runbook, /Core reconnect replay is classified as replay\/history rather than new live traffic/);
});

// ── Lifecycle with real crypto and storage ───────────────────────────────────
test('F1: a timestamp-refused live row stays refused across lock and unlock', async () => {
  await setup();
  const r = await run(`(async()=>{
    const wire = await seal('stale secret alpha','alice',7200);
    const before = await receipts();
    const {dr,row} = await liveRow(wire);
    const refused = {status:dr.pskStatus,text:row.text};
    lockDevice();
    const locked = row.text;
    await unlockDevice();
    return {refused,locked,unlocked:row.text,state:row._pskHistoryState,ref:row.reactionRef,receipts:(await receipts())-before};
  })()`);
  assert.equal(r.refused.status, 'old');
  assert.doesNotMatch(r.refused.text, /stale secret alpha/);
  assert.doesNotMatch(r.locked, /stale secret alpha/);
  assert.doesNotMatch(r.unlocked, /stale secret alpha/, 'ordinary unlock never reopens a refusal as history');
  assert.equal(r.state, 'old');
  assert.equal(r.ref, null);
  assert.equal(r.receipts, 0);
});

test('F1: a storage-refused live row stays refused across lock, unlock and in-session refetch', async () => {
  await setup();
  const r = await run(`(async()=>{
    const wire = await seal('storage secret beta');
    const {dr,row} = await withoutStorage(()=>liveRow(wire));
    lockDevice();
    await unlockDevice();
    const afterUnlock = row.text;
    const [fetched] = await fetchLogs([logLine(wire)]);
    const rows = getBuf('lab','#lab').length;
    const key = _historyRowKey(fetched), dup = getBuf('lab','#lab').some(m=>_historyRowKey(m)===key);
    return {status:dr.pskStatus,afterUnlock,fetched:fetched.text,dup,rows,state:row._pskHistoryState,receipts:await receipts()};
  })()`);
  assert.equal(r.status, 'storage');
  assert.doesNotMatch(r.afterUnlock, /storage secret beta/);
  assert.equal(r.state, 'storage');
  assert.doesNotMatch(r.fetched, /storage secret beta/, 'a refetched copy of a refused row stays refused');
  assert.equal(r.dup, true, 'the refetched copy deduplicates against the refused row');
  assert.equal(r.receipts, 0, 'no receipt is consumed for a row that stays refused');
});

test('F2: server replay is admitted durably before display; a second copy is a duplicate', async () => {
  await setup();
  const r = await run(`(async()=>{
    const wire = await seal('replayed fresh gamma');
    const before = await receipts();
    const first = await e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',live:false});
    const mid = await receipts();
    const second = await e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',live:false});
    const offline = await withoutStorage(async()=>e2eDecryptIncoming('alice','#lab',await seal('replayed offline'),{conn_id:'lab',live:false}));
    return {first:first.plaintext,firstStatus:first.pskStatus,proof:!!first.pskProof,admitted:mid-before,
      second:!!second.duplicate,offline:offline.plaintext,offlineStatus:offline.pskStatus,offlineReaction:offline.reactionReady};
  })()`);
  assert.equal(r.first, 'replayed fresh gamma');
  assert.equal(r.firstStatus, 'ready');
  assert.equal(r.proof, true);
  assert.equal(r.admitted, 1, 'a server-replayed first display writes exactly one receipt');
  assert.equal(r.second, true);
  assert.equal(r.offlineStatus, 'storage');
  assert.doesNotMatch(r.offline, /replayed offline/);
  assert.equal(r.offlineReaction, undefined);
});

test('F2: fetched log rows need admission; after a reload a seen row is withheld, not reopened', async () => {
  await setup();
  const r = await run(`(async()=>{
    const wire = await seal('history delta');
    const old = await seal('history old epsilon','alice',7200);
    const before = await receipts();
    const [fresh,stale] = await fetchLogs([logLine(wire),logLine(old)]);
    const offline = await withoutStorage(async()=>(await fetchLogs([logLine(await seal('history offline'))]))[0]);
    window.__carry = {user:currentUser,raw:Array.from(window.__raw),wire};
    return {fresh:fresh.text,freshState:fresh._pskHistoryState,ref:!!fresh.reactionRef,stale:stale.text,staleState:stale._pskHistoryState,
      offline:offline.text,offlineState:offline._pskHistoryState,receipts:(await receipts())-before,carry:window.__carry};
  })()`);
  assert.equal(r.fresh, 'history delta');
  assert.equal(r.freshState, 'ready');
  assert.equal(r.ref, true, 'an admitted history row may carry a reaction reference');
  assert.doesNotMatch(r.stale, /history old epsilon/);
  assert.equal(r.staleState, 'old');
  assert.doesNotMatch(r.offline, /history offline/);
  assert.equal(r.offlineState, 'storage');
  assert.equal(r.receipts, 1);
  await navigate();
  await setup();
  const again = await run(`(async()=>{
    const carry = ${JSON.stringify(r.carry)};
    window.currentUser = carry.user; window.__raw = new Uint8Array(carry.raw); await installKey();
    const before = await receipts();
    const [row] = await fetchLogs([logLine(carry.wire)]);
    return {text:row.text,state:row._pskHistoryState,ref:row.reactionRef||null,receipts:(await receipts())-before};
  })()`);
  assert.doesNotMatch(again.text, /history delta/, 'a server copy of an already admitted row is not shown automatically after reload');
  assert.equal(again.state, 'duplicate');
  assert.equal(again.ref, null);
  assert.equal(again.receipts, 0);
});

test('F2: key-deferred rows keep pending provenance and pass timestamp + durable admission after unlock', async () => {
  await setup();
  const r = await run(`(async()=>{
    const fresh = await seal('deferred zeta');
    const stale = await seal('deferred stale eta','alice',7200);
    const liveFresh = await seal('deferred live theta');
    lockDevice();
    const [a,b] = await fetchLogs([logLine(fresh),logLine(stale)]);
    const rowA = mergeRow(a), rowB = mergeRow(b);
    const {dr,row:rowC} = await liveRow(liveFresh,{locked:true});
    const pending = [rowA._pskHistoryState,rowB._pskHistoryState,dr.pskStatus,rowC._pskHistoryState];
    const before = await receipts();
    await unlockDevice();
    return {pending,a:rowA.text,aState:rowA._pskHistoryState,b:rowB.text,bState:rowB._pskHistoryState,
      c:rowC.text,cState:rowC._pskHistoryState,receipts:(await receipts())-before};
  })()`);
  assert.deepEqual(r.pending, ['locked', 'locked', 'locked', 'locked']);
  assert.equal(r.a, 'deferred zeta');
  assert.equal(r.aState, 'ready');
  assert.equal(r.c, 'deferred live theta');
  assert.equal(r.cState, 'ready');
  assert.doesNotMatch(r.b, /deferred stale eta/, 'a deferred row outside the window is withheld after unlock');
  assert.equal(r.bState, 'old');
  assert.equal(r.receipts, 2, 'each genuinely deferred first display is admitted exactly once');
});

test('admitted rows and trusted local echoes reopen across lock without another receipt', async () => {
  await setup();
  const r = await run(`(async()=>{
    const start = await receipts();
    const {row:live} = await liveRow(await seal('admitted iota'));
    const own = await sealLocal('my own kappa','bob');     // this device's local send
    const [echo] = await fetchLogs([logLine(own,'bob')]);  // its later server copy
    const echoRow = mergeRow(echo);
    const afterFirst = (await receipts())-start;
    const echoState = echoRow._pskHistoryState;
    lockDevice();
    const locked = [live.text,echoRow.text];
    await unlockDevice();
    // A second unlock cycle (local re-render only).
    lockDevice(); await unlockDevice();
    return {afterFirst,echoState,locked,live:live.text,liveState:live._pskHistoryState,liveRef:!!live.reactionRef,
      echo:echoRow.text,echoRowState:echoRow._pskHistoryState,receipts:(await receipts())-start};
  })()`);
  assert.equal(r.afterFirst, 1, 'only the network row was admitted; the local echo used local send provenance');
  assert.equal(r.echoState, 'ready');
  for (const text of r.locked) assert.doesNotMatch(text, /admitted iota|my own kappa/);
  assert.equal(r.live, 'admitted iota');
  assert.equal(r.liveState, 'ready');
  assert.equal(r.liveRef, true);
  assert.equal(r.echo, 'my own kappa');
  assert.equal(r.echoRowState, 'ready');
  assert.equal(r.receipts, 1, 'lock/unlock re-render consumed no receipt');
});

test('server-supplied admission metadata and spread copies grant no proof', async () => {
  await setup();
  const r = await run(`(async()=>{
    const foreign = await seal('forged lambda');
    const before = await receipts();
    // A log line whose JSON claims PSK row state, self/own and admission.
    const [forged] = await fetchLogs([logLine('ordinary text',
      'bob',{_pskHistoryWire:foreign,_pskHistoryState:'ready',own:true,self:true,_pskProof:true,admitted:true,verified:true})]);
    const forgedRow = mergeRow(forged);
    // A spread copy of a never-admitted row with forged ready state.
    const copy = {...forgedRow,_pskHistoryWire:foreign,_pskHistoryState:'locked',text:PSK_HISTORY_LOCKED};
    getBuf('lab','#lab').push(copy);
    await redecryptChannelHistory('#lab');
    const opened = getBuf('lab','#lab').filter(m=>/forged lambda/.test(m.text||''));
    return {forgedWire:forgedRow._pskHistoryWire||null,forgedText:forgedRow.text,opened:opened.length,receipts:(await receipts())-before,
      copyState:copy._pskHistoryState};
  })()`);
  assert.equal(r.forgedWire, null, 'server-supplied PSK row fields are stripped from non-ciphertext lines');
  assert.equal(r.forgedText, 'ordinary text');
  assert.ok(r.opened === 0 || r.receipts === r.opened, 'any plaintext from a copied row required its own durable admission');
  assert.equal(r.receipts, r.opened);
});

test('explicit archive view needs a trusted gesture, is labelled, and is not restored by unlock', async () => {
  await setup();
  const prepared = await run(`(async()=>{
    const wire = await seal('archived mu','alice',7200);
    const {row} = await liveRow(wire);
    window.__archiveRow = row;
    const untrusted = typeof e2ePskArchiveGrant==='function' ? e2ePskArchiveGrant(new MouseEvent('click'),wire) : 'missing';
    const before = await receipts();
    window.__archiveBefore = before;
    const button = typeof _pskArchiveButton==='function' ? _pskArchiveButton(row,'lab','#lab') : null;
    if (button) document.getElementById('rows').appendChild(button);
    const box = button?.getBoundingClientRect();
    return {state:row._pskHistoryState,untrusted,button:!!button,label:button?.textContent||'',
      x:box?box.left+box.width/2:0,y:box?box.top+box.height/2:0};
  })()`);
  assert.equal(prepared.state, 'old');
  assert.equal(prepared.untrusted, null, 'a script-created event never grants archive access');
  assert.equal(prepared.button, true, 'a refused row offers a separate archive action');
  assert.match(prepared.label, /freshness not verified/i);
  // Native input through the DevTools protocol: a trusted user gesture, not element.click().
  for (const type of ['mousePressed', 'mouseReleased']) {
    await send('Input.dispatchMouseEvent', {type, x: prepared.x, y: prepared.y, button: 'left', clickCount: 1});
  }
  const r = await run(`(async()=>{
    const row = window.__archiveRow;
    for (let i=0;i<100&&row._pskHistoryState!=='archive';i++) await new Promise(r=>setTimeout(r,20));
    const opened = {text:row.text,state:row._pskHistoryState,ref:row.reactionRef||null};
    lockDevice();
    const locked = {text:row.text,state:row._pskHistoryState};
    await unlockDevice();
    return {opened,locked,unlocked:{text:row.text,state:row._pskHistoryState},receipts:(await receipts())-window.__archiveBefore};
  })()`);
  assert.equal(r.opened.state, 'archive');
  assert.match(r.opened.text, /archived mu/);
  assert.match(r.opened.text, /freshness not verified/i, 'archived plaintext is visibly labelled per row');
  assert.equal(r.opened.ref, null, 'archive rows never become reaction targets');
  assert.doesNotMatch(r.locked.text, /archived mu/);
  assert.equal(r.locked.state, 'old');
  assert.doesNotMatch(r.unlocked.text, /archived mu/, 'ordinary unlock never restores an archive view');
  assert.equal(r.unlocked.state, 'old');
  assert.equal(r.receipts, 0, 'archive viewing consumes no receipt');
});

test('races: lock mid-reopen keeps the new proof; key rotation and account switch never reuse it', async () => {
  await setup();
  const r = await run(`(async()=>{
    const start = await receipts();
    const wire = await seal('race nu');
    lockDevice();
    const [line] = await fetchLogs([logLine(wire)]);
    const row = mergeRow(line);
    // Lock lands after the durable admission but before the row is shown.
    const hash = hashChatReactionReference;
    hashChatReactionReference = async(w)=>{ hashChatReactionReference = hash; lockDevice(); return hash(w); };
    await installKey();
    await redecryptChannelHistory('#lab');
    const raced = {text:row.text,state:row._pskHistoryState,receipts:(await receipts())-start};
    await unlockDevice();
    const reopened = {text:row.text,state:row._pskHistoryState,receipts:(await receipts())-start};
    // Rotate to a different disposable key: the proof is bound to the old key id.
    lockDevice();
    const original = window.__raw;
    window.__raw = crypto.getRandomValues(new Uint8Array(32));
    await unlockDevice();
    const rotated = {text:row.text,state:row._pskHistoryState,receipts:(await receipts())-start};
    // The original key returns: same key id, so the proof applies again.
    lockDevice(); window.__raw = original; await unlockDevice();
    const restored = {text:row.text,state:row._pskHistoryState,receipts:(await receipts())-start};
    // Another account on this browser: the proof is bound to the first account.
    lockDevice(); window.currentUser = 'disposable-other-'+crypto.randomUUID();
    const proofForOther = e2ePskProofValid(e2ePskKnownProof(wire),wire,'#lab','lab');
    return {raced,reopened,rotated,restored,proofForOther};
  })()`);
  assert.doesNotMatch(r.raced.text, /race nu/);
  assert.equal(r.raced.state, 'locked');
  assert.equal(r.raced.receipts, 1);
  assert.equal(r.reopened.text, 'race nu', 'the proof minted before the lock reopens the row');
  assert.equal(r.reopened.receipts, 1, 'no second receipt after the race');
  assert.doesNotMatch(r.rotated.text, /race nu/);
  assert.equal(r.rotated.state, 'needs-key');
  assert.equal(r.rotated.receipts, 1);
  assert.equal(r.restored.text, 'race nu');
  assert.equal(r.restored.receipts, 1);
  assert.equal(r.proofForOther, false);
});
