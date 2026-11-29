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
function isActive(c,t){return !!window.__activeKey&&window.__activeKey===bk(c,t);}
var conversationHistory=new Map();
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
      // Optional disposable context: another conversation slot/connection or a shared scope.
      const slot = data.slot || '#lab', cid = data.cid || 'lab';
      if (data.shared) _e2ePskScopes.set(key,data.shared);
      E2E.channelKeys[slot] = key; E2E.keyReady = true;
      const now = Date.now;
      if (data.age) Date.now = () => now() - data.age * 1000;
      let wire;
      try { wire = await channelEncrypt(slot,data.text,data.from,false,cid); } finally { Date.now = now; }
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
  buffers = {}; conversationHistory.clear(); window.__activeKey = null;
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
  window.seal = (text, from='alice', ageSeconds=0, context={})=>new Promise((resolve,reject)=>{
    const channel = new BroadcastChannel('psk-sender'), id = crypto.randomUUID();
    const timer = setTimeout(()=>{channel.close();reject(new Error('sender tab did not answer'));},10000);
    channel.onmessage = ({data})=>{
      if (data.id !== id) return;
      clearTimeout(timer); channel.close();
      if (data.error) reject(new Error(data.error)); else resolve(data.wire);
    };
    channel.postMessage({networks:window.networks,...context,id,text,from,age:ageSeconds,raw:Array.from(window.__raw)});
  });
  window.sealLocal = (text, from='bob')=>channelEncrypt('#lab',text,from,false,'lab');
  // The same disposable key held for another conversation slot on this device.
  window.installSlot = async(slot)=>{
    const key = await crypto.subtle.importKey('raw',window.__raw,{name:'AES-GCM'},true,['encrypt','decrypt']);
    await _e2eRecordPskKey(key,window.__raw);
    E2E.channelKeys[slot] = key;
    return key;
  };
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

// ── Follow-up: context-bound capabilities, live-only first-display scope, receipt
// commit barrier and saved history windows. Fresh disposable keys only; every
// ciphertext is sealed in this run by the real channelEncrypt in a separate tab. ──
test('follow-up source: copies never lend plaintext and automatic context is derived locally', () => {
  const network = body(appSource, '_pskNetworkRow');
  assert.doesNotMatch(network, /shown\.text/, 'a buffered row never lends its plaintext to another row by wire');
  assert.match(network, /_pskResolve\(/, 'readable copies are reopened by the capability-checked opener');
  const opener = body(appSource, '_pskOpen');
  assert.doesNotMatch(opener, /recipient=line\.irc_recipient\|\|/, 'log recipient labels do not choose the automatic conversation');
  assert.doesNotMatch(opener, /network:line\.irc_network[,}]/, 'log network labels are offered only with a capability');
  assert.match(body(e2eSource, '_e2ePskMintProof'), /scope/, 'a proof is bound to its authenticated conversation');
  assert.match(body(appSource, '_pskCarry'), /\.from/, 'a proof transfers only within the same sender context');
});
test('follow-up source: historical binding relaxation needs a validated capability', () => {
  const decrypt = body(e2eSource, 'channelDecryptEx');
  assert.doesNotMatch(decrypt, /opts\.history/, 'history:true is read only by _e2ePskTrusted, never as scope policy');
  assert.match(body(e2eSource, '_e2ePskTrusted'), /opts\.history/);
  assert.match(decrypt, /_e2ePskScopeAvailable\(slot,shared\)/);
});
test('follow-up source: a committed receipt keeps its capability through a racing lock; lock covers saved windows', () => {
  const decrypt = body(e2eSource, 'channelDecryptEx');
  assert.match(decrypt, /locked:true/, 'a receipt committed before a lock returns its capability, no plaintext');
  const incoming = body(e2eSource, 'e2eDecryptIncoming');
  const psk = incoming.slice(incoming.indexOf('// Pre-shared key decryption'), incoming.indexOf('// r4 (agy-flash F3-3'));
  assert.match(psk, /pskStatus:'locked',pskProof/, 'locked/needs-key results forward the capability');
  assert.match(body(appSource, 'lockCachedDmHistory'), /conversationHistory/, 'saved history windows are locked too');
  assert.match(body(appSource, 'setActive'), /savedHistory[\s\S]*redecryptChannelHistory\(/, 'a restored saved window reopens after unlock');
});

test('follow-up F1: a readable buffered row lends nothing to another sender, key or account', async () => {
  await setup();
  const r = await run(`(async()=>{
    const start = await receipts();
    const wire = await seal('context alpha','alice');
    const {row} = await liveRow(wire);
    const afterLive = (await receipts())-start;
    const [same] = await fetchLogs([logLine(wire,'alice')]);      // ordinary same-context history copy
    const [other] = await fetchLogs([logLine(wire,'carol')]);     // same ciphertext, another sender label
    const afterCopies = (await receipts())-start;
    // Another disposable key replaces the channel key without a lock (the buffered row stays "ready").
    const original = window.__raw;
    window.__raw = crypto.getRandomValues(new Uint8Array(32)); await installKey();
    const [rotated] = await fetchLogs([logLine(wire,'alice')]);
    window.__raw = original; await installKey();
    const afterRotation = (await receipts())-start;
    // Another account in this page: any plaintext needs that account's own admission.
    window.currentUser = 'disposable-other-'+crypto.randomUUID();
    const [account] = await fetchLogs([logLine(wire,'alice')]);
    return {live:row.text,afterLive,same:same.text,sameState:same._pskHistoryState,sameRef:!!same.reactionRef,
      other:other.text,otherState:other._pskHistoryState,afterCopies,rotated:rotated.text,rotatedState:rotated._pskHistoryState,
      afterRotation,account:account.text,accountState:account._pskHistoryState,accountReceipts:(await receipts())-start-afterRotation,
      accountProof:e2ePskProofValid(_pskMeta(account)?.proof||null,wire,'#lab','lab')};
  })()`);
  assert.equal(r.live, 'context alpha');
  assert.equal(r.afterLive, 1);
  assert.equal(r.same, 'context alpha', 'an ordinary same-context copy stays readable');
  assert.equal(r.sameState, 'ready');
  assert.equal(r.sameRef, true);
  assert.doesNotMatch(r.other, /context alpha/, 'identical ciphertext under another sender is not readable');
  assert.notEqual(r.otherState, 'ready');
  assert.equal(r.afterCopies, 1, 'neither copy consumed a receipt');
  assert.doesNotMatch(r.rotated, /context alpha/, 'no stale plaintext after the key changed');
  assert.notEqual(r.rotatedState, 'ready');
  assert.equal(r.afterRotation, 1);
  assert.equal(r.accountReceipts, 1, 'another account opens it only through its own durable admission');
  assert.equal(r.account, 'context alpha');
  assert.equal(r.accountState, 'ready');
  assert.equal(r.accountProof, true);
});

test('follow-up F1: private-chat context comes from this buffer and nick, not log recipient labels', async () => {
  await setup();
  const r = await run(`(async()=>{
    await installSlot('alice');
    const start = await receipts();
    const toBob = await seal('dm to bob','alice',0,{slot:'bob'});      // alice -> bob
    const toCarol = await seal('dm to carol','alice',0,{slot:'carol'}); // same key, alice -> carol
    const fetch = lines=>_decryptLogLines('alice',lines,'lab');
    const [first] = await fetch([logLine(toBob,'alice',{irc_recipient:'mallory'})]);
    getBuf('lab','alice').push(first);
    const afterFirst = (await receipts())-start;
    const [carol] = await fetch([logLine(toCarol,'alice',{irc_recipient:'carol'})]);
    const [mallory] = await fetch([logLine(toBob,'mallory',{irc_recipient:'bob'})]);
    const [again] = await fetch([logLine(toBob,'alice',{irc_recipient:'bob'})]);
    return {first:first.text,firstState:first._pskHistoryState,afterFirst,carol:carol.text,carolState:carol._pskHistoryState,
      mallory:mallory.text,malloryState:mallory._pskHistoryState,again:again.text,againState:again._pskHistoryState,
      receipts:(await receipts())-start};
  })()`);
  assert.equal(r.first, 'dm to bob', 'the locally derived alice -> bob conversation opens despite a forged label');
  assert.equal(r.firstState, 'ready');
  assert.equal(r.afterFirst, 1);
  assert.doesNotMatch(r.carol, /dm to carol/, 'a log label cannot move this chat to another conversation');
  assert.notEqual(r.carolState, 'ready');
  assert.doesNotMatch(r.mallory, /dm to bob/, 'the admitted ciphertext is not readable under another sender');
  assert.notEqual(r.malloryState, 'ready');
  assert.equal(r.again, 'dm to bob', 'an ordinary same-context reload copy stays readable');
  assert.equal(r.againState, 'ready');
  assert.equal(r.receipts, 1, 'only the first display consumed a receipt');
});

test('follow-up F2: a first automatic display uses only the live network and shared-scope context', async () => {
  await setup();
  const r = await run(`(async()=>{
    const start = await receipts();
    const oldNetworks = [{config:{id:'lab',server:'irc.example.invalid',port:6697},network_name:'oldnet',nick:'alice'}];
    const oldNet = await seal('old network label','alice',0,{networks:oldNetworks});
    const [labelled] = await fetchLogs([logLine(oldNet,'alice',{irc_network:'oldnet'})]);
    const direct = await channelDecryptEx('#lab',oldNet,'alice',{history:true,conn_id:'lab',network:'oldnet'});
    const afterLabel = (await receipts())-start;
    const [fresh] = await fetchLogs([logLine(await seal('current network label'),'alice',{irc_network:'oldnet'})]);
    // A validated local proof may still use the historical label after the network renames itself.
    const own = await sealLocal('own before rename','bob');
    networks[0].network_name = 'renamed';
    const [ownCopy] = await fetchLogs([logLine(own,'bob',{irc_network:'lab'})]);
    networks[0].network_name = 'lab';
    const afterFresh = (await receipts())-start;
    // Shared scope on a connection-scoped slot.
    const U1 = '11111111-1111-4111-8111-111111111111', U2 = '22222222-2222-4222-8222-222222222222';
    networks.push({config:{id:U1,server:'a.example.invalid',port:6697},network_name:'neta',nick:'bob'},
      {config:{id:U2,server:'b.example.invalid',port:6697},network_name:'netb',nick:'bob'});
    const slot = '@'+U1+':#lab', shared = 'shared-scope-'+crypto.randomUUID();
    _e2ePskScopes.set(await installSlot(slot),shared);
    const wireA = await seal('shared available','alice',0,{slot,cid:U1,shared});
    const wireB = await seal('shared moved','alice',0,{slot,cid:U1,shared});
    const [ok] = await _decryptLogLines('#lab',[logLine(wireA)],U1);
    const afterShared = (await receipts())-start;
    _e2ePskScopes.set(await installSlot('@'+U2+':#lab'),shared);     // the scope now also belongs to another connection
    const [moved] = await _decryptLogLines('#lab',[logLine(wireB)],U1);
    const directMoved = await channelDecryptEx(slot,wireB,'alice',{history:true,conn_id:U1});
    return {labelled:labelled.text,labelledState:labelled._pskHistoryState,direct:direct&&{pt:direct.pt||null,authFailed:!!direct.authFailed},
      afterLabel,fresh:fresh.text,ownCopy:ownCopy.text,ownState:ownCopy._pskHistoryState,afterFresh,ok:ok.text,afterShared,
      moved:moved.text,movedState:moved._pskHistoryState,directMoved:directMoved&&{pt:directMoved.pt||null,authFailed:!!directMoved.authFailed},
      receipts:(await receipts())-start};
  })()`);
  assert.doesNotMatch(r.labelled, /old network label/, 'a server network label does not widen a first automatic display');
  assert.notEqual(r.labelledState, 'ready');
  assert.deepEqual(r.direct, {pt: null, authFailed: true}, 'history:true without a capability uses only live bindings');
  assert.equal(r.afterLabel, 0);
  assert.equal(r.fresh, 'current network label', 'the live network context opens with admission');
  assert.equal(r.ownCopy, 'own before rename', 'a validated local proof may use the historical binding');
  assert.equal(r.ownState, 'ready');
  assert.equal(r.afterFresh, 1, 'the local-proof copy consumed no receipt');
  assert.equal(r.ok, 'shared available', 'an available shared scope opens with admission');
  assert.equal(r.afterShared, 2);
  assert.doesNotMatch(r.moved, /shared moved/, 'an unavailable shared scope is not opened automatically');
  assert.notEqual(r.movedState, 'ready');
  assert.deepEqual(r.directMoved, {pt: null, authFailed: true});
  assert.equal(r.receipts, 2);
});

test('follow-up F3: a lock after the receipt commits keeps the original capability, never plaintext', async () => {
  await setup();
  const r = await run(`(async()=>{
    const start = await receipts();
    const admit = _e2ePskAdmitLive;
    // Deterministic barrier: runs right after the durable transaction completes.
    const barrier = after=>{ window._e2ePskAdmitLive = async(...args)=>{
      window._e2ePskAdmitLive = admit; const status = await admit(...args); window.__barrierStatus = status; after(); return status; }; };
    const liveWire = await seal('barrier live');
    barrier(()=>lockDevice());
    const {dr,row:live} = await liveRow(liveWire);
    const raced = {barrier:window.__barrierStatus,status:dr.pskStatus,text:String(dr.plaintext||''),proof:!!dr.pskProof,
      state:live._pskHistoryState,receipts:(await receipts())-start};
    await installKey();
    const logWire = await seal('barrier log');
    barrier(()=>lockDevice());
    const logRow = mergeRow((await fetchLogs([logLine(logWire)]))[0]);
    const rawLog = {text:logRow.text,state:logRow._pskHistoryState,receipts:(await receipts())-start};
    await unlockDevice();
    const reopened = {live:live.text,liveState:live._pskHistoryState,log:logRow.text,logState:logRow._pskHistoryState,
      receipts:(await receipts())-start};
    // Account switch at the barrier: the capability stays with the original account.
    const acctWire = await seal('barrier account'), firstUser = currentUser;
    barrier(()=>{ window.currentUser = 'disposable-other-'+crypto.randomUUID(); });
    const acct = await e2eDecryptIncoming('alice','#lab',acctWire,{conn_id:'lab',live:true});
    const acctOther = {text:String(acct.plaintext||''),status:acct.pskStatus,valid:!!acct.pskProof&&e2ePskProofValid(acct.pskProof,acctWire,'#lab','lab')};
    window.currentUser = firstUser;
    const acctOriginal = !!acct.pskProof&&e2ePskProofValid(acct.pskProof,acctWire,'#lab','lab');
    // Key rotation at the barrier: the capability names the original key only.
    const keyWire = await seal('barrier key'), original = window.__raw;
    barrier(()=>lockDevice());
    const {row:keyRow} = await liveRow(keyWire);
    window.__raw = crypto.getRandomValues(new Uint8Array(32));
    await unlockDevice();
    const rotated = {text:keyRow.text,state:keyRow._pskHistoryState};
    lockDevice(); window.__raw = original; await unlockDevice();
    const restored = {text:keyRow.text,state:keyRow._pskHistoryState};
    return {raced,rawLog,reopened,acctOther,acctOriginal,rotated,restored,receipts:(await receipts())-start};
  })()`);
  assert.equal(r.raced.barrier, 'accepted', 'the barrier ran after a committed receipt');
  assert.equal(r.raced.receipts, 1);
  assert.equal(r.raced.status, 'locked');
  assert.doesNotMatch(r.raced.text, /barrier live/, 'no plaintext while locked');
  assert.equal(r.raced.proof, true, 'the committed capability is forwarded');
  assert.equal(r.raced.state, 'locked');
  assert.doesNotMatch(r.rawLog.text, /barrier log/);
  assert.equal(r.rawLog.state, 'locked');
  assert.equal(r.rawLog.receipts, 2);
  assert.equal(r.reopened.live, 'barrier live', 'genuine deferred recovery reopens under the original context');
  assert.equal(r.reopened.liveState, 'ready');
  assert.equal(r.reopened.log, 'barrier log');
  assert.equal(r.reopened.logState, 'ready');
  assert.equal(r.reopened.receipts, 2, 'no second receipt');
  assert.doesNotMatch(r.acctOther.text, /barrier account/);
  assert.equal(r.acctOther.status, 'locked');
  assert.equal(r.acctOther.valid, false, 'never valid for the account that raced in');
  assert.equal(r.acctOriginal, true, 'bound to the originally captured account');
  assert.doesNotMatch(r.rotated.text, /barrier key/, 'never valid for another key');
  assert.notEqual(r.rotated.state, 'ready');
  assert.equal(r.restored.text, 'barrier key', 'the original key reopens it');
  assert.equal(r.restored.state, 'ready');
  assert.equal(r.receipts, 4, 'one receipt per first display, none for recovery');
});

test('follow-up F4: lock hides saved history-window rows and re-renders visible history UI', async () => {
  await setup();
  const r = await run(`(async()=>{
    const key = bk('lab','#lab');
    const {row:visible} = await liveRow(await seal('visible window'));
    const {row:saved} = await liveRow(await seal('saved window'));
    const {row:refused} = await liveRow(await seal('saved refusal','alice',7200));
    const refusedText = refused.text;
    // rememberChatPosition: a historical window's rows leave buffers for conversationHistory.
    const buf = getBuf('lab','#lab');
    buf.splice(buf.indexOf(saved),1); buf.splice(buf.indexOf(refused),1);
    const dmSaved = {id:9,ts:1,from:'alice',kind:'action',text:'dm plaintext window',encrypted:true,
      _dmHistoryWire:'[e2edm2]disposable',_dmHistoryState:'ready',reactionRef:'ref'};
    conversationHistory.set('lab/alice',{view:{bk:'lab/alice'},rows:[dmSaved]});
    conversationHistory.set(key,{view:{bk:key},rows:[saved,refused]});
    const results = document.createElement('div'); results.id = 'search-results';
    results.innerHTML = '<div class="search-result">visible window</div>'; document.body.appendChild(results);
    window.__activeKey = key; window.__renders = 0;
    lockDevice();
    const out = {visible:visible.text,saved:saved.text,savedState:saved._pskHistoryState,savedRef:saved.reactionRef,
      refused:refused.text,refusedSame:refused.text===refusedText,refusedState:refused._pskHistoryState,
      dm:dmSaved.text,dmState:dmSaved._dmHistoryState,dmRef:dmSaved.reactionRef,dmKind:dmSaved.kind,
      renders:window.__renders,search:results.textContent,ciphertextKept:saved._pskHistoryWire===_pskMeta(saved)?.wire};
    results.remove(); window.__activeKey = null;
    return out;
  })()`);
  assert.doesNotMatch(r.visible, /visible window/);
  assert.doesNotMatch(r.saved, /saved window/, 'a saved history window keeps no plaintext after lock');
  assert.equal(r.savedState, 'locked');
  assert.equal(r.savedRef, null);
  assert.equal(r.ciphertextKept, true, 'ciphertext and provenance are preserved');
  assert.equal(r.refusedSame, true, 'a saved refusal keeps its refusal');
  assert.equal(r.refusedState, 'old');
  assert.doesNotMatch(r.dm, /dm plaintext window/, 'saved private-chat history rows are hidden too');
  assert.equal(r.dmState, 'locked');
  assert.equal(r.dmRef, null);
  assert.equal(r.dmKind, 'privmsg');
  assert.ok(r.renders >= 1, 'the visible conversation is re-rendered on lock');
  assert.doesNotMatch(r.search, /visible window/, 'visible decrypted search/history results are cleared on lock');
});
