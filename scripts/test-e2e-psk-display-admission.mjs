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
const changes = await readFile(new URL('../docs/CHANGES.md', import.meta.url), 'utf8');
const troubleshooting = await readFile(new URL('../docs/encryption-troubleshooting.md', import.meta.url), 'utf8');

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
// FBL-2-4: e2eDecryptIncoming is a wrapper now (the "copy of a Signal message" check, which
// returns shared-key results untouched) around _e2eDecryptIncomingInner, which holds the
// receive paths the source checks below read. They read both.
function incomingSource() {
  const wrapper = body(e2eSource, 'e2eDecryptIncoming');
  assert.match(wrapper, /const r = await _e2eDecryptIncomingInner\(from, target, text, opts\);/);
  assert.match(wrapper, /\|\| r\.pskStatus \|\|[^;]*\) return r;/, 'a shared-key result passes through unchanged');
  return wrapper + '\n' + body(e2eSource, '_e2eDecryptIncomingInner');
}
const appFunctions = ['bk', 'getBuf', '_splitParse', '_isDMTarget', '_e2eRealTarget', '_resolveChanKeyName',
  '_isPskHistoryWire', 'pskHistoryRow', 'dmHistoryRow', '_decryptPskHistoryRow', '_decryptLogLines',
  // FBL-6-2: the history decoder and the key-arrival pass call these (the "not encrypted" mark of log rows).
  '_plainMarkWindow', '_markPlainLogRows', '_reflagPlainSoon', '_reflagPlainRows', 'isUploadsConn',
  // FBL-2-4: one log row per remembered Signal text; prependLogs/appendSyncLines key rows by id and by time.
  '_historyRowAlias', '_historyRowKeys',
  'lockCachedDmHistory', 'renderMessagesView', 'restoreCachedPskHistory', 'redecryptChannelHistory', '_historyRowKey',
  'restoreSignalReactionReference', 'e2eCanRecoverSignalHistory', '_e2eEnqueue', '_enterHistoryView', '_replaceHistoryWindow', '_exitHistoryView',
  'prependLogs','appendSyncLines','_idlessRowIndex','_stampIdlessRow','addMessage','_isOwnMsg', 'stageLogSignalRecovery',
  // Round 2: the real originating send helpers/callsites, local search and self-row reconcile.
  '_queueChatSend', '_queueChatParts', '_chatRowText', '_e2eSendToTargets', '_splitTargets', '_srchIsMessage', '_srchCiphertext', '_srchNotText', '_srchTryLocal', '_reconcileSelfRow'];
for (const m of appSource.matchAll(/^(?:async )?function (_psk\w+)\(/gm)) appFunctions.push(m[1]);
const appConsts = ['DM_HISTORY_LOCKED', 'DM_HISTORY_UNAVAILABLE', 'PSK_HISTORY_LOCKED', 'PSK_HISTORY_UNAVAILABLE',
  '_e2eQueues', '_SELF_RECONCILE_TAIL','_SELF_RECONCILE_SKEW', '_rateRows', '_sentChatRows', '_rowTwins', '_queuedPlainApprovals', 'MAX_SEND_TARGETS', 'ENCRYPTED_LOCKED_INCOMPLETE',
  // FBL-2-4 (rows shown before a lock, the "copy" row text) and FBL-6-2 / FBL-6-4 (log row kinds, the windows that get no mark).
  'DM_HISTORY_COPY', '_dmShownRows', '_LOG_ROW_KINDS', 'CHAN_LIST_CONN', 'UPLOAD_CONN', '_SRCH_PLACEHOLDERS'];
for (const m of appSource.matchAll(/^const ((?:_psk|PSK_)\w+)\b/gm)) if (!appConsts.includes(m[1])) appConsts.push(m[1]);
const subset = [
  appSource.slice(appSource.indexOf('// ==search-core=='), appSource.indexOf('// ==/search-core==')),
  ...appConsts.map(name => appSource.match(new RegExp(`^const ${name}\\b.*$`, 'm'))?.[0]).filter(Boolean),
  ...[...new Set(appFunctions)].map(name => name==='addMessage'?extract(appSource,name)?.replace('function addMessage(','function fixtureAddMessage('):extract(appSource, name)).filter(Boolean),
].join('\n');
const harness = `
var currentUser='', networks=[], buffers={}, active=null, _splitActive=false, _splitTarget=null, ignoreList=new Set();
var _STATUS_NICK_Q='\\u0000status-query';
var OVERFLOW_Q=${JSON.stringify(appSource.match(/\bOVERFLOW_Q='([^']*)'/)[1])};
function getNick(){return 'bob';}
function isActive(c,t){return !!window.__activeKey&&window.__activeKey===bk(c,t);}
var conversationHistory=new Map();
function renderChat(){
  window.__renders=(window.__renders||0)+1;
  // Round 2: paint the active buffer into #rows so DOM plaintext is observable.
  const el=document.getElementById('rows'), k=window.__activeKey;
  if(el&&k) el.textContent=(buffers[k]||[]).map(m=>m.text).join('\\n');
}
// Round 2 stubs for the real send helpers (no socket: payloads are only recorded).
var _rateQueue=[];
function _wsReady(){return true;}
function rateLimitedSend(p){(window.__wire||(window.__wire=[])).push(p);}
var _historyView=null,_jumpAnchor=false,_jumpAnchorBk=null,_lastMsgId={},_unsentChat=[],renderedChatKey=null;
var conversationScroll=new Map();
function _isIgnoredLogLine(){return false;}
function _isStatusKind(){return false;}
function _reconstructStatusFields(m){return m;}
function trackMsgId(){}
function _flushE2eSetupRow(){}
function restoreCachedDmHistory(){}
function scrollForce(){}
function showPrivateNetworkNotices(){}
function _restoreMessageJump(){}
function captureChatPosition(){return null;}
function _scheduleMessagesRender(){}
var _suppressLastReadAdvance=false;
const _pendingE2eSetupRows=new Map();
function addMessage(c,t,m){if(window.__useRealAdd) return fixtureAddMessage(c,t,m);getBuf(c,t).push(m);if(isActive(c,t))renderChat();}
function playChatEffect(){}
function setActive(){}
function _e2eBlockedWarn(){return false;}
function _signalHeldDraftFor(){return false;}
function _plainChatPieces(c,v,t,text){return [text];}
function _rememberQueuedPlain(){}
function _chatApprovalStillValid(){return true;}
const _srch={filter:null,hits:[]};
function _srchAdd(_span,m){_srch.hits.push(m);}
function closeSearchPanel(){document.getElementById('search-results')?.replaceChildren(); _srch.hits=[]; _srch.filter=null;}
function _srchUnavailable(){return !E2E.keyReady;}
function _e2eEngineOk(){return true;}
function fixtureSearch(c,t,q){
  let el=document.getElementById('search-results');
  if(!el){el=document.createElement('div');el.id='search-results';document.body.appendChild(el);}
  _srch.hits=[];
  _srch.filter=_srchCleanFilter(_srchParse(q).wire).f;
  for(const m of getBuf(c,t)) _srchTryLocal({conn_id:c,target:t,mapping:'rfc1459'},m);
  el.replaceChildren(..._srch.hits.map(m=>{const d=document.createElement('div');d.className='search-result';d.textContent=m.text;return d;}));
}
function renderSplitChat(){}
function isMessagesActive(){return !!window.__inboxActive;}
function disposeTweetPreviews(){}
function _msgsTime(){return '';}
function _msgsPlain(text){return text;}
function _isOwnMsg(){return false;}
let _pendingLogs=new Set(), _msgsPreviewAsked=new Set();
function wsend(){ window.__inboxFetches=(window.__inboxFetches||0)+1;return true; }
function _msgsConversations(){return (window.__inboxPeers||[]).map(display=>({display,conn_id:'lab',last:buffers[bk('lab',display)]?.at(-1)}));}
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
    '<!doctype html><body><div id="rows"></div><div id="chat-area"></div><script src="/harness.js"></script>' +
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
  buffers = {}; conversationHistory.clear(); _historyView=null; _pskForgetWindowOwners(); window.__activeKey = null;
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
    const from=opts.from||'alice', ingress=_e2eCapturePskIngress('lab','#lab',from,wire);
    const dr = await e2eDecryptIncoming(from,'#lab',wire,{conn_id:'lab',live:opts.live!==false,kind:'Privmsg',pskIngress:ingress,pskAttempt:_e2eCapturePskAttempt(ingress)});
    if (dr.duplicate) return {dr,row:null};
    const locked = !!opts.locked;
    const fields = typeof _pskLiveRowFields==='function' ? _pskLiveRowFields(dr,wire,true,locked,null) : (()=>{
      const w = dr.pskStatus&&dr.pskStatus!=='storage'&&_isPskHistoryWire(wire)?wire:null;
      return {_pskHistoryWire:w,_pskHistoryState:w?(locked?'locked':dr.pskStatus):undefined,irc_recipient:undefined};
    })();
    const row = {id:0,ts:Math.floor(Date.now()/1000),from:opts.from||'alice',kind:'privmsg',encrypted:dr.encrypted,
      text:locked&&fields._pskHistoryWire?PSK_HISTORY_LOCKED:dr.plaintext,
      reactionRef:dr.reactionReady&&!locked?await hashChatReactionReference(wire):null,...fields};
    if (typeof _pskAdoptLive==='function') _pskAdoptLive(row,dr,{cid:'lab',target:'#lab',ingress});
    _pskCheckPublication(row,true);
    getBuf('lab','#lab').push(row);
    return {dr,row};
  };
  window.fetchLogs = async(lines)=>(await _decryptLogLines('#lab',lines,'lab')).map(row=>_pskCheckPublication(row,true));
  // The real unlock restore, awaiting the reopen work it starts (no timer polling: the
  // headless main tab is background-throttled). Returns the reopened conversation names.
  window.restoreAll = async()=>{
    const original = redecryptChannelHistory, pending = [], names = [];
    window.redecryptChannelHistory = target=>{ names.push(target); const p = original(target); pending.push(p); return p; };
    try { restoreCachedPskHistory(); await Promise.all(pending); } finally { window.redecryptChannelHistory = original; }
    return names;
  };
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
  await rm(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 100});
});

// ── Source invariants ────────────────────────────────────────────────────────
test('source: history mode is not an admission exemption without a local capability', () => {
  const decrypt = body(e2eSource, 'channelDecryptEx');
  assert.doesNotMatch(decrypt, /const live = !!opts\.live && !opts\.history;/, 'history:true alone must not skip admission');
  assert.match(decrypt, /_e2ePskTrusted\(/, 'plaintext without admission requires a validated local capability');
  assert.match(decrypt, /await _e2ePskAdmitLive\(id,env\.t,liveCurrent,quotas\)/);
  assert.doesNotMatch(decrypt, /opts\.self\b/);
  const incoming = incomingSource();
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
  const echo = appSource.slice(appSource.indexOf('const pskHistory=pskWire?await _pskNetworkRow('), appSource.indexOf("case 'irc_message':"));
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

// P8 (test matrix, restart-rollback-live): a shared-key channel line this device had shown
// (and the user's own send) vanished from history after the next reload or server restart:
// every re-display of the SAME logged row was refused as "already received", and after an
// hour as "old". This device's durable history record (log id + exact wire) reopens it; a
// copy under another log id is still a duplicate / old.
test('P8: the same logged row reopens after reloads (also past the hour); a copy under another log id stays refused', async () => {
  await setup();
  const histCount = `_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound([E2E_PSK_HIST_PREFIX],[E2E_PSK_HIST_PREFIX,[]])))`;
  const r = await run(`(async()=>{
    const wire = await seal('p8 channel line after the web restart');
    const line = logLine(wire);
    const base = await ${histCount};
    const [first] = await fetchLogs([line]);
    // The user's own send: local proof, then the server echo stamps its log id.
    const own = await sealLocal('p8 own channel line');
    const ownId = line.id + 1;
    // The server echo stamps the send's log id and logged time (first stamp binds the proof).
    const ownProof = e2ePskLocalProof(own);
    if (typeof e2ePskStampProof === 'function') e2ePskStampProof(ownProof, ownId, line.ts);
    if (typeof _pskRememberHistory === 'function') _pskRememberHistory(ownProof, ownId, line.ts);
    const stop = Date.now() + 3000;
    while (Date.now() < stop) { try { if (await ${histCount} >= base + 2) break; } catch (_) { break; } await new Promise(r=>setTimeout(r,50)); }
    window.__carry = {user:currentUser,raw:Array.from(window.__raw),wire,id:line.id,ts:line.ts,own,ownId};
    return {first:first.text,state:first._pskHistoryState,carry:window.__carry};
  })()`);
  assert.equal(r.first, 'p8 channel line after the web restart');
  assert.equal(r.state, 'ready');
  const reopen = async (hoursLater) => {
    await navigate();
    await setup();
    return run(`(async()=>{
      const carry = ${JSON.stringify(r.carry)};
      window.currentUser = carry.user; window.__raw = new Uint8Array(carry.raw); await installKey();
      const real = Date.now; Date.now = () => real() + ${hoursLater} * 3600e3;
      try {
        const before = await receipts();
        // R4FX-E (review R4-A 1): the original FIRST, then the copy under another log id — the
        // original's proof is neither lent to the copy nor allowed to record it.
        const [same] = await fetchLogs([logLine(carry.wire,'alice',{id:carry.id,ts:carry.ts})]);
        const [copy] = await fetchLogs([logLine(carry.wire,'alice',{ts:carry.ts})]);
        const [mine] = await fetchLogs([logLine(carry.own,'bob',{id:carry.ownId,ts:carry.ts})]);
        return {same:same.text,sameState:same._pskHistoryState,mine:mine.text,mineState:mine._pskHistoryState,
          copy:copy.text,copyState:copy._pskHistoryState,receipts:(await receipts())-before};
      } finally { Date.now = real; }
    })()`);
  };
  for (const hours of [0, 0, 3]) {
    const again = await reopen(hours);
    assert.equal(again.same, 'p8 channel line after the web restart', `the same logged row reopens after a reload (+${hours} h)`);
    assert.equal(again.sameState, 'ready');
    assert.equal(again.mine, 'p8 own channel line', `the user's own logged send reopens after a reload (+${hours} h)`);
    assert.equal(again.mineState, 'ready');
    assert.doesNotMatch(again.copy, /p8 channel line/, 'the same ciphertext under another log id is not shown automatically');
    assert.equal(again.copyState, hours ? 'old' : 'duplicate');
    assert.equal(again.receipts, 0, 'reopening a remembered row consumes no receipt');
  }
});

test('P8 source: published rows with a log id and stamped own sends are remembered; lookup only for fetched history', () => {
  assert.match(body(appSource, '_pskCheckPublication'), /_pskRememberHistory\(meta\.proof,row\.id,row\.ts\)/);
  const echo = appSource.slice(appSource.indexOf("case 'irc_echo':"), appSource.indexOf('if(idx>=0){', appSource.indexOf("case 'irc_echo':")));
  assert.match(echo, /_pskSendParts\.get\([^)]*\)\?\.find\(p=>p\.wire===ev\.text\)/);
  assert.match(echo, /e2ePskStampProof\(part\.proof,ev\.msg_id,ev\.ts\)\) _pskRememberHistory\(part\.proof,ev\.msg_id,ev\.ts\)/);
  assert.match(body(appSource, '_pskOpen'), /logId:line\.id,logTs:line\.ts/);
  const decrypt = body(e2eSource, 'channelDecryptEx');
  assert.match(decrypt, /if \(!reaction && logged && opts\.logId !== undefined\)/);
  const incoming = incomingSource();
  assert.doesNotMatch(incoming, /logId/, 'network traffic never carries a history log id (lookup)');
  assert.match(incoming, /rowId:opts\.pskRow\?\.id,rowTs:opts\.pskRow\?\.ts/, 'a live line binds its own logged row only');
  assert.equal([...appSource.matchAll(/logId:/g)].length, 1, 'only the history opener passes a log id');
  const remember = body(e2eSource, 'e2ePskRememberHistory');
  assert.match(remember, /e2ePskProofPublished\(token\)/, 'only a published local/admitted proof is remembered');
  assert.match(remember, /_e2ePskIds\.get\(key\) !== b\.keyId/, 'only for the current key');
  assert.match(remember, /row\.id !== msgId \|\| row\.ts !== ts/, 'only for the row the proof was minted for');
});

// REVIEW R4-A 1 (the reviewer's trace): a copy of an admitted line that the server logged under
// a NEW log id (an IRC replay) is processed in a later page session AFTER the original reopened
// from its record. Before R4FX-E the original's proof was lent to the copy and recorded it, so
// the copy then reopened alone on every reload (no receipt, any age).
test('R4FX-E 1: a replay copy under a new log id never gets its own durable record (copy fetched after the original)', async () => {
  await setup();
  const histCount = `_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound([E2E_PSK_HIST_PREFIX],[E2E_PSK_HIST_PREFIX,[]])))`;
  const r = await run(`(async()=>{
    const wire = await seal('replayed shared-key line');
    const X = logLine(wire);
    const before = await ${histCount};
    const [first] = await fetchLogs([X]);
    const stop = Date.now()+3000;
    while (Date.now()<stop && await ${histCount} < before+1) await new Promise(r=>setTimeout(r,50));
    window.__carry = {user:currentUser,raw:Array.from(window.__raw),wire,X,Y:logLine(wire,'alice',{id:X.id+500,ts:X.ts+7200})};
    return {first:first.text,carry:window.__carry};
  })()`);
  assert.equal(r.first, 'replayed shared-key line');
  // Session 2: the original reopens from its record, then the copy Y is fetched after it.
  await navigate(); await setup();
  const s2 = await run(`(async()=>{
    const c=${JSON.stringify(r.carry)};
    window.currentUser=c.user; window.__raw=new Uint8Array(c.raw); await installKey();
    const before = await ${histCount};
    const [x] = await fetchLogs([c.X]);
    const [y] = await fetchLogs([c.Y]);
    await new Promise(r=>setTimeout(r,800));
    return {x:x.text,xState:x._pskHistoryState,y:y.text,yState:y._pskHistoryState,records:(await ${histCount})-before};
  })()`);
  assert.equal(s2.x, 'replayed shared-key line', 'the original reopens from its record');
  assert.equal(s2.xState, 'ready');
  assert.equal(s2.records, 0, 'no record is written for the copy');
  assert.doesNotMatch(s2.y, /replayed shared-key line/, 'the copy is not shown through the original\'s proof');
  assert.equal(s2.yState, 'duplicate');
  for (const hours of [0, 5]) {
    await navigate(); await setup();
    const again = await run(`(async()=>{
      const c=${JSON.stringify(r.carry)};
      window.currentUser=c.user; window.__raw=new Uint8Array(c.raw); await installKey();
      const real=Date.now; Date.now=()=>real()+${hours}*3600e3;
      try {
        const before=await receipts();
        const [y]=await fetchLogs([c.Y]);   // the replay copy ALONE, fetched first
        return {text:y.text,state:y._pskHistoryState,receipts:(await receipts())-before};
      } finally { Date.now=real; }
    })()`);
    assert.doesNotMatch(again.text, /replayed shared-key line/, `the copy alone stays withheld (+${hours} h)`);
    assert.equal(again.state, hours ? 'old' : 'duplicate');
    assert.equal(again.receipts, 0);
  }
});

// REVIEW R4-A 3: the record binds the logged time, and the first record needs it close to the
// authenticated time. A server re-serving the same log id with a new time gets no reopen.
test('R4FX-E 3: the record binds the logged time; a moved time or a far-off first logged time does not reopen', async () => {
  await setup();
  const histCount = `_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound([E2E_PSK_HIST_PREFIX],[E2E_PSK_HIST_PREFIX,[]])))`;
  const r = await run(`(async()=>{
    const good = await seal('logged at its own time'), far = await seal('logged an hour off');
    const G = logLine(good), F = logLine(far,'alice',{ts:Math.floor(Date.now()/1000)+50*60});
    const before = await ${histCount};
    const [g] = await fetchLogs([G]);
    const [f] = await fetchLogs([F]);
    const stop=Date.now()+3000; while(Date.now()<stop && await ${histCount} < before+1) await new Promise(r=>setTimeout(r,50));
    await new Promise(r=>setTimeout(r,500));
    window.__carry={user:currentUser,raw:Array.from(window.__raw),G,F};
    return {g:g._pskHistoryState,f:f._pskHistoryState,records:(await ${histCount})-before,carry:window.__carry};
  })()`);
  assert.equal(r.g, 'ready'); assert.equal(r.f, 'ready', 'shown once (it is within the hour)');
  assert.equal(r.records, 1, 'only the row logged near its authenticated time is recorded');
  await navigate(); await setup();
  const again = await run(`(async()=>{
    const c=${JSON.stringify(r.carry)};
    window.currentUser=c.user; window.__raw=new Uint8Array(c.raw); await installKey();
    const [moved] = await fetchLogs([{...c.G,ts:c.G.ts+3*3600}]);   // same log id, time moved
    const [g] = await fetchLogs([c.G]);
    const [f] = await fetchLogs([c.F]);
    return {moved:moved._pskHistoryState,g:g._pskHistoryState,f:f._pskHistoryState};
  })()`);
  assert.equal(again.moved, 'duplicate', 'the same log id with another logged time is not the recorded row');
  assert.equal(again.g, 'ready', 'the recorded row (id + time) reopens');
  assert.equal(again.f, 'duplicate', 'a row first logged far from its authenticated time was not recorded');
});

// REVIEW R4-A 4: per-conversation and per-key quotas for the records (like the receipts),
// evicting the writer's own oldest first, ordered by a counter (not the wall clock).
test('R4FX-E 4: history records have per-conversation quotas; a flood evicts only its own; order survives a clock step back', async () => {
  await setup();
  const r = await run(`(async()=>{
    Object.assign(E2E_PSK_HIST_LIMITS,{global:1e9,key:100,scope:3});
    const hist = ()=>_e2eIdbOp('readonly',s=>s.count(IDBKeyRange.bound([E2E_PSK_HIST_PREFIX],[E2E_PSK_HIST_PREFIX,[]])));
    const settle = async()=>{ let last=-1; for(let i=0;i<60;i++){ const n=await hist(); if(n===last) break; last=n; await new Promise(r=>setTimeout(r,80)); } };
    const carol = [];
    for (const t of ['carol one','carol two']) { const L = logLine(await seal(t,'carol'),'carol'); await fetchLogs([L]); carol.push(L); }
    await settle();
    // alice floods her own conversation scope; the wall clock steps back meanwhile.
    const alice = [], real = Date.now;
    try {
      for (let i = 0; i < 6; i++) {
        const L = logLine(await seal('alice '+i,'alice'),'alice');
        Date.now = ()=>real()-i*60e3;
        await fetchLogs([L]); await settle();
        alice.push(L);
      }
    } finally { Date.now = real; }
    window.__carry={user:currentUser,raw:Array.from(window.__raw),carol,alice};
    return {carry:window.__carry};
  })()`);
  await navigate(); await setup();
  const again = await run(`(async()=>{
    const c=${JSON.stringify(r.carry)};
    window.currentUser=c.user; window.__raw=new Uint8Array(c.raw); await installKey();
    const out={carol:[],alice:[]};
    for (const L of c.carol) out.carol.push((await fetchLogs([L]))[0]._pskHistoryState);
    for (const L of c.alice) out.alice.push((await fetchLogs([L]))[0]._pskHistoryState);
    return out;
  })()`);
  assert.deepEqual(again.carol, ['ready','ready'], "another sender's records survive a flood in alice's scope");
  assert.deepEqual(again.alice, ['duplicate','duplicate','duplicate','ready','ready','ready'],
    'alice keeps her newest 3 (by insertion order, although the clock stepped back)');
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
  const incoming = incomingSource();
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
    const fetch = async lines=>(await _decryptLogLines('alice',lines,'lab')).map(row=>_pskCheckPublication(row,true));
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

// ── Round 2 (independent review at febf79c, P2-1): rows without retained ciphertext ──
test('round 2 source: originating send helpers retain wire + local proof; rerouted rows keep client-owned context; lock fails closed', () => {
  const queue = body(appSource, '_queueChatSend');
  assert.match(queue, /_pskAdoptLocalSend\(payload,msg\)/, 'every queued shared-key payload goes through the local-send helper');
  const adopt = body(appSource, '_pskAdoptLocalSend');
  assert.match(adopt, /e2ePskLocalProof\(/, 'only a locally minted send proof marks a local send');
  assert.match(adopt, /e2ePskProofValid\(/, 'the proof is checked for this exact wire/slot/connection/account/key');
  assert.doesNotMatch(adopt, /getNick|irc_recipient|\.own\b|\.self\b|\.from\b/, 'never own nick or row/server properties');
  assert.match(body(e2eSource, 'e2ePskLocalProof'), /kind === 'local'/);
  assert.match(body(appSource, '_queueChatParts'), /for\(const p of part\.payloads\) _queueChatSend\(p,m\);/, 'single-recipient encrypted parts reach the helper');
  const multi = body(appSource, '_e2eSendToTargets');
  assert.match(multi, /_queueChatSend\(p,rows\[0\]\)/, 'multi-recipient rows reach the helper');
  assert.match(multi, /\.\.\.tails\.map\(t=>\(\{type:'send',conn_id:t\.cid\|\|conn_id,raw:t\.raw\}\)\)\],\[tg\],true\);/, 'each encrypted recipient gets its own row and payloads');
  assert.match(body(appSource, '_pskReopenRow'), /_pskSendParts\.get\(/, 'split local sends reopen every piece with its own proof');
  assert.doesNotMatch(body(appSource, '_pskLiveRowFields'), /sameTarget&&/, 'display routing never drops the wire');
  const handler = appSource.slice(appSource.indexOf("case 'irc_message':"), appSource.indexOf("case 'e2e_identity_blob':"));
  assert.match(handler, /const _pskRoute=\{cid:ev\.conn_id,target:_realTarget,label:_pskOverflowLabel,ingress:pskIngress\};/, 'the authenticated conversation is client-owned');
  assert.equal([...handler.matchAll(/_pskAdoptLive\((?:zncMsg|liveMessage),_dr,_pskRoute\)/g)].length, 2);
  assert.doesNotMatch(handler, /redecryptChannelHistory\(ev\.target\)/, 'a rerouted display target is never the crypto context');
  assert.match(body(appSource, '_pskAdoptLive'), /_pskSetContext\(/);
  assert.match(body(appSource, 'redecryptChannelHistory'), /_pskContext\(/, 'reopen uses the recorded conversation');
  assert.match(body(appSource, 'restoreCachedPskHistory'), /_pskContext\(/);
  assert.match(body(appSource, '_pskCarry'), /_pskRowContext/, 'a copy of the same wire keeps its recorded conversation');
  assert.match(body(appSource, '_pskOpenArchive'), /_pskOpen\(ctx\?\.target\|\|target,row,ctx\?\.cid\|\|connId,/, 'a rerouted archive view uses the recorded conversation');
  assert.match(body(appSource, 'setActive'), /_pskContext\(m\)\?\.target\|\|target/, 'a restored saved window reopens rerouted rows under their conversation');
  const lock = body(appSource, 'lockCachedDmHistory');
  assert.match(lock, /message\.encrypted===true/, 'encrypted rows without known ciphertext are masked on lock');
  assert.match(lock, /ENCRYPTED_LOCKED_INCOMPLETE/);
  assert.match(body(appSource, '_reconcileSelfRow'), /m\._pskHistoryWire/, 'shared-key rows correlate by exact wire only');
});
test('round 2 docs: refusal durability, refetch scope, older-format wording and no global-erase claim', () => {
  assert.doesNotMatch(changes, /stay refused across lock, unlock and reload/, 'an in-memory refusal is not durable across reload');
  assert.match(changes, /fresh durable admission/);
  assert.match(changes, /survives lock, unlock and refetch of that retained row/);
  assert.doesNotMatch(runbook, /lock, unlock, key load, reconnect and refetch never reopen it/, 'no blanket refetch claim');
  assert.match(runbook, /retained row/);
  assert.doesNotMatch(troubleshooting, /\*\*non-history\*\* envelope/);
  assert.match(troubleshooting, /regardless of server history labels/);
  for (const [name, text] of [['changes', changes], ['runbook', runbook], ['troubleshooting', troubleshooting]]) {
    assert.doesNotMatch(text, /securely (?:erase|wipe)|wipes all|erases all/i, name);
  }
  assert.match(runbook, /cannot be reopened/, 'incomplete legacy rows are documented as not reopenable');
});

test('round 2 P2: single-recipient optimistic shared-key sends keep wire + local proof across lock/unlock (buffer, saved window, DOM, search)', async () => {
  await setup();
  const r = await run(`(async()=>{
    const key = bk('lab','#lab'), start = await receipts();
    window.__activeKey = key; window.__wire = [];
    const part = (...pieces)=>({encrypted:true,rows:[pieces.map(p=>p[0]).join(' ')],
      payloads:pieces.map(p=>({type:'send',conn_id:'lab',raw:'PRIVMSG #lab :'+p[1]}))});
    const one = await sealLocal('round two optimistic lambda');
    const p1 = await sealLocal('round two split piece one'), p2 = await sealLocal('round two split piece two');
    const sv = await sealLocal('round two saved mu');
    _queueChatParts('lab','#lab',[part(['round two optimistic lambda',one])],'privmsg');
    _queueChatParts('lab','#lab',[part(['round two split piece one',p1],['round two split piece two',p2])],'privmsg');
    _queueChatParts('lab','#lab',[part(['round two saved mu',sv])],'privmsg');
    const buf = getBuf('lab','#lab'), [single,split,saved] = buf;
    const proofOk = (row,wire)=>{const m=_pskMeta(row);return !!m&&m.wire===wire&&!!m.proof&&e2ePskProofValid(m.proof,wire,'#lab','lab');};
    const sent = {single:single._pskHistoryWire===one&&proofOk(single,one),split:split._pskHistoryWire===p1&&proofOk(split,p1),
      saved:proofOk(saved,sv),payloads:window.__wire.length,singleText:single.text,splitText:split.text};
    buf.splice(buf.indexOf(saved),1);
    conversationHistory.set(key,{view:{bk:key},rows:[saved]});
    renderChat();
    const domBefore = document.getElementById('rows').textContent;
    fixtureSearch('lab','#lab','round two');
    const searchBefore = document.getElementById('search-results').textContent;
    lockDevice();
    const locked = {single:single.text,split:split.text,saved:saved.text,dom:document.getElementById('rows').textContent,
      states:[single._pskHistoryState,split._pskHistoryState,saved._pskHistoryState],refs:[single.reactionRef,split.reactionRef]};
    fixtureSearch('lab','#lab','round two');
    locked.search = document.getElementById('search-results').textContent;
    await unlockDevice();
    const opened = {single:single.text,split:split.text,states:[single._pskHistoryState,split._pskHistoryState],
      ref:!!single.reactionRef,dom:document.getElementById('rows').textContent};
    // setActive restores the saved window into the buffer and reopens locked rows.
    conversationHistory.delete(key); buf.push(saved); await redecryptChannelHistory('#lab');
    opened.saved = saved.text;
    fixtureSearch('lab','#lab','round two');
    opened.search = document.getElementById('search-results').textContent;
    // A second cycle and the server's later copy of this device's own send: still no receipt.
    lockDevice(); await unlockDevice();
    const [logCopy] = await fetchLogs([logLine(one,'bob')]);
    window.__activeKey = null;
    return {sent,domBefore,searchBefore,locked,opened,again:single.text,logCopy:logCopy.text,receipts:(await receipts())-start};
  })()`);
  assert.equal(r.sent.single, true, 'the optimistic row retains its actual outgoing wire and local send proof');
  assert.equal(r.sent.split, true, 'a split send retains its first wire and proof');
  assert.equal(r.sent.saved, true);
  assert.equal(r.sent.payloads, 4, 'queueing is unchanged: every piece is sent');
  assert.equal(r.sent.singleText, 'round two optimistic lambda');
  assert.match(r.domBefore, /round two optimistic lambda/);
  assert.match(r.searchBefore, /round two optimistic lambda/);
  for (const text of [r.locked.single, r.locked.split, r.locked.saved, r.locked.dom, r.locked.search]) {
    assert.doesNotMatch(text, /round two (?:optimistic|split|saved)/, 'no own shared-key plaintext in buffers, saved windows, DOM or search after lock');
  }
  assert.deepEqual(r.locked.states, ['locked', 'locked', 'locked']);
  assert.deepEqual(r.locked.refs, [null, null]);
  assert.equal(r.opened.single, 'round two optimistic lambda', 'normal local echo is readable after unlock');
  assert.equal(r.opened.split, 'round two split piece one round two split piece two', 'every piece of a split send reopens');
  assert.deepEqual(r.opened.states, ['ready', 'ready']);
  assert.equal(r.opened.ref, true);
  assert.match(r.opened.dom, /round two optimistic lambda/);
  assert.equal(r.opened.saved, 'round two saved mu');
  assert.match(r.opened.search, /round two optimistic lambda/);
  assert.equal(r.again, 'round two optimistic lambda');
  assert.equal(r.logCopy, 'round two optimistic lambda');
  assert.equal(r.receipts, 0, 'genuine local sends never consume a network receipt');
});

test('round 2 P2: multi-recipient shared-key sends keep a wire + proof per recipient row through the real send path', async () => {
  await setup();
  const r = await run(`(async()=>{
    await installSlot('#lab2');
    const start = await receipts(), state = window.e2eTargetState, encrypt = window.e2eEncryptOutgoing;
    window.e2eTargetState = ()=>({mode:'psk'});
    // The real channelEncrypt (local proof) and piece emitter, per recipient slot.
    window.e2eEncryptOutgoing = (tg,text,cid,opts)=>_e2eEmitPieces(tg,[text],p=>channelEncrypt(tg,p,'bob',false,cid),cid,opts.verb,opts.defer,null);
    let ok;
    try { ok = await _e2eSendToTargets('lab','PRIVMSG','#lab,#lab2','round two multi nu',{approval:{view:null}}); }
    finally { window.e2eTargetState = state; window.e2eEncryptOutgoing = encrypt; }
    const a = getBuf('lab','#lab')[0], b = getBuf('lab','#lab2')[0];
    const proofOk = (row,slot)=>{const m=_pskMeta(row);return !!row?._pskHistoryWire&&!!m?.proof&&e2ePskProofValid(m.proof,row._pskHistoryWire,slot,'lab');};
    const sent = {ok,a:proofOk(a,'#lab'),b:proofOk(b,'#lab2'),distinct:!!a?._pskHistoryWire&&a._pskHistoryWire!==b?._pskHistoryWire};
    window.__activeKey = bk('lab','#lab2'); renderChat();
    lockDevice();
    const locked = [a.text,b.text,document.getElementById('rows').textContent];
    fixtureSearch('lab','#lab2','multi nu');
    locked.push(document.getElementById('search-results').textContent);
    await unlockDevice(); await installSlot('#lab2'); await redecryptChannelHistory('#lab2');
    const out = {sent,locked,a:a.text,b:b.text,dom:document.getElementById('rows').textContent,receipts:(await receipts())-start};
    window.__activeKey = null;
    return out;
  })()`);
  assert.deepEqual(r.sent, {ok: true, a: true, b: true, distinct: true});
  for (const text of r.locked) assert.doesNotMatch(text, /round two multi nu/);
  assert.equal(r.a, 'round two multi nu');
  assert.equal(r.b, 'round two multi nu');
  assert.match(r.dom, /round two multi nu/);
  assert.equal(r.receipts, 0);
});

test('round 2 P2: rerouted incoming rows keep wire, proof/refusal and their authenticated conversation; deferred ones recover', async () => {
  await setup();
  const r = await run(`(async()=>{
    await installSlot('alice');
    const start = await receipts();
    // The irc_message handler sequence for a row shown outside its conversation buffer
    // (private NOTICE rerouted to the active channel/status, or the overflow window).
    const routed = async(wire,display,label='',locked=false)=>{
      const ingress=_e2eCapturePskIngress('lab','alice','alice',wire);
      const dr = await e2eDecryptIncoming('alice','alice',wire,{conn_id:'lab',live:true,kind:'Notice',recipient:'bob',pskIngress:ingress,pskAttempt:_e2eCapturePskAttempt(ingress)});
      const fields = _pskLiveRowFields(dr,wire,false,locked,'bob');
      const row = {id:0,ts:Math.floor(Date.now()/1000),from:'alice',kind:'notice',encrypted:dr.encrypted,
        text:label+(locked&&fields._pskHistoryWire?PSK_HISTORY_LOCKED:dr.plaintext),
        reactionRef:dr.reactionReady&&!locked?await hashChatReactionReference(wire):null,...fields};
      _pskAdoptLive(row,dr,{cid:'lab',target:'alice',label,ingress});
      _pskCheckPublication(row,true);
      getBuf('lab',display).push(row);
      return row;
    };
    const notice = await routed(await seal('rerouted notice pi','alice',0,{slot:'bob'}),'#lab');
    const overflow = await routed(await seal('overflow rho','alice',0,{slot:'bob'}),'*overflow*','[alice] ');
    const refused = await routed(await seal('rerouted stale sigma','alice',7200,{slot:'bob'}),'status');
    const refusedText = refused.text, admitted = (await receipts())-start;
    const before = {notice:notice.text,overflow:overflow.text,wires:[notice,overflow,refused].map(x=>!!x._pskHistoryWire)};
    window.__activeKey = bk('lab','#lab'); renderChat();
    const deferredWire = await seal('deferred overflow tau','alice',0,{slot:'bob'});
    lockDevice();
    const deferred = await routed(deferredWire,'*overflow*','[alice] ',true);
    const locked = {notice:notice.text,overflow:overflow.text,refusedSame:refused.text===refusedText,refusedState:refused._pskHistoryState,
      dom:document.getElementById('rows').textContent,deferred:deferred.text,deferredState:deferred._pskHistoryState,refs:[notice.reactionRef,overflow.reactionRef]};
    fixtureSearch('lab','#lab','rerouted notice');
    locked.search = document.getElementById('search-results').textContent;
    // Unlock reopens the channel '#lab': the rerouted DM row in that buffer is NOT
    // opened under the display target's channel context.
    await unlockDevice();
    const afterChannel = {notice:notice.text,state:notice._pskHistoryState,receipts:(await receipts())-start};
    await installSlot('alice');
    const restored = await restoreAll();
    const opened = {notice:notice.text,overflow:overflow.text,deferred:deferred.text,refused:refused.text===refusedText,refusedState:refused._pskHistoryState,
      states:[notice._pskHistoryState,overflow._pskHistoryState,deferred._pskHistoryState],ref:!!notice.reactionRef,
      dom:document.getElementById('rows').textContent,receipts:(await receipts())-start,restored};
    window.__activeKey = null;
    return {admitted,before,locked,afterChannel,opened};
  })()`);
  assert.equal(r.admitted, 2, 'rerouted first displays are durably admitted once each');
  assert.equal(r.before.notice, 'rerouted notice pi');
  assert.equal(r.before.overflow, '[alice] overflow rho');
  assert.deepEqual(r.before.wires, [true, true, true], 'rerouted rows keep their wire');
  for (const text of [r.locked.notice, r.locked.overflow, r.locked.dom, r.locked.search, r.locked.deferred]) {
    assert.doesNotMatch(text, /rerouted notice pi|overflow rho|deferred overflow tau/, 'no rerouted plaintext after lock');
  }
  assert.match(r.locked.overflow, /^\[alice\] /, 'the overflow row keeps its client-owned sender label');
  assert.equal(r.locked.refusedSame, true, 'a refused rerouted row stays refused');
  assert.equal(r.locked.refusedState, 'old');
  assert.equal(r.locked.deferredState, 'locked');
  assert.deepEqual(r.locked.refs, [null, null]);
  assert.doesNotMatch(r.afterChannel.notice, /rerouted notice pi/, 'the display target is never the crypto context');
  assert.equal(r.afterChannel.receipts, 2);
  assert.equal(r.opened.notice, 'rerouted notice pi', 'an admitted rerouted row reopens with its proof');
  assert.equal(r.opened.overflow, '[alice] overflow rho');
  assert.equal(r.opened.deferred, '[alice] deferred overflow tau', 'a genuinely deferred rerouted row recovers');
  assert.deepEqual(r.opened.states, ['ready', 'ready', 'ready']);
  assert.equal(r.opened.ref, true);
  assert.equal(r.opened.refused, true, 'refusal unchanged across lock/unlock');
  assert.equal(r.opened.refusedState, 'old');
  assert.match(r.opened.dom, /rerouted notice pi/);
  assert.equal(r.opened.receipts, 3, 'only the deferred first display took a new receipt');
  assert.ok(r.opened.restored.includes('alice'), 'unlock restore reopens the recorded conversation');
});

test('round 2 P2: encrypted rows without known ciphertext are masked on lock (fail closed) and not reopened', async () => {
  await setup();
  const r = await run(`(async()=>{
    const key = bk('lab','#lab'), start = await receipts();
    const legacy = {id:5,ts:1,from:'alice',kind:'action',text:'legacy cached upsilon',encrypted:true,reactionRef:'ref'};
    const plain = {id:6,ts:2,from:'alice',kind:'privmsg',text:'plain phi stays'};
    const savedLegacy = {id:7,ts:3,from:'alice',kind:'privmsg',text:'saved legacy chi',encrypted:true};
    const status = {id:8,ts:4,from:'alice',kind:'notice',text:'status legacy psi',encrypted:true};
    getBuf('lab','#lab').push(legacy,plain); getBuf('lab','status').push(status);
    conversationHistory.set(key,{view:{bk:key},rows:[savedLegacy]});
    window.__activeKey = key; renderChat();
    lockDevice();
    fixtureSearch('lab','#lab','legacy');
    const locked = {texts:[legacy.text,savedLegacy.text,status.text,document.getElementById('rows').textContent,
      document.getElementById('search-results').textContent],kind:legacy.kind,ref:legacy.reactionRef,plain:plain.text};
    await unlockDevice(); await restoreAll();
    const after = [legacy.text,savedLegacy.text,status.text];
    window.__activeKey = null;
    return {locked,after,receipts:(await receipts())-start};
  })()`);
  for (const text of r.locked.texts) assert.doesNotMatch(text, /legacy cached upsilon|saved legacy chi|status legacy psi/);
  assert.equal(r.locked.kind, 'privmsg');
  assert.equal(r.locked.ref, null);
  assert.equal(r.locked.plain, 'plain phi stays', 'unencrypted rows are unaffected');
  for (const text of r.after) assert.doesNotMatch(text, /legacy cached upsilon|saved legacy chi|status legacy psi/, 'incomplete rows cannot reopen');
  assert.equal(r.receipts, 0);
});

test('round 2 fixture: a shared-key CryptoKey without its derived key ID mints no local proof; the integration fixture registers its synthetic keys', async () => {
  await setup();
  const r = await run(`(async()=>{
    const bare = await generateChannelKey();
    E2E.channelKeys['#bare'] = bare.key;                    // the old fixture shape: no _e2eRecordPskKey
    const bareWire = await channelEncrypt('#bare','bare fixture omega','bob',false,'lab');
    const registered = await generateChannelKey();
    const raw = base64ToBytes(registered.keyB64);
    try { await _e2eRecordPskKey(registered.key,raw); } finally { raw.fill(0); }
    E2E.channelKeys['#reg'] = registered.key;
    const regWire = await channelEncrypt('#reg','registered fixture omega','bob',false,'lab');
    const proof = e2ePskKnownProof(regWire);
    return {bareProof:e2ePskKnownProof(bareWire)===null,regProof:!!proof&&e2ePskProofValid(proof,regWire,'#reg','lab'),
      zeroed:raw.every(b=>b===0)};
  })()`);
  assert.equal(r.bareProof, true, 'production does not accept a missing key ID: no local proof is minted');
  assert.equal(r.regProof, true, 'a key registered with its real derived ID gets a valid local send proof');
  assert.equal(r.zeroed, true);
  const checks = await readFile(new URL('./e2e-chat-checks.mjs', import.meta.url), 'utf8');
  const site = checks.slice(checks.indexOf('const peerSharedKey='), checks.indexOf("const wrongKey='shared-key fixture with mismatched keys "));
  assert.equal([...site.matchAll(/const \{key,keyB64\}=await generateChannelKey\(\);const raw=base64ToBytes\(keyB64\);try\{await _e2eRecordPskKey\(key,raw\);\}finally\{raw\.fill\(0\);\}/g)].length, 2,
    'both mismatched synthetic keys are registered with their derived ID before installation');
  assert.doesNotMatch(site, /\(await generateChannelKey\(\)\)\.key/, 'no unregistered key is installed');
  assert.match(checks, /check\('shared-key history uses the recorded IRC recipient after our nick changes',\n\s+archivedShared\.irc_recipient===owner&&/, 'the recorded-recipient assertion is unchanged');
});


test('device lock repaints DM inbox previews without fetching logs', async () => {
  await setup();
  const r=await run(`(async()=>{
    window.__inboxActive=true; window.__inboxPeers=['alice','bob','empty']; window.__inboxFetches=0;
    try {
      getBuf('lab','alice').push({text:'disposable encrypted preview',encrypted:true});
      getBuf('lab','bob').push({text:'disposable ordinary preview'});
      renderMessagesView();
      const previews=()=>[...document.querySelectorAll('.msgs-preview')].map(el=>el.textContent);
      const before=previews();
      _msgsPreviewAsked.clear(); window.__inboxFetches=0;
      lockDevice();
      return {before,after:previews(),fetches:window.__inboxFetches};
    } finally {window.__inboxActive=false; window.__inboxPeers=[];}
  })()`);
  assert.equal(r.before[0], 'disposable encrypted preview');
  assert.match(r.after[0], /Encrypted message hidden on lock/);
  assert.equal(r.after[1], 'disposable ordinary preview');
  assert.equal(r.fetches, 0);
});


test('overlapping reopen requests share one admission for a disposable pending row', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), wire=await seal('disposable concurrent reopen');
    lockDevice();
    const row=mergeRow((await fetchLogs([logLine(wire)]))[0]);
    await installKey();
    const original=hashChatReactionReference;
    let release, atHash;
    const blocked=new Promise(resolve=>{release=resolve;}), ready=new Promise(resolve=>{atHash=resolve;});
    window.hashChatReactionReference=async value=>{atHash();await blocked;return original(value);};
    try {
      const a=redecryptChannelHistory('#LAB');
      await ready;
      const b=redecryptChannelHistory('#lab');
      release(); await Promise.all([a,b]);
      const first={text:row.text,state:row._pskHistoryState,proof:!!_pskMeta(row)?.proof};
      lockDevice(); await unlockDevice();
      return {first,reopened:row.text,count:(await receipts())-start};
    } finally {release();window.hashChatReactionReference=original;}
  })()`);
  assert.deepEqual(r.first,{text:'disposable concurrent reopen',state:'ready',proof:true});
  assert.equal(r.reopened,r.first.text);
  assert.equal(r.count,1);
});

test('an admitted overflow NOTICE keeps its original DM context through lock and reopen', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts();
    await installSlot('alice');
    const wire=await seal('disposable other-device notice','bob',0,{slot:'alice'});
    const merged=await _pskNetworkRow('alice',logLine(wire,'bob',{kind:'notice',irc_recipient:'alice'}),'lab',{displayTarget:'*overflow*',label:'[→ alice] '});
    _pskCheckPublication(merged,true);
    const echo=_pskCarry(merged,{...merged});
    getBuf('lab','*overflow*').push(echo);
    const before=echo.text, route=_pskContext(echo)?.target;
    lockDevice(); const locked=echo.text;
    await installKey(); await installSlot('alice'); await redecryptChannelHistory('alice');
    return {before,route,locked,after:echo.text,kind:echo.kind,count:(await receipts())-start};
  })()`);
  assert.equal(r.before,'[→ alice] disposable other-device notice');
  assert.equal(r.route,'alice');
  assert.doesNotMatch(r.locked,/disposable other-device notice/);
  assert.equal(r.after,r.before);
  assert.equal(r.kind,'notice');
  assert.equal(r.count,1);
});


test('a queued private message uses the same disposable ingress context for open and publication', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts();
    await installSlot('alice');
    const wire=await seal('disposable queued DM','alice',0,{slot:'bob'});
    const ingress=_e2eCapturePskIngress('lab','alice','alice',wire);
    const dr=await e2eDecryptIncoming('alice','alice',wire,{conn_id:'lab',recipient:ingress.recipient,pskIngress:ingress,pskAttempt:_e2eCapturePskAttempt(ingress)});
    return {recipient:ingress.nick,text:dr.plaintext,current:!!dr.pskCurrent?.(),proof:!!dr.pskProof,count:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{recipient:'bob',text:'disposable queued DM',current:true,proof:true,count:1});
});


test('a fresh attempt can open the original route after the queued key generation changes', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), wire=await seal('disposable queued generation');
    const origin=_e2eCapturePskIngress('lab','#lab','alice',wire);
    const attempt=_e2eCapturePskAttempt(origin);
    E2E._chanKeyGen['#lab']='disposable-next-generation';
    const open=a=>e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',pskIngress:origin,pskAttempt:a});
    const first=await open(attempt), before=(await receipts())-start;
    const recovered=await open(_e2eCapturePskAttempt(origin));
    return {blocked:first.pskStatus==='needs-key'&&!first.pskProof,before,ready:recovered.plaintext==='disposable queued generation',count:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{blocked:true,before:0,ready:true,count:1});
});

test('the last IndexedDB request rolls back a cancelled attempt before commit', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), wire=await seal('disposable cancelled receipt');
    const origin=_e2eCapturePskIngress('lab','#lab','alice',wire);
    const open=()=>e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',pskIngress:origin,pskAttempt:_e2eCapturePskAttempt(origin)});
    const add=IDBObjectStore.prototype.add;
    let reached=false;
    IDBObjectStore.prototype.add=function(value,key){
      const req=add.call(this,value,key);
      if(Array.isArray(key)&&key[0]===E2E_PSK_LIVE_PREFIX){
        reached=true; networks[0].network_name='disposable-change';
      }
      return req;
    };
    let blocked,before;
    try {const first=await open(); blocked=first.pskStatus==='needs-key'&&!first.pskProof; before=(await receipts())-start;}
    finally {IDBObjectStore.prototype.add=add;networks[0].network_name='lab';}
    const second=await open();
    return {reached,blocked,before,ready:second.plaintext==='disposable cancelled receipt',count:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{reached:true,blocked:true,before:0,ready:true,count:1});
});

test('committed first display only publishes in its original context, without a second receipt', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), wire=await seal('disposable committed route');
    const admit=_e2ePskAdmitLive;
    window._e2ePskAdmitLive=async(...args)=>{
      const result=await admit(...args);
      networks[0].network_name='disposable-new-name';
      return result;
    };
    let row;
    try {row=(await _decryptLogLines('#lab',[logLine(wire)],'lab'))[0];}
    finally {window._e2ePskAdmitLive=admit;}
    const staged={state:_pskMeta(row)?.state,unlisted:!e2ePskKnownProof(wire),masked:!row.text.includes('disposable committed route')};
    getBuf('lab','#lab').push(row);
    await redecryptChannelHistory('#lab');
    const withheld=_pskMeta(row)?.state==='committed'&&row._pskHistoryState!=='ready'&&!e2ePskKnownProof(wire);
    networks[0].network_name='lab';
    const ref=hashChatReactionReference;
    window.hashChatReactionReference=async value=>{row.id=42; row.ts=123; row.sendState='sent'; return ref(value);};
    try {await redecryptChannelHistory('#lab');} finally {window.hashChatReactionReference=ref;}
    return {staged,withheld,state:_pskMeta(row)?.state,listed:!!e2ePskKnownProof(wire),ready:row.text==='disposable committed route',
      metadata:[row.id,row.ts,row.sendState],count:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{staged:{state:'committed',unlisted:true,masked:true},withheld:true,state:'published',listed:true,ready:true,metadata:[42,123,'sent'],count:1});
});


test('prepend and sync reconcile the existing pending owner before durable admission', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), outcome=[];
    for(const [merge,id] of [[prependLogs,101],[appendSyncLines,102]]){
      const wire=await seal('disposable owner '+id);
      lockDevice();
      const raw=logLine(wire,'alice',{id:0});
      const row=mergeRow((await _decryptLogLines('#lab',[raw],'lab',{deferPsk:true}))[0]);
      await installKey();
      const before=await receipts();
      await merge('lab','#lab',[{...raw,id}]);
      await redecryptChannelHistory('#lab');
      outcome.push({published:row.text==='disposable owner '+id&&_pskMeta(row)?.state==='published',id:row.id,
        owns:getBuf('lab','#lab').filter(m=>m._pskHistoryWire===wire).length,receipts:(await receipts())-before});
    }
    return {outcome,total:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{outcome:[{published:true,id:101,owns:1,receipts:1},{published:true,id:102,owns:1,receipts:1}],total:2});
});

test('jump to present restores the original masked owner after a disposable receipt commits', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(),wire=await seal('disposable frozen tail');
    const ingress=_e2eCapturePskIngress('lab','#lab','alice',wire);
    const dr=await e2eDecryptIncoming('alice','#lab',wire,{conn_id:'lab',pskIngress:ingress,pskAttempt:_e2eCapturePskAttempt(ingress)});
    const row={id:103,ts:Math.floor(Date.now()/1000),from:'alice',kind:'privmsg',encrypted:true,text:dr.plaintext,
      ..._pskLiveRowFields(dr,wire,true,false,null)};
    _pskAdoptLive(row,dr,{cid:'lab',target:'#lab',ingress});
    const frozen=getBuf('lab','#lab'); frozen.push({id:1,text:'past window'});
    _enterHistoryView('lab','#lab');
    window.__useRealAdd=true;
    try{addMessage('lab','#lab',row);}finally{window.__useRealAdd=false;}
    const before={unchanged:frozen.length===1&&frozen[0].id===1,masked:!row.text.includes('disposable frozen tail'),
      committed:_pskMeta(row)?.state==='committed',unlisted:!e2ePskKnownProof(wire)};
    _exitHistoryView();
    await redecryptChannelHistory('#lab');
    await prependLogs('lab','#lab',[logLine(wire,'alice',{id:103})]);
    return {before,owner:frozen.length===1&&frozen[0]===row,published:_pskMeta(row)?.state==='published',
      origin:_pskContext(row)?.ingress===ingress,ready:row.text==='disposable frozen tail',total:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{before:{unchanged:true,masked:true,committed:true,unlisted:true},owner:true,published:true,origin:true,ready:true,total:1});
});


test('same-origin buffer reconciliation can retain an opaque committed receipt without publishing it', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(),wire=await seal('disposable receipt owner');
    const origin=_e2eCapturePskIngress('lab','#lab','alice',wire);
    const provisional=await _pskNetworkRow('#lab',logLine(wire,'alice',{id:104}),'lab',{ingress:origin});
    const kept=mergeRow((await _decryptLogLines('#lab',[logLine(wire,'alice',{id:0})],'lab',{deferPsk:true}))[0]);
    const owner=_pskReconcileOwner('lab','#lab',getBuf('lab','#lab'),provisional);
    const withheld=owner===kept&&_pskMeta(kept)?.state==='committed'&&_pskContext(kept)?.ingress===origin&&
      !kept.text.includes('disposable receipt owner')&&!e2ePskKnownProof(wire);
    await redecryptChannelHistory('#lab');
    return {withheld,id:kept.id,ready:kept.text==='disposable receipt owner'&&_pskMeta(kept)?.state==='published',total:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{withheld:true,id:104,ready:true,total:1});
});


test('historical window admission retains its original owner through either navigation transition', async () => {
  for (const transition of ['present','replace','stay']) {
    await setup();
    const r=await run(`(async()=>{
      const transition=${JSON.stringify(transition)};
      const start=await receipts(), wire=await seal('disposable history window');
      const line=logLine(wire,'alice',{id:311});
      _enterHistoryView('lab','#lab');
      const reference=hashChatReactionReference;
      let unblock,reached;
      const held=new Promise(resolve=>{unblock=resolve;}), committed=new Promise(resolve=>{reached=resolve;});
      window.hashChatReactionReference=async value=>{reached();await held;return reference(value);};
      const loading=prependLogs('lab','#lab',[line]);
      let row,origin,reserved,disposition,committedButHidden;
      try {
        await committed;
        row=getBuf('lab','#lab').find(m=>m.id===311);
        origin=_pskContext(row)?.ingress;
        reserved=_pskWindowOwners.get(row)?.working===true;
        if(transition==='present') _exitHistoryView();
        if(transition==='replace') _replaceHistoryWindow('lab','#lab',()=>true);
        disposition=transition==='stay'?getBuf('lab','#lab').includes(row):!getBuf('lab','#lab').includes(row);
        committedButHidden=!(row.text||'').includes('disposable history window')&&!e2ePskKnownProof(wire);
      } finally {window.hashChatReactionReference=reference;unblock();await loading;}
      const parked=transition==='stay'?!_pskWindowOwners.has(row):_pskWindowOwners.get(row)?.detached===true&&
        _pskMeta(row)?.state==='committed'&&!e2ePskKnownProof(wire)&&!row.text.includes('disposable history window');
      if(transition!=='stay') await prependLogs('lab','#lab',[line]);
      const visible=getBuf('lab','#lab').find(m=>m.id===311);
      return {reserved,disposition,committedButHidden,parked,owner:visible===row,origin:_pskContext(row)?.ingress===origin,
        published:_pskMeta(row)?.state==='published'&&row.text==='disposable history window',released:!_pskWindowOwners.has(row),
        receipts:(await receipts())-start};
    })()`);
    assert.deepEqual(r,{reserved:true,disposition:true,committedButHidden:true,parked:true,owner:true,origin:true,published:true,released:true,receipts:1},transition);
  }
});

test('a full history-owner budget withholds a real first open before the receipt boundary', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(), wire=await seal('disposable bounded history');
    _enterHistoryView('lab','#lab');
    const key=bk('lab','#lab');
    for(let i=0;i<PSK_WINDOW_OWNER_LIMIT;i++) _pskReserveWindowOwner(key,{}).working=true;
    await prependLogs('lab','#lab',[logLine(wire,'alice',{id:312})]);
    const row=getBuf('lab','#lab').find(m=>m.id===312);
    const held=_pskMeta(row)?.state==='pending'&&!e2ePskKnownProof(wire), before=(await receipts())-start;
    const capacity=_pskWindowOwners.size===PSK_WINDOW_OWNER_LIMIT;
    _pskForgetWindowOwners();
    await redecryptChannelHistory('#lab');
    return {held,before,capacity,published:_pskMeta(row)?.state==='published',total:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{held:true,before:0,capacity:true,published:true,total:1});
});


test('a completed historical refusal remains terminal after replacement and exact refetch', async () => {
  await setup();
  const r=await run(`(async()=>{
    const start=await receipts(),wire=await seal('disposable terminal history','alice',7200);
    const line=logLine(wire,'alice',{id:313});
    _enterHistoryView('lab','#lab');
    const open=channelDecryptEx;
    let unblock,reached;
    const held=new Promise(resolve=>{unblock=resolve;}), classified=new Promise(resolve=>{reached=resolve;});
    window.channelDecryptEx=async(...args)=>{const result=await open(...args);if(result?.old){reached();await held;}return result;};
    const loading=prependLogs('lab','#lab',[line]);
    let row;
    try{
      await classified; row=getBuf('lab','#lab').find(m=>m.id===313);
      _replaceHistoryWindow('lab','#lab',()=>true);
    }finally{window.channelDecryptEx=open;unblock();await loading;}
    const frozen=_pskWindowOwners.get(row)?.detached===true&&_pskMeta(row)?.state==='refused';
    await prependLogs('lab','#lab',[line]);
    return {frozen,exact:getBuf('lab','#lab').find(m=>m.id===313)===row,terminal:_pskMeta(row)?.state==='refused'&&row._pskHistoryState==='old',
      hidden:!row.text.includes('disposable terminal history')&&!e2ePskKnownProof(wire),receipts:(await receipts())-start};
  })()`);
  assert.deepEqual(r,{frozen:true,exact:true,terminal:true,hidden:true,receipts:0});
});

// FBL-6-2 / FBL-6-4: the history decoder's "not encrypted" pass catches its own errors, so a
// helper missing from this fixture would switch it off without a sign. It runs here: a clear
// line logged after a ciphertext row of the channel is marked, a row that claims a kind only
// CryptIRC's own lines have is shown as a notice, and the shared-key row is still admitted.
test('fixture: the history decoder marks clear text of the encrypted channel (the pass has all its helpers)', async () => {
  await setup();
  const r = await run(`(async()=>{
    const wire = await seal('disposable marked history','alice'), now = Math.floor(Date.now()/1000);
    const rows = await fetchLogs([{id:5001,ts:now-5,from:'alice',kind:'privmsg',text:wire},
      {id:5002,ts:now-2,from:'mallory',kind:'privmsg',text:'clear line'},{id:5003,ts:now-1,from:'mallory',kind:'system',text:'forged own line'}]);
    return {windows:[_plainMarkWindow('lab','#lab'),_plainMarkWindow('lab','status'),_plainMarkWindow('lab',OVERFLOW_Q)],
      rows:rows.map(row=>[row.kind,row.text,!!row.encrypted])};
  })()`);
  assert.deepEqual(r, {windows:[true,false,false], rows:[['privmsg','disposable marked history',true],
    ['privmsg','⚠️ [NOT ENCRYPTED] clear line',false],['notice','⚠️ [NOT ENCRYPTED] forged own line',false]]});
});
