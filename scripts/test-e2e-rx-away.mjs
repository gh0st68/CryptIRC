// Encrypted reactions made while every browser of the account was away (a phone in the
// background, closed tabs) show up when a browser comes back:
//   - the server keeps them as hidden rows of their conversation, in log order with the
//     messages (src/logs.rs; Rust tests there and in src/irc.rs), and hands them out with the
//     browser's own history load / catch-up (get_logs / sync with `sealed`);
//   - the browser opens the chat's messages exactly as production 7b60c0f does, and the reactions
//     after them in a pass of their own; a Signal reaction never skips a key, so it never moves the
//     ratchet past an earlier message's key (here with the REAL ratchet, against the old behaviour
//     of opening the reaction first), and a DIFFERENTIAL PROPERTY runs production's code beside
//     this build's on the same random inputs;
//   - what one browser read in a reaction is kept for the account's other browsers, sealed under
//     the account's end-to-end key: a browser that restored a newer session applies that without
//     the ciphertext; adds and removals end the same on every browser, in any delivery order;
//   - a shared-key channel's reactions catch up under the shared-key admission rules;
//   - Clear History removes what was kept for the chat; live reactions wait for a catch-up of
//     their chat and are opened after it.
// Offline: the shipped static/e2e.js, static/reactions.js and the parts of static/app.js they
// use run in node vm contexts, one per browser, with real WebCrypto keys, key exchanges and
// ratchets, an in-memory IndexedDB and a stand-in for the account server. No servers, browser,
// network or user data.
// Usage: node scripts/test-e2e-rx-away.mjs [path/to/e2e.js] [path/to/reactions.js] [path/to/app.js]
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const REACTIONS = readFileSync(process.argv[3] || new URL('../static/reactions.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[4] || new URL('../static/app.js', import.meta.url), 'utf8');
const MLKEM = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const tick = () => new Promise(resolve => setImmediate(resolve));
async function settle(n = 30) { for (let i = 0; i < n; i++) await tick(); }
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const now = () => Math.floor(Date.now() / 1000);
// Page timers run at once (a 3 s wait for a key lookup ends in 20 ms).
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };

// ── An in-memory IndexedDB object store ──────────────────────────────────────────────────
function fakeIdb(data = new Map()) {
  const id = k => JSON.stringify(k);
  const op = (mode, fn) => new Promise((resolve, reject) => {
    let pending = 0, first = null, settled = false;
    const finish = () => { if (!pending && !settled) { settled = true; resolve(first ? first.result : undefined); } };
    const request = compute => {
      const req = { result: undefined, onsuccess: null };
      pending++;
      setImmediate(() => {
        try { req.result = compute(); req.onsuccess?.(); } catch (e) { settled = true; reject(e); return; }
        pending--;
        setImmediate(finish);
      });
      return req;
    };
    const store = {
      get: k => request(() => data.has(id(k)) ? structuredClone(data.get(id(k))[1]) : undefined),
      put: (v, k) => request(() => { data.set(id(k), [k, structuredClone(v)]); return k; }),
      delete: k => request(() => { data.delete(id(k)); }),
      getAll: () => request(() => []),
    };
    first = fn(store);
    if (!first) setImmediate(finish);
  });
  return { op, data };
}

// ── One person's page (as in scripts/test-e2e-fbl-C.mjs) ─────────────────────────────────
async function party(me, { mlkem = true, engine = ENGINE, sibling = null } = {}) {
  const notices = [], frames = [], shown = [], slots = new Map(), ls = new Map(), idb = fakeIdb();
  const localStorage = { getItem: k => ls.has(k) ? ls.get(k) : null, setItem: (k, v) => ls.set(k, String(v)), removeItem: k => ls.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console: { log() {}, warn() {}, error() {} }, structuredClone, performance,
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me, __realSetTimeout: setTimeout,
    networks: [{ config: { id: NET }, connected: true }], buffers: {}, active: null,
    wsend: frame => { frames.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => notices.push({ cid, target, text, extras }),
    addMessage: (cid, peer, row) => shown.push({ cid, peer, ...row }),
    _isServiceNick: () => false, _dmTarget: n => n, showToast: () => {},
    isIgnored: () => false, _e2eRealTarget: n => n, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    document: { getElementById: () => null, querySelectorAll: () => [] },
    IDBKeyRange: { bound: (lower, upper) => ({ lower, upper }) },
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  if (mlkem) run(MLKEM);
  run(engine);
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  context.__keys = sibling ? sibling.context.__keys : { dhKeyPair: dh, signKeyPair: sign };
  // Another browser of the same account: the same identity and end-to-end (master) key.
  context.__master = sibling ? sibling.context.__master : await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  context.__idb = idb.op; context.__slots = slots; context.__frames = frames;
  // The account's records on the server that every browser of it shares (the chats' records of
  // encrypted reactions, reactions.js design 1).
  context.__acct = sibling ? sibling.context.__acct : { records: new Map(), refuse: false, clears: new Map() };
  context.__sha = text => createHash('sha256').update(text).digest('hex');
  run(`E2E.identityKeys = __keys; E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true;
    E2E._bootPhase = 'ready'; E2E._krReceived = true; E2E._dmPolicyPending = null;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };
    _e2eIdbOp = (mode, fn) => __idb(mode, fn);`);
  context.__ev = { enabled: true, asked: true, explicit: [], plain: [] };
  run('e2eOnDmPolicy(__ev)');
  // The account server: session slots in memory. (The real lookup and sender are kept as
  // __realLoad / __realWs for the tests that run them, see serveLookups.)
  run(`var __realLoad = loadSessionBlobFromCache, __realWs = _e2eWs;
    saveSession = async (nick, session) => {
      const previous = E2E.dmSessions[nick];
      session.epoch = Math.max(session.epoch || 0, previous?.epoch || 0, E2E._sessionEpoch[nick] || 0) + 1;
      const { skipped, skippedMeta, recent, _storeRevision, ...persist } = session;
      const blob = await aesEncryptBlob(new TextEncoder().encode(JSON.stringify(persist)), _e2eCtxSession(nick));
      session._storeRevision = await _e2eSha256Hex(blob);
      __slots.set(nick, blob);
      E2E.dmSessions[nick] = session;
      _e2eRememberSessionEpoch(nick, session.epoch);
    };
    _e2eWriteDeviceSession = async () => {};
    _e2eSyncFromDevice = async () => {};
    _e2eFetchSession = async nick => __slots.get(nick) || null;
    loadSessionBlobFromCache = async partner => __slots.get(partner) || E2E._sessionCache[partner] || null;
    _e2eRequestSession = async partner => partner.startsWith('__rx_') ? { blob: __acct.records.get(partner) || '', rx_clear: __acct.clears.get(partner) || 0 }
      : ({ blob: partner === '__state__' ? 'state' : (__slots.get(partner) || ''), floor_blob: '' });
    _e2eDecodeState = async () => E2E.state;
    _e2eRefreshAccountState = async () => true;
    _e2eWatchMissingOffer = () => {};
    _e2eDeleteSlot = async msg => { __slots.delete(msg.partner); return true; };
    _e2eWs = async msg => { __frames.push(msg);
      if (msg.type === 'e2e_store_session' && msg.partner.startsWith('__rx_')) {
        // (Compare and swap, as the server does it; no answer while it is made to refuse.)
        if (__acct.refuse) return true;
        // (And, as the server: refused when built from before the record's last clear mark.)
        const cur = __acct.records.get(msg.partner) || '', mark = __acct.clears.get(msg.partner) || 0;
        const ok = msg.expect === (cur ? __sha(cur) : '') && (msg.rx_clear || 0) >= mark;
        if (ok) __acct.records.set(msg.partner, msg.blob);
        if (msg.req) setTimeout(() => _e2eResolveWaiter({ type: 'e2e_session_committed', partner: msg.partner, req: msg.req, ok, conflict: ok ? null : cur, ...(ok ? {} : { rx_clear: mark }) }), 0);
        return true;
      }
      if (msg.type === 'e2e_delete_session' && msg.partner.startsWith('__rx_')) { __acct.records.delete(msg.partner); return true; }
      if (msg.type === 'e2e_store_session') __slots.set(msg.partner, msg.blob);
      if (msg.type === 'e2e_delete_session') __slots.delete(msg.partner); return true; };
    e2eSaveState = async () => true;
    updateE2EIndicator = () => {};
    _wsReady = () => true;`);
  const pub = async k => b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', k)));
  const self = { me, run, context, notices, frames, slots, ls, idb, shown, dhPub: await pub(dh.publicKey), signPub: await pub(sign.publicKey) };
  self.publish = async () => {
    frames.length = 0;
    await run('e2ePublishBundle()');
    const published = frames.find(f => f.type === 'e2e_publish_bundle')?.bundle;
    assert.ok(published, 'a bundle was published');
    run(`E2E._spkBlob = __slots.get('__spk__')`);
    self.published = published;
    self.otpks = [...(published.one_time_prekeys || [])];
    return published;
  };
  self.bundle = ({ pq = true, otpk = true } = {}) => {
    const p = self.published;
    const out = { identity_dh_key: p.identity_dh_key, identity_sign_key: p.identity_sign_key, signed_prekey: p.signed_prekey };
    if (otpk && self.otpks.length) out.one_time_prekey = self.otpks.shift();
    if (pq && p.pq_prekey) out.pq_prekey = p.pq_prekey;
    return structuredClone(out);
  };
  self.session = nick => run(`E2E.dmSessions[${K(key(nick))}]`);
  self.said = re => notices.some(n => re.test(n.text));
  self.showed = text => shown.some(row => row.text === text && row.encrypted === true);
  // A browser that has never recorded that the account has a post-quantum key (the base's
  // state for every browser that did not yet look the key up for an incoming setup).
  self.forgetOwnPq = () => { ls.delete('cryptirc_e2e_ownpq_' + me); run('E2E._ownPq = null'); };
  return self;
}
let reqSeq = 0;
async function keyAnswer(who, nick, bundle, { restart = false, readsF1 = false, done = null } = {}) {
  const k = key(nick), req = 'req' + (++reqSeq);
  who.context.__pend = { t: Date.now(), sentAt: Date.now(), target: nick, nick, cid: NET, restart, req, settingsChecked: true,
    restartFrom: who.run(`_e2eRestartFrom(E2E.dmSessions[${K(k)}])`), ...(done ? { done } : {}) };
  who.run(`(E2E._pendingOn ||= Object.create(null))[${K(k)}] = __pend`);
  who.context.__ev = { type: 'e2e_bundle', conn_id: NET, req, username: nick, bundle, bridge: true, reads_f1: readsF1 };
  await who.run('e2eHandleEvent(__ev)');
  await settle();
  return who.session(nick);
}
const offerOf = (who, nick) => structuredClone(who.session(nick).x3dhPending);
const offerWire = header => '[e2ex3dh]' + btoa(JSON.stringify(header));
async function send(who, nick, text, piece = null) {
  who.context.__t = text; who.context.__p = piece;
  const env = await who.run(`_e2eEncryptAndCommit(${K(key(nick))}, __t, false, null, __p)`);
  return { env, wire: '[e2edm2]' + btoa(JSON.stringify(env)) };
}
let logId = 1000;
async function receive(who, from, wire, opts = {}) {
  who.context.__w = wire;
  who.context.__o = { conn_id: NET, live: true, prefix: `${from}!~u@host.example`, row: { id: ++logId, ts: now() }, ...opts };
  const r = await who.run(`e2eDecryptIncoming(${K(from)}, ${K(from)}, __w, __o)`);
  await settle();
  return r;
}
async function pair(optsA = {}, optsB = {}) {
  const alice = await party('alice', optsA), bob = await party('bob', optsB);
  await alice.publish(); await bob.publish();
  return { alice, bob };
}
async function established() {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));
  const first = await send(alice, 'bob', 'hello bob');
  assert.equal((await receive(bob, 'alice', first.wire)).plaintext, 'hello bob');
  const reply = await send(bob, 'alice', 'hello alice');
  assert.equal((await receive(alice, 'bob', reply.wire)).plaintext, 'hello alice');
  return { alice, bob, first };
}

// ── The reaction side of a page: static/reactions.js and the app.js parts it uses ──────────
function appFunctions(p, names, app = APP) {
  for (const name of names) {
    const at = app.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.ok(at >= 0, `app.js has ${name}`);
    p.run(app.slice(at, app.indexOf('\n}', at) + 2));
  }
}
const SEALED = 'sealed-reaction', RESULT = 'sealed-result';
function withReactions(p, { reactions = REACTIONS, app = APP } = {}) {
  p.buffers = {};
  p.sent = [];
  Object.assign(p.context, {
    buffers: p.buffers, _wsAuthed: true, ws: { readyState: 1 }, queryBufs: {}, _pendingSyncs: new Set(), _pendingLogs: new Map(),
    _chanKeyFold: () => s => String(s || '').toLowerCase(), _dmTarget: t => t, _e2eRealTarget: t => t,
    bk: (c, t) => `${c}/${String(t).toLowerCase()}`, isIgnored: () => false, _wsReady: () => true,
    wsend: frame => { p.sent.push(structuredClone(frame));
      // (as app.js wsend: a history request is marked as asked until its answer comes)
      if (frame.type === 'sync') p.context._pendingSyncs.add(frame.conn_id + '/' + frame.target);
      if (frame.type === 'get_logs') p.context._pendingLogs.set(frame.conn_id + '/' + frame.target, Date.now());
      return true; },
    addEventListener() {}, matchMedia: () => ({ matches: false }), renderChat() {}, isActive: () => false,
  });
  p.context.document = { addEventListener() {}, getElementById: () => null, querySelectorAll: () => [], querySelector: () => null, activeElement: null, body: null };
  Object.assign(p.context.networks[0], { reactions: true, network_name: 'ExampleNet', nick: p.me,
    config: { id: NET, server: 'irc.example.net', port: 6697, label: 'Home', nick: p.me } });
  p.run('function getBuf(c, t) { const k = bk(c, t); return buffers[k] ||= []; }');
  appFunctions(p, ['_e2eEnqueue', 'restoreSignalReactionReference'], app);
  p.run('const _e2eQueues = new Map();');
  p.run(reactions);
  // The chat model: a Signal row is opened by the history pass (app.js applyHeldDmHistory /
  // isUnreadSignalHistory, reduced to this buffer).
  p.run(`isUnreadSignalHistory = (cid, t, from, wire) => getBuf(cid, t).some(m => m._dmHistoryWire === wire && m._dmHistoryState !== 'ready');
    applyHeldDmHistory = (cid, t, from, wire, plaintext) => {
      const row = getBuf(cid, t).find(m => m._dmHistoryWire === wire && m._dmHistoryState !== 'ready');
      if (!row) return false;
      row.text = plaintext; row._dmHistoryState = 'ready';
      void restoreSignalReactionReference(cid, row).then(() => refreshReactionRows(cid, t, row.reactionRef));
      return true;
    };`);
  p.drain = async () => { for (let i = 0; i < 40; i++) { await settle(5); await p.run('Promise.all([..._e2eQueues.values()].map(q => q.catch(() => {})))'); await wait(2); } };
  // Reactions shown on the message `ref` of chat `target` ([[emoji, [who…]]]), as the chat
  // draws them (reactions.js messageReactionFor: this page's state, else the account's store).
  p.shown = (target, ref) => JSON.parse(p.run(`(()=>{
    const m = getBuf(${K(NET)}, ${K(target)}).find(m => m.reactionRef === ${K(ref)} && m._dmHistoryState === 'ready' || m._pskHistoryState === 'ready' && m.reactionRef === ${K(ref)});
    if (!m) return '[]';
    const s = chatReactions.get(reactionKey(${K(NET)}, ${K(target)}, ${K(ref)}, true));
    const saved = storedReaction(${K(NET)}, ${K(target)}, m.id, true);
    const entries = s?.entries || (saved?.reference === ${K(ref)} ? reactionEntryMap(saved.entries) : new Map());
    return JSON.stringify([...entries].map(([e, n]) => [e, [...n].map(([actor, name]) => actor === '' ? '' : name)])); })()`));
  // This page's own state for it (what the chat and its menus read first), or null.
  p.state = (target, ref) => JSON.parse(p.run(`(()=>{ const s = chatReactions.get(reactionKey(${K(NET)}, ${K(target)}, ${K(ref)}, true));
    return JSON.stringify(s ? [...s.entries].map(([e, n]) => [e, [...n.keys()]]) : null); })()`));
  p.stored = () => p.run(`(async () => { const c = loadReactionHistory(true); await c.ready; return JSON.stringify([...c.records]); })()`).then(JSON.parse);
  // The chat's shared record as the account's server holds it (opened with this page's key).
  p.record = async (target = 'alice') => JSON.parse(await p.run(`(async () => { const name = await sealedRecordName(${K(NET)}, ${K(target)});
    const blob = __acct.records.get(name); return JSON.stringify(blob ? await sealedOpenRecord(name, blob) : null); })()`));
  p.results = async (target = 'alice') => (await p.record(target))?.d || [];
  // The server's Clear History of `target` at log position `mark` (src/main.rs: the record
  // removed, its clear mark kept).
  p.serverClear = async (target, mark) => { const name = await p.run(`sealedRecordName(${K(NET)}, ${K(target)})`);
    p.context.__acct.records.delete(name); p.context.__acct.clears.set(name, Math.max(mark, p.context.__acct.clears.get(name) || 0)); return name; };
  // A history answer for `target`: its hidden rows registered, then (once "in the page") counted.
  p.answer = (target, rows, covered = 999999, after = null) => p.run(`(() => { const c = registerSealedRows(${K(NET)}, ${K(target)}, ${K(rows)}, ${covered}, false, ${K(after)});
    sealedHistoryStart(${K(NET)}, ${K(target)}); sealedHistoryDone(${K(NET)}, ${K(target)}, c); })()`);
  // The page has loaded the chat's history on its current connection (as every open chat has):
  // live reactions then open at once, after the lines before them (reactions.js invariant 1).
  p.loaded = (target = 'alice') => p.run(`typeof sealedLive === 'undefined' || (sealedLive.set(reactionLogKey(${K(NET)}, ${K(target)}), ws),
    typeof sealedInstalled === 'undefined' || sealedInstalled.set(reactionLogKey(${K(NET)}, ${K(target)}), Math.max(1, sealedInstalled.get(reactionLogKey(${K(NET)}, ${K(target)})) || 0)))`);
  for (const t of ['alice', '#ops', 'carol']) p.loaded(t);
  return p;
}
// A Signal message row as a page shows it before it is opened (from the log).
const signalRow = (line) => ({ id: line.id, ts: line.ts, from: line.from, kind: 'privmsg', encrypted: true, text: '🔒',
  _dmHistoryWire: line.text, _dmHistoryState: 'unavailable' });
// (Its operation number: odd adds, even removes, reactions.js invariant 3.)
const reaction = (ref, emoji, remove = 0, s = remove ? 2 : 1, a = '') => K({ v: 1, ref, emoji, remove, ...(s ? { s } : {}), ...(a ? { a } : {}) });
async function sealReaction(who, peer, ref, emoji, remove = 0) {
  who.context.__r = reaction(ref, emoji, remove);
  return who.run(`e2eEncryptReaction(${K(peer)}, __r, ${K(NET)}, 'dm')`);
}
const refOf = (p, wire) => p.run(`hashChatReactionReference(${K(wire)})`);
let rowId = 5000;
const logLine = (from, text, kind = 'privmsg', ts = now()) => ({ id: ++rowId, ts, from, text, kind });

// ═══ One ordered receive stream (the review's HIGH finding), with the real ratchet ═══════════
// alice writes 130 messages while bob's browsers are all away, reacts to the 5th, and writes 5
// more. bob comes back: the catch-up holds all of it, the reaction as a hidden row in its place.
async function longStretch({ reactionTs = null } = {}) {
  const { alice, bob } = await established();
  withReactions(bob);
  const messages = [];
  for (let i = 1; i <= 130; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, messages[4].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  for (let i = 131; i <= 135; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const base = now() - 3000;
  const lines = messages.map((m, i) => logLine('alice', m.wire, 'privmsg', base + i + (i >= 130 ? 1 : 0)));
  const hidden = logLine('alice', wire, SEALED, reactionTs ?? base + 130);
  hidden.id = lines[129].id + 0.5;   // logged right after message 130 (ids in log order)
  // Integer ids: renumber everything in log order.
  const all = [...lines.slice(0, 130), hidden, ...lines.slice(130)];
  all.forEach((line, i) => { line.id = 9000 + i; });
  return { alice, bob, messages, ref, wire, lines, hidden, all };
}

async function addThenRemove() {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'pizza tonight?');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'pizza tonight?');
  const ref = await refOf(bob, m.wire);
  const message = logLine('alice', m.wire);
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(message), text: 'pizza tonight?', _dmHistoryState: 'ready', reactionRef: ref }];
  // A phone of the same account whose session is the one before the reactions (a copy of the
  // desktop's synced session: no skipped or recent keys).
  const before = structuredClone(bob.session('alice'));
  const add = await sealReaction(alice, 'bob', ref, 1);
  const remove = await sealReaction(alice, 'bob', ref, 1, 1);
  const rAdd = logLine('alice', add, SEALED), rRemove = logLine('alice', remove, SEALED);
  return { alice, bob, m, ref, message, add, remove, rAdd, rRemove, before };
}
const body = wire => Buffer.from(wire).toString('base64url');
const live = (row, extra = {}) => ({ conn_id: NET, target: 'alice', from: 'alice', prefix: 'alice!~u@host.example', body: body(row.text),
  own: false, msg_id: row.id, ts: row.ts, ...extra });
async function device(of, session, { buffer = null } = {}) {
  const p = withReactions(await party('bob', { sibling: of }));
  p.context.__copy = JSON.parse(of.run('JSON.stringify({ trust: E2E.trustStore, state: E2E.state })'));
  p.run(`Object.assign(E2E.trustStore, __copy.trust); E2E.state = __copy.state;`);
  if (session) {
    const { skipped, skippedMeta, recent, _storeRevision, ...synced } = structuredClone(session);
    p.context.__s = { ...synced, skipped: {}, skippedMeta: {} };
    p.run(`E2E.dmSessions[${K(key('alice'))}] = __s`);
  }
  if (buffer) p.buffers[`${NET}/alice`] = structuredClone(buffer);
  return p;
}

const SLOT = `@${NET}:#ops`;
async function sharedKey(...pages) {
  const raw = b64(rand(32));
  for (const p of pages) {
    p.context.__k = raw;
    await p.run(`(async () => { const raw = base64ToBytes(__k); const k = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
      await _e2eRecordPskKey(k, raw); E2E.channelKeys[${K(SLOT)}] = k; E2E._chanKeyGen[${K(SLOT)}] = 1; })()`);
    // The shared-key replay receipts (their real code needs a fuller IndexedDB): admitted once.
    p.run(`var __seenPsk = new Set(); _e2ePskAdmitLive = async id => __seenPsk.has(id) ? 'duplicate' : (__seenPsk.add(id), 'accepted');`);
  }
}
const sealShared = (p, text, reactionFlag = false) => { p.context.__t = text; return p.run(`channelEncrypt(${K(SLOT)}, __t, 'alice', ${reactionFlag}, ${K(NET)})`); };


// TESTS
// A shared-key channel #ops with one message of alice's, shown on each page.
async function pskChat(alice, pages, text = 'the plan') {
  const message = logLine('alice', await sealShared(alice, text));
  const ref = await refOf(pages[0], message.text);
  const row = { id: message.id, ts: message.ts, from: 'alice', kind: 'privmsg', encrypted: true, text,
    _pskHistoryWire: message.text, _pskHistoryState: 'ready', reactionRef: ref };
  for (const p of pages) p.buffers[`${NET}/#ops`] = [structuredClone(row)];
  return { message, ref, row };
}
async function shareKeyOf(from, ...pages) {
  for (const p of pages) {
    p.context.__k2 = await from.run(`(async () => bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(SLOT)}]))))()`);
    await p.run(`(async () => { const raw = base64ToBytes(__k2); const k = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
      await _e2eRecordPskKey(k, raw); E2E.channelKeys[${K(SLOT)}] = k; E2E._chanKeyGen[${K(SLOT)}] = (E2E._chanKeyGen[${K(SLOT)}] || 0) + 1; })()`);
  }
}

// ═══ One ordered receive stream, with the real ratchet ═════════════════════════════════════
test('a reaction made while away shows on return, opened in its place among the missed messages', async () => {
  const { bob, ref, lines, hidden } = await longStretch();
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, 999999); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines;
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
  bob.run(`sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  const rows = bob.buffers[`${NET}/alice`];
  assert.deepEqual(rows.slice(75).map(r => r.text), lines.slice(75).map((_, i) => `message ${i + 76}`));
  assert.deepEqual(await bob.results(), [hidden.id], 'in the chat’s shared record');
  for (const page of [lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__older = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
    await bob.drain();
  }
  assert.deepEqual(rows.map(r => r._dmHistoryState), lines.map(() => 'ready'), 'every missed message is readable');
  assert.deepEqual(bob.shown('alice', ref), [['👍', ['alice']]], 'shown on its message once that is there');
});

test('the pass follows the log (the order the server received them), not the IRC times the lines carry', async () => {
  const { bob, ref, lines, hidden } = await longStretch({ reactionTs: now() - 100000 });
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.answer('alice', [hidden]);
  bob.context.__lines = lines;
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
  await bob.drain();
  for (const page of [lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__older = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
    await bob.drain();
  }
  assert.ok(bob.buffers[`${NET}/alice`].every(r => r._dmHistoryState === 'ready'));
  assert.deepEqual(bob.shown('alice', ref), [['👍', ['alice']]]);
});

test('control: opening the reaction ahead of the messages (the reverted behaviour) makes earlier messages unreadable', async () => {
  const { alice, bob, lines, wire } = await longStretch();
  bob.context.__w = wire;
  await bob.run(`(async () => { try { await _withRatchetLock(${K(key('alice'))}, () => _ratchetDecryptInner(${K(key('alice'))}, _e2eReactionEnvelope(__w, E2E_REACTION_DM_PREFIX), { reaction: true })); } catch (_) {} })()`);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  for (const page of [lines.slice(75), lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__older = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
    await bob.drain();
  }
  assert.ok(bob.buffers[`${NET}/alice`].some(r => r._dmHistoryState !== 'ready'), 'some message is lost that way');
});

// ═══ One shared record: every browser of the account ends the same ═══════════════════════════
test('a removal after an add ends removed on every browser of the account, from the chat’s shared record (no ciphertext needed)', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [['👍', ['alice']]]);
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rRemove))));
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'taken back');
  assert.deepEqual(await desk.results(), [s.rAdd.id, s.rRemove.id]);
  // The phone restored the desktop's NEWER session: it cannot open either, and needs not.
  const after = desk.session('alice');
  const phone = await device(desk, after, { buffer: desk.buffers[`${NET}/alice`] });
  const nr = phone.session('alice').Nr;
  phone.answer('alice', [s.rAdd, s.rRemove]);
  await phone.drain();
  assert.deepEqual(phone.shown('alice', s.ref), []);
  assert.equal(phone.session('alice').Nr, nr, 'no ratchet step');
  assert.equal(phone.notices.length, 0, 'nothing reported: the record holds them');
  // A tablet whose history has neither row: the record alone.
  const tablet = await device(desk, after, { buffer: desk.buffers[`${NET}/alice`] });
  tablet.answer('alice', []);
  await tablet.drain();
  assert.deepEqual(tablet.shown('alice', s.ref), []);
  const stored = Object.fromEntries(await tablet.stored());
  const record = Object.entries(stored).find(([k]) => k.endsWith(`,${s.message.id}]`))?.[1];
  assert.equal(record?.rowOrder?.['👍']?.alice ?? Object.values(record?.rowOrder?.['👍'] || {})[0], 2 ** 40 + 2, 'the removal is what is kept, by its operation number');
});

test('codex-rx3 #4: a browser that never saw a removal does not show the old add again (the shared record carries the removal)', async () => {
  const alice = withReactions(await party('alice')), desk = withReactions(await party('bob'));
  await sharedKey(alice, desk);
  const laptop = withReactions(await party('bob', { sibling: desk }));
  await shareKeyOf(desk, laptop);
  const { ref } = await pskChat(alice, [desk, laptop]);
  const add = logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED);
  const removal = logLine('alice', await sealShared(alice, reaction(ref, 4, 1, 2), true), SEALED);
  desk.answer('#ops', [add, removal]);
  await desk.drain();
  assert.deepEqual(desk.shown('#ops', ref), []);
  // The laptop gets only the old add (the server keeps back the removal, or the removal's row is
  // past what it fetched): the record says removed.
  laptop.answer('#ops', [add]);
  await laptop.drain();
  assert.deepEqual(laptop.shown('#ops', ref), [], 'not shown again');
});

test('a reaction in a shared-key channel made while away catches up from history (numbered, within 30 days); live keeps its hour; unnumbered only live', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const behind = withReactions(await party('alice')), ancient = withReactions(await party('alice'));
  await shareKeyOf(alice, behind, ancient);
  behind.run(`Date.now = (n => () => n() - 2 * 3600 * 1000)(Date.now)`);
  ancient.run(`Date.now = (n => () => n() - 31 * 86400 * 1000)(Date.now)`);
  const old = logLine('alice', await sealShared(behind, reaction(ref, 4, 0, 1), true), SEALED);
  bob.answer('#ops', [old]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'two hours old, from history: taken');
  const tooOld = logLine('alice', await sealShared(ancient, reaction(ref, 0, 0, 1), true), SEALED);
  const unnumbered = logLine('alice', await sealShared(alice, reaction(ref, 1, 0, 0), true), SEALED);
  bob.answer('#ops', [tooOld, unnumbered]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'older than 30 days, or unnumbered from history: not taken');
  // Live (logged, arriving on this connection): an unnumbered one is taken under the live hour…
  const liveOne = logLine('alice', await sealShared(alice, reaction(ref, 1, 0, 0), true), SEALED);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(liveOne), target: '#ops' })));
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']], ['👍', ['alice']]]);
  // …a two-hours-old unnumbered one is not (a numbered one is: the history rule, codex-rx4 #8).
  const stale = logLine('alice', await sealShared(behind, reaction(ref, 7, 0, 0), true), SEALED);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(stale), target: '#ops' })));
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']], ['👍', ['alice']]]);
});

test('codex-rx3 #5: unnumbered changes keep one order (their row) for raw and shared copies; a stale browser numbers above what the record knows', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  // Unnumbered (an older CryptIRC's) Signal reactions: add (row 1), remove (row 2).
  const ws1 = await (async () => { s.alice.context.__r = reaction(s.ref, 2, 0, 0); return s.alice.run(`e2eEncryptReaction('bob', __r, ${K(NET)}, 'dm')`); })();
  const ws2 = await (async () => { s.alice.context.__r = reaction(s.ref, 2, 1, 0); return s.alice.run(`e2eEncryptReaction('bob', __r, ${K(NET)}, 'dm')`); })();
  const r1 = logLine('alice', ws1, SEALED), r2 = logLine('alice', ws2, SEALED);
  desk.answer('alice', [r1, r2]);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'added, then taken back');
  // Another browser applies the record first, then the raw add (its session can still open it):
  const phone = await device(desk, s.before, { buffer: desk.buffers[`${NET}/alice`] });
  phone.answer('alice', []);
  await phone.drain();
  phone.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(r1, { msg_id: 0, ts: 0 }))));
  await phone.drain();
  assert.deepEqual(phone.shown('alice', s.ref), [], 'the add stays behind the removal');
  // Our own numbering: the record says we added 🎉 twice and removed it (op 3 add) on another
  // browser; this one knows nothing: it numbers above the record.
  await desk.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${2 ** 40 + 3}, remove: false, nick: 'bob', own: true }])`);
  const fresh = await device(desk, s.before, { buffer: desk.buffers[`${NET}/alice`] });
  await fresh.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  assert.equal(fresh.run(`sealedNextSeq(${K(NET)}, 'alice', ${s.message.id}, ${K(s.ref)}, '🎉', true)`), 4, 'a removal after op 3');
});

test('codex-rx4 #7: a channel member cannot change another person’s chip (reactions are kept under the nick the key authenticates; no claimable author id)', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const id = 'AbCdEfGhIjKlMnOp';
  const add = logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1, id), true), SEALED);
  bob.answer('#ops', [add]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
  // mallory (another key holder) seals a removal under their own nick, naming alice's id inside.
  alice.context.__t = reaction(ref, 4, 1, 2, id);
  const removal = logLine('mallory', await alice.run(`channelEncrypt(${K(SLOT)}, __t, 'mallory', true, ${K(NET)})`), SEALED);
  bob.answer('#ops', [removal]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'alice’s chip stays');
  assert.ok(!REACTIONS.includes('sealedAuthorId'), 'no author id derived from the account key (it changed with the recovery code)');
});

test('codex-rx4 #1: locking clears every cached account record and derived value; a read that began before the lock fills nothing', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  assert.ok(desk.run('sealedRecords.size') > 0);
  // A read is under way when the lock comes.
  const name = await desk.run(`sealedRecordName(${K(NET)}, 'alice')`);
  desk.run(`globalThis.__pending = sealedRecordLoad(${K(NET)}, 'alice', true)`);
  desk.run('_e2eWipeMemory()');
  await desk.run('globalThis.__pending');
  await desk.drain();
  assert.equal(desk.run('sealedRecords.size'), 0, 'nothing of the records stays in memory');
  assert.equal(desk.run('reactionHistory.has(true)'), false);
  assert.ok(name.startsWith('__rx_'));
});

test('codex-rx4 #2: the size of a chat’s shared record says nothing about the emoji in it', async () => {
  const lens = [];
  for (const emoji of ['👍', '❤️', '\u{1F468}‍\u{1F469}‍\u{1F467}‍\u{1F466}']) {
    const s = await addThenRemove();
    await s.bob.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: ${K(emoji)}, actor: 'alice', order: ${2 ** 40 + 1}, remove: false, nick: 'alice' }], [12345])`);
    const name = await s.bob.run(`sealedRecordName(${K(NET)}, 'alice')`);
    lens.push(s.bob.context.__acct.records.get(name).length);
  }
  assert.equal(new Set(lens).size, 1, `one size: ${lens}`);
  // And a full record stays within its byte budget (by bytes, not by a count of entries).
  const s = await addThenRemove();
  const many = Array.from({ length: 900 }, (_, i) => ({ ref: (i.toString(16).padStart(4, '0')).repeat(8), emoji: '\u{1F468}‍\u{1F469}‍\u{1F467}‍\u{1F466}', actor: 'someone-with-a-long-nick-' + i, order: 2 ** 40 + 1, remove: false, nick: 'someone-with-a-long-nick-' + i }));
  s.bob.context.__many = many;
  assert.equal(await s.bob.run(`sealedRecordPut(${K(NET)}, 'alice', __many, Array.from({ length: 1500 }, (_, i) => 100000 + i))`), true);
  const name = await s.bob.run(`sealedRecordName(${K(NET)}, 'alice')`);
  assert.ok(s.bob.context.__acct.records.get(name).length < 60000, 'fits one frame');
});

test('codex-rx4 #3: a replacement is built from, and replaces, one exact version (a change read in between is not lost)', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  // b writes X; a, while it seals its own change Y, is told of b's change and reads it.
  await b.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: 'carol', order: ${2 ** 40 + 1}, remove: false, nick: 'carol' }])`);
  a.run(`globalThis.__once = true; const __enc = aesEncryptBlob; aesEncryptBlob = async (...x) => { if (globalThis.__once) { globalThis.__once = false; await sealedRecordLoad(${K(NET)}, 'alice', true); } return __enc(...x); }`);
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🔥', actor: 'dave', order: ${2 ** 40 + 1}, remove: false, nick: 'dave' }])`);
  const rec = await a.record('alice');
  assert.ok(rec.e[K([s.ref, '🎉', 'carol'])] && rec.e[K([s.ref, '🔥', 'dave'])], `both: ${Object.keys(rec.e)}`);
});

test('codex-rx4 #4: a browser that reconnects reads the chat’s record again (a missed change notice changes nothing)', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${2 ** 40 + 1}, remove: false, nick: 'bob', own: true }])`);
  await b.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [['🎉', ['']]]);
  // a takes it back; b misses the notice (asleep), then connects again.
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${2 ** 40 + 2}, remove: true, nick: 'bob', own: true }])`);
  b.run('retrySealedReactions()');
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [], 'taken back there too');
});

test('codex-rx4 #5: when IRC confirms our own reaction, it stays pending for the other browsers in the same write that saves it (a tab closed right after loses nothing)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'close the tab');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'close the tab');
  const ref = await refOf(bob, m.wire);
  const message = logLine('alice', m.wire);
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(message), text: 'close the tab', _dmHistoryState: 'ready', reactionRef: ref }];
  const id = '1c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5';
  await bob.run(`journalReaction(${K(id)}, { encrypted: true, connId: ${K(NET)}, target: 'alice', reference: ${K(ref)}, emoji: '🎉', remove: false, msgId: ${message.id}, body: 'x', seq: 1 })`);
  bob.context.__acct.refuse = true;
  await bob.run(`settleReactionReceipt(${K(NET)}, { request_id: ${K(id)}, expires_at: 1000 }, true)`);
  // (Right after the confirmation's write, before any sharing ran: the tab could close now.)
  const stored = Object.fromEntries(await bob.stored());
  assert.equal(stored[`receipt:${id}`], undefined, 'the send entry is gone…');
  assert.deepEqual((stored[K(['sealed-share'])] || []).map(e => [e.ref, e.emoji]), [[ref, '🎉']], '…and the pending entry is there, in the same write');
});

test('codex-rx4 #8: a shared-key reaction from an IRC playback (two hours old) opens under the history rule, not the live hour', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const behind = withReactions(await party('alice'));
  await shareKeyOf(alice, behind);
  behind.run(`Date.now = (n => () => n() - 2 * 3600 * 1000)(Date.now)`);
  const old = logLine('alice', await sealShared(behind, reaction(ref, 4, 0, 1), true), SEALED);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(old), target: '#ops', history: true })));
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
});

test('codex-rx4 #9: the record’s name is the one the server computes (so Clear History removes it there), and a clear drops our pending entries of the chat', async () => {
  const p = withReactions(await party('bob'));
  assert.equal(await p.run(`sealedRecordName('0f7e3c1a-1111-4222-8333-944455556666', 'alice')`), '__rx_3c5978bbfc53e05919ffdd1f0ec5d6bd', 'the vector src/irc.rs checks');
  await p.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => { putSealedShare(r, { connId: ${K(NET)}, target: 'alice', ref: ${K('a'.repeat(32))}, emoji: '👍', remove: false, order: 1, nick: 'bob' });
      putSealedShare(r, { connId: ${K(NET)}, target: 'carol', ref: ${K('c'.repeat(32))}, emoji: '👍', remove: false, order: 1, nick: 'bob' }); }); })()`);
  p.run(`forgetSavedReactions(${K(NET)}, 'alice')`);
  await p.drain();
  const left = Object.fromEntries(await p.stored())[K(['sealed-share'])].map(e => e.target);
  assert.deepEqual(left, ['carol']);
});

test('codex-rx4 #10: a logged live Signal reaction is opened by the live receive path (its Resume and restart checks), its record stored before the ratchet', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`globalThis.__calls = []; const __dec = e2eDecryptIncoming; e2eDecryptIncoming = (f, t, w, o) => { __calls.push({ live: o?.live, commit: typeof o?.beforeCommit }); return __dec(f, t, w, o); }`);
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  assert.deepEqual(JSON.parse(desk.run('JSON.stringify(__calls)')), [{ live: true, commit: 'function' }]);
  assert.deepEqual(desk.shown('alice', s.ref), [['👍', ['alice']]]);
  assert.deepEqual(await desk.results(), [s.rAdd.id]);
});

test('codex-rx4 #11/#14/#15: the rest of a catch-up is asked for only once a part is in the page; encrypted chips only by the message’s own reference; notices never unread', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear()`);
  p.sent.length = 0;
  p.run(`var __c = registerSealedRows(${K(NET)}, 'zed', [], 50, true)`);
  assert.equal(p.sent.filter(f => f.type === 'sync').length, 0, 'not before it is in the page');
  p.run(`sealedHistoryStart(${K(NET)}, 'zed'); sealedHistoryDone(${K(NET)}, 'zed', __c)`);
  assert.equal(p.sent.filter(f => f.type === 'sync' && f.after_id === 50).length, 1);
  // A row whose saved record (by its id) names a reference, but with no reference of its own.
  await p.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => { r.set(reactionHistoryKey(${K(NET)}, 'zed', 7), { reference: ${K('b'.repeat(32))}, entries: [['👍', [['zed', 'zed']]]] }); }); })()`);
  assert.equal(p.run(`messageReactionFor({ _chatReaction: { message: { id: 7, from: 'zed', kind: 'privmsg', text: 'x', encrypted: true }, connId: ${K(NET)}, target: 'zed' } })`) ?? null, null);
  assert.ok(/'system',\{noUnread:true\}\)/.test(REACTIONS.slice(REACTIONS.indexOf('function noteSealedUnavailable'), REACTIONS.indexOf('function dropSealedRow'))), 'quiet notice');
});

const FAMILY = '\u{1F468}‍\u{1F469}‍\u{1F467}‍\u{1F466}';
const N40 = 2 ** 40;
test('codex-rx5 A: two nicks that differ only after a `|` (a `\\` folds to it) stay two people in the shared record', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🔥', actor: 'sam|work', order: ${N40 + 1}, remove: false, nick: 'sam|work' },
    { ref: ${K(s.ref)}, emoji: '🔥', actor: 'sam', order: ${N40 + 1}, remove: false, nick: 'sam' }])`);
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🔥', actor: 'sam', order: ${N40 + 2}, remove: true, nick: 'sam' }])`);
  await b.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [['🔥', ['sam|work']]], 'sam’s removal leaves sam|work’s reaction');
});

test('codex-rx5 B: a chat’s shared record is one size whatever it holds (no emoji moves it across a step)', async () => {
  const lens = [];
  for (const [count, emoji] of [[1, '👍'], [40, '👍'], [40, FAMILY], [300, FAMILY]]) {
    const s = await addThenRemove();
    s.bob.context.__many = Array.from({ length: count }, (_, i) => ({ ref: i.toString(16).padStart(4, '0').repeat(8),
      emoji: i === count - 1 ? emoji : '❤️', actor: 'n' + i, order: N40 + 1, remove: false, nick: 'n' + i }));
    assert.equal(await s.bob.run(`sealedRecordPut(${K(NET)}, 'alice', __many)`), true);
    lens.push(s.bob.context.__acct.records.get(await s.bob.run(`sealedRecordName(${K(NET)}, 'alice')`)).length);
  }
  assert.equal(new Set(lens).size, 1, `one size: ${lens}`);
  assert.ok(lens[0] < 60000, 'within one frame');
});

test('codex-rx5 C: at unlock (or a new connection) every chat in the page reads its shared record, also one whose history came while encryption was locked', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 1}, remove: false, nick: 'bob', own: true }])`);
  // b's page holds the chat (its history came while locked): no record read, no rows waiting.
  assert.equal(b.run('sealedRecords.size + sealedRows.size'), 0);
  b.run('retrySealedReactions()');
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [['🎉', ['']]]);
});

test('codex-rx5 D: a change notice that comes while the record is being read is not lost (the read is done again)', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 1}, remove: false, nick: 'bob', own: true }])`);
  // b starts reading (the answer, with the add, is on its way)…
  b.run(`var __open; var __gate = new Promise(r => __open = r); var __read = _e2eRequestSession;
    _e2eRequestSession = async p => { const r = await __read(p); await __gate; return r; }; var __l = sealedRecordLoad(${K(NET)}, 'alice', true)`);
  await wait(20);
  // …a takes it back meanwhile, and b is told before its answer is applied.
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 2}, remove: true, nick: 'bob', own: true }])`);
  const name = await b.run(`sealedRecordName(${K(NET)}, 'alice')`);
  b.context.__note = { partner: name, rev: b.context.__sha(b.context.__acct.records.get(name)) };
  await b.run('receiveSealedRecordChanged(__note)');
  b.run('__open()');
  await b.run('__l');
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [], 'taken back there too');
  // (A notice of what b holds already reads nothing.)
  const reads = [];
  b.run('var __n = 0; _e2eRequestSession = async p => { __n++; return __read(p); }');
  await b.run('receiveSealedRecordChanged(__note)');
  await b.drain();
  reads.push(b.run('__n'));
  assert.deepEqual(reads, [0]);
});

test('codex-rx5 F: after Clear History a browser that comes back cannot put back what it kept from before; what comes after is written', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  // Our own change of the chat, pending on this browser (closed before it was shared)…
  await desk.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => { putSealedShare(r, sealedShareEntry(${K(NET)}, 'alice',
      { ref: ${K(s.ref)}, emoji: '🎉', remove: false, order: ${N40 + 1}, nick: 'bob', id: ${s.message.id} })); }); })()`);
  // …while another browser cleared the chat's history (the server's mark: past the message).
  const mark = s.message.id + 10;
  await desk.serverClear('alice', mark);
  await desk.run('flushSealedShares()');
  await desk.drain();
  assert.equal(await desk.record('alice'), null, 'nothing is written back');
  assert.deepEqual(Object.fromEntries(await desk.stored())[K(['sealed-share'])] || [], [], 'and the pending entry is dropped');
  // A reaction to a message after the clear is written, on the mark.
  assert.equal(await desk.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K('d'.repeat(32))}, emoji: '👍', actor: 'alice', order: ${N40 + 1}, remove: false, nick: 'alice', pos: ${mark + 1} }], [${mark + 2}])`), true);
  const rec = await desk.record('alice');
  assert.equal(Object.keys(rec.e).length, 1);
  assert.equal(rec.f, mark);
  assert.deepEqual(rec.d, [mark + 2]);
});

test('codex-rx5 K: a shared-key reaction that does not open with the keys here is reported quietly, and tried again when a channel key is installed', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const rotated = withReactions(await party('alice'));
  await sharedKey(rotated);   // a key bob does not have yet
  const row = logLine('alice', await sealShared(rotated, reaction(ref, 4, 0, 1), true), SEALED);
  bob.answer('#ops', [row]);
  await bob.drain();
  await wait(200);
  const said = bob.notices.filter(n => /could not be opened on this device/.test(n.text));
  assert.equal(said.length, 1, 'said once');
  assert.equal(JSON.stringify(said[0].extras), '{"noUnread":true}');
  assert.deepEqual(bob.shown('#ops', ref), []);
  await shareKeyOf(rotated, bob);
  bob.run('sealedKeysChanged()');
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
});

test('codex-rx6 #1: a removed reaction stays removed for the nicks __proto__, constructor and hasOwnProperty (real shared-key ciphertext)', async () => {
  for (const nick of ['__proto__', 'constructor', 'hasOwnProperty']) {
    const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
    await sharedKey(alice, bob);
    const { ref } = await pskChat(alice, [bob]);
    const seal = text => { alice.context.__t = text; return alice.run(`channelEncrypt(${K(SLOT)}, __t, ${K(nick)}, true, ${K(NET)})`); };
    const add = logLine(nick, await seal(reaction(ref, 4, 0, 1)), SEALED), removal = logLine(nick, await seal(reaction(ref, 4, 1, 2)), SEALED);
    bob.answer('#ops', [add]);
    await bob.drain();
    assert.deepEqual(bob.shown('#ops', ref), [['🔥', [nick]]], `${nick}: added`);
    bob.answer('#ops', [removal]);
    await bob.drain();
    assert.deepEqual(bob.shown('#ops', ref), [], `${nick}: removed`);
    // History brings the add again (sealed again: another ciphertext of the same operation).
    bob.answer('#ops', [logLine(nick, await seal(reaction(ref, 4, 0, 1)), SEALED)]);
    await bob.drain();
    assert.deepEqual(bob.shown('#ops', ref), [], `${nick}: still removed`);
  }
});

test('codex-rx6 #2: our own clicks on two browsers take one order — each claims its number in the shared record before it is sent', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref, message } = await pskChat(alice, [bob]);
  const phone = withReactions(await party('bob', { sibling: bob }));
  phone.buffers[`${NET}/#ops`] = structuredClone(bob.buffers[`${NET}/#ops`]);
  for (const p of [bob, phone]) p.run(`var __seqs = []; e2eEncryptReaction = async (t, pt) => { __seqs.push(JSON.parse(pt).s); throw new Error('stop'); };
    showToast = () => {}; encryptionDeviceLocked = () => false; e2eTargetState = () => ({ mode: 'psk' });`);
  const click = (p, remove) => p.run(`sendChatReaction(${K(NET)}, '#ops', ${K(ref)}, '🔥', ${remove}, true, ${message.id})`);
  // The desktop adds and takes back; its shared write is not done yet when the phone, which
  // still shows nothing, adds.
  await click(bob, false);
  await click(bob, true);
  await click(phone, false);
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__seqs)')), [1, 2]);
  assert.deepEqual(JSON.parse(phone.run('JSON.stringify(__seqs)')), [3], 'the phone’s add numbers above the desktop’s removal, so it is the one that holds');
});

test('codex-rx6 #3: a browser that missed a Clear History drops what it kept of the chat up to the clear once it reads the newer mark', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  await desk.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 1}, remove: false, nick: 'bob', own: true }])`);
  await desk.run(`sealedRecordLoad(${K(NET)}, 'alice', true)`);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [['🎉', ['']]]);
  // Another browser cleared the chat; this one missed the notice and reconnects.
  await desk.serverClear('alice', s.message.id + 10);
  desk.run('sealedRetriedFor = null; retrySealedReactions()');
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'its chip goes');
  assert.ok(!(await desk.stored()).some(([k]) => k === K([NET, 'alice', s.message.id])), 'and what it kept of the message');
  // A notice of a clear of a chat it holds as empty is not taken for "nothing changed".
  await desk.run(`sealedRecordLoad(${K(NET)}, 'carol')`);
  const name = await desk.serverClear('carol', 77);
  desk.context.__note = { partner: name, rev: '', clear: 77 };
  await desk.run('receiveSealedRecordChanged(__note)');
  await desk.drain();
  assert.equal(desk.run(`sealedRecords.get(${K(name)}).snap.clear`), 77);
});

test('codex-rx6 #5: a reaction caught up for a shared-key message this browser withheld shows on its archived copy once that is opened (and nothing is sent from it)', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const m = bob.buffers[`${NET}/#ops`][0];
  Object.assign(m, { _pskHistoryState: 'refused', reactionRef: null });   // withheld here (freshness)
  bob.answer('#ops', [logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED)]);
  await bob.drain();
  // "View archived copy": the row, with the reference of its own ciphertext (app.js _pskOpenArchive).
  Object.assign(m, { _pskHistoryState: 'archive', reactionRef: ref });
  bob.run(`refreshReactionRows(${K(NET)}, '#ops', ${K(ref)})`);
  await bob.drain();
  const of = view => JSON.parse(bob.run(`JSON.stringify((() => { const r = messageReactionFor({ _chatReaction: { message: getBuf(${K(NET)}, '#ops')[0], connId: ${K(NET)}, target: '#ops' } }, ${view});
    return r && { counts: [...r.counts].map(([e, n]) => [e, [...n.values()]]), readOnly: r.readOnly }; })())`));
  assert.deepEqual(of(true), { counts: [['🔥', ['alice']]], readOnly: true });
  assert.equal(of(false), null, 'no reacting from it');
});

// The two passes of a Signal chat's history answer, recorded instead of run: the messages' pass
// (exactly 0.5.49's, _e2eCatchUpSignalHistory) and the reactions' pass after it
// (_e2eCatchUpSealedReactions), in the order the chat's queue runs them.
const capturePasses = p => p.run(`var __passes = []; _e2eCatchUpSignalHistory = async (k, c, b, pass) => { __passes.push(['messages', pass.map(l => l.id)]); };
  _e2eCatchUpSealedReactions = async (k, c, b, rows) => { __passes.push(['reactions', rows.map(l => l.id)]); }`);
// (The chat's reactions' pass can be queued again once the answer is in the page — kickSealedPass:
// only the first two count here.)
const passes = p => JSON.parse(p.run('JSON.stringify(__passes)')).slice(0, 2);
test('rule 0 / codex-rx8: a catch-up’s messages are opened by 0.5.49’s own pass; the reactions it carries before its first message follow in a pass of their own', async () => {
  const { bob, lines, hidden } = await longStretch();
  bob.buffers[`${NET}/alice`] = lines.slice(0, 130).map(signalRow);
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${lines[129].id})`);
  capturePasses(bob);
  // The catch-up from message 130: the reaction (logged right after it), then messages 131–135.
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, 999999, false, ${lines[129].id}); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines.slice(130);
  bob.buffers[`${NET}/alice`].push(...lines.slice(130).map(signalRow));
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(passes(bob), [['messages', lines.slice(130).map(l => l.id)], ['reactions', [hidden.id]]], 'the messages as 0.5.49 opens them, then the reaction');
});

test('rule 0 / codex-rx8: a reaction a message pass skipped opens with the key that pass kept for it (real ratchet)', async () => {
  const { bob, lines, hidden, ref } = await longStretch();
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...lines.slice(75), hidden] };
  bob.run(`var __h = takeSealedRows(__ev), __o = registerSealedRows(${K(NET)}, 'alice', __h, 999999, false, null, null, true); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __ev.lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await bob.drain();
  assert.equal(bob.buffers[`${NET}/alice`].slice(75).filter(r => r._dmHistoryState === 'ready').length, 60, 'the newest 60, as 0.5.49 opens them');
  assert.deepEqual(await bob.results(), [hidden.id], 'then the reaction, with its kept key');
  for (const page of [lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__lines = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
    await bob.drain();
  }
  assert.equal(bob.buffers[`${NET}/alice`].filter(r => r._dmHistoryState !== 'ready').length, 0, 'every older message opens, as 0.5.49');
  assert.deepEqual(bob.shown('alice', ref), [['👍', ['alice']]]);
});

test('codex-rx8: our own reaction is never sent with a number it could not claim (the click waits, then is refused)', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref, message } = await pskChat(alice, [bob]);
  const toasts = [];
  bob.context.__toast = t => toasts.push(t);
  bob.run(`var __seqs = []; e2eEncryptReaction = async (t, pt) => { __seqs.push(JSON.parse(pt).s); throw new Error('stop'); };
    showToast = __toast; encryptionDeviceLocked = () => false; e2eTargetState = () => ({ mode: 'psk' });`);
  bob.context.__acct.refuse = true;   // the server does not answer the claim
  await bob.run(`sendChatReaction(${K(NET)}, '#ops', ${K(ref)}, '🔥', false, true, ${message.id})`);
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__seqs)')), [], 'nothing sealed or sent');
  assert.ok(toasts.some(t => /Reaction not sent/.test(t)), toasts.join(' | '));
  bob.context.__acct.refuse = false;
  await bob.run(`sendChatReaction(${K(NET)}, '#ops', ${K(ref)}, '🔥', false, true, ${message.id})`);
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__seqs)')), [1], 'once the claim is answered: sent');
});

test('codex-rx8: once a newer clear mark is learnt, a chip change for a cleared message that was under way does not bring the chip back', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  await desk.serverClear('alice', s.message.id + 10);
  await desk.run(`sealedRecordLoad(${K(NET)}, 'alice', true)`);
  await desk.drain();
  // A change opened before the clear was learnt, applied now.
  await desk.run(`applySealedOps(${K(NET)}, 'alice', [{ row: 0, ref: ${K(s.ref)}, emoji: '👍', actor: 'alice', order: ${N40 + 1}, remove: false, from: 'alice' }], null, [])`);
  desk.run(`applyChatReaction(${K(NET)}, 'alice', ${K(s.ref)}, '🎉', false, 'bob', true, true, ${N40 + 1})`);
  await desk.drain();
  assert.ok(!(await desk.stored()).some(([k]) => k === K([NET, 'alice', s.message.id])), 'nothing is kept for the cleared message');
});

test('codex-rx8: a message shown later gets what the record holds for it, also beyond the 64 changes that wait here; the record’s evictions release their rows', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before);
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 1}, remove: false, nick: 'bob', own: true }])`);
  // b reads the record before the message is in its page; what waited here was lost (bounded).
  b.buffers[`${NET}/alice`] = [];
  await b.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await b.drain();
  await b.run(`(async () => { const c = loadReactionHistory(true); await c.ready; await updateReactionHistory(reactionHistorySlot(true), c.master, r => { r.delete(sealedWaitKey(${K(NET)}, 'alice')); }); })()`);
  b.buffers[`${NET}/alice`] = structuredClone(a.buffers[`${NET}/alice`]);
  b.run(`refreshReactionRows(${K(NET)}, 'alice', ${K(s.ref)})`);
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [['🎉', ['']]]);
  // Evictions: an entry that gives way takes its row's "opened" mark with it.
  const c = await addThenRemove();
  c.bob.context.__many = Array.from({ length: 600 }, (_, i) => ({ ref: i.toString(16).padStart(4, '0').repeat(8), emoji: FAMILY, actor: 'someone-with-a-long-nick-' + i,
    order: N40 + 1, remove: false, nick: 'someone-with-a-long-nick-' + i, row: 100000 + i }));
  await c.bob.run(`sealedRecordPut(${K(NET)}, 'alice', __many, __many.map(e => e.row))`);
  const rec = await c.bob.record('alice');
  assert.ok(Object.keys(rec.e).length < 600, 'some gave way');
  // (A Signal chat's row cannot be opened twice — its key was used: it stays done (codex-rx9);
  // a channel's is opened again, see the codex-rx9 test.)
  assert.ok(Array.from({ length: 600 }, (_, i) => 100000 + i).every(row => rec.d.includes(row) || row <= rec.f), 'a Signal row stays done');
});

test('codex-rx9: a catch-up whose reactions start behind its messages (newer messages came live) opens its messages as 0.5.49 does, then those reactions, and goes on from each position', async () => {
  const { bob, lines, hidden } = await longStretch();
  bob.buffers[`${NET}/alice`] = [...lines.slice(0, 130), ...lines.slice(130, 131)].map(signalRow);
  // This page holds the reactions up to message 130 and the messages up to 131 (live).
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${lines[129].id})`);
  capturePasses(bob);
  // The answer: messages after 131, rows after 130 (the reaction is between them).
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, ${lines[133].id}, true, ${lines[130].id}, ${lines[129].id}); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines.slice(131, 134);
  bob.buffers[`${NET}/alice`].push(...lines.slice(131, 134).map(signalRow));
  bob.sent.length = 0;
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(passes(bob), [['messages', lines.slice(131, 134).map(l => l.id)], ['reactions', [hidden.id]]], 'the messages first, then the reaction');
  const next = bob.sent.find(f => f.type === 'sync');
  assert.deepEqual([next?.after_id, next?.hidden_after], [lines[133].id, lines[133].id], 'each goes on from where it reached');
});

test('codex-rx9/10: a reaction whose record cannot be written yet is kept here before the pass goes on (its key is not needed again), and written to the record later', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const m2 = await send(s.alice, 'bob', 'after the reaction');
  const line = logLine('alice', m2.wire);
  desk.buffers[`${NET}/alice`].push(signalRow(line));
  let refused = true;
  Object.defineProperty(desk.context.__acct, 'refuse', { get: () => refused, set() {}, configurable: true });
  desk.run(`var __order = []; var __apply = applyHeldDmHistory; applyHeldDmHistory = (...a) => { __order.push('message'); return __apply(...a); };
    var __ops = applySealedOps; applySealedOps = async (...a) => { const r = await __ops(...a); if (r && a[2]?.length) __order.push('reaction kept'); return r; };`);
  desk.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([s.rAdd])}, 999999, false, 0); sealedHistoryStart(${K(NET)}, 'alice')`);
  desk.context.__lines = [line];
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await desk.drain();
  assert.deepEqual(JSON.parse(desk.run('JSON.stringify(__order)')).slice(0, 2), ['message', 'reaction kept'], 'the message as 0.5.49 opens it, then the reaction, kept here');
  assert.deepEqual(desk.shown('alice', s.ref), [['👍', ['alice']]]);
  assert.equal((Object.fromEntries(await desk.stored())[K(['sealed-share'])] || []).length, 1, 'pending for the record');
  refused = false;
  await desk.run('flushSealedShares()');
  await desk.drain();
  assert.deepEqual(await desk.results(), [s.rAdd.id], 'then in the shared record');
});

test('codex-rx9: clearing the network console leaves the private chat with the user "status" alone; a Clear History with its mark keeps what came after it', async () => {
  const p = withReactions(await party('bob'));
  const status = '​status';
  p.context._dmTarget = t => String(t).toLowerCase() === 'status' ? status : t;
  await p.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => {
      putSealedShare(r, { connId: ${K(NET)}, target: ${K(status)}, ref: ${K('a'.repeat(32))}, emoji: '👍', remove: false, order: 1, nick: 'bob', id: 50 });
      r.set(reactionHistoryKey(${K(NET)}, 'alice', 40), { reference: ${K('b'.repeat(32))}, entries: [['👍', [['alice', 'alice']]]] });
      r.set(reactionHistoryKey(${K(NET)}, 'alice', 60), { reference: ${K('c'.repeat(32))}, entries: [['👍', [['alice', 'alice']]]] }); }); })()`);
  p.run(`forgetSavedReactions(${K(NET)}, 'status', 99)`);
  await p.drain();
  const left = () => p.stored().then(r => Object.fromEntries(r));
  assert.equal((await left())[K(['sealed-share'])]?.length, 1, 'the private chat’s pending reaction stays');
  p.run(`forgetSavedReactions(${K(NET)}, 'alice', 50)`);
  await p.drain();
  await wait(50);
  const kept = await left();
  assert.equal(kept[K([NET, 'alice', 40])], undefined, 'at or below the mark: gone');
  assert.ok(kept[K([NET, 'alice', 60])], 'after it: kept');
});

test('codex-rx9: a delayed confirmation of our own reaction does not put a chip back, even on screen, on a message the clear removed', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  await desk.serverClear('alice', s.message.id + 10);
  await desk.run(`sealedRecordLoad(${K(NET)}, 'alice', true)`);
  await desk.drain();
  desk.run(`applyChatReaction(${K(NET)}, 'alice', ${K(s.ref)}, '🎉', false, 'bob', true, true, ${N40 + 1})`);
  await desk.drain();
  assert.equal(desk.state('alice', s.ref), null, 'no chip in this page either');
});

test('codex-rx9: a catch-up with more rows than this page holds at once goes on once they are opened', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 69999)`);
  const rows = Array.from({ length: 1100 }, (_, i) => ({ id: 70000 + i, ts: now(), from: 'alice', text: 'e2r1:' + i, kind: SEALED }));
  p.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K(rows)}, 80000, false, 69999); sealedInstallCover(${K(NET)}, 'alice', __c)`);
  const upto = p.run('__c.upto');
  assert.equal(upto, 70000 + 1023, 'it covers what fits');
  p.sent.length = 0;
  p.run(`for (let id = 70000; id < 70000 + 600; id++) dropSealedRow(${K(NET)}, 'alice', id)`);
  const next = p.sent.find(f => f.type === 'sync');
  assert.deepEqual([next?.after_id, next?.hidden_after], [upto, upto], 'then the rest is asked for');
});

test('codex-rx9: an encrypted message drawn by ordinary history loading gets what the record holds for it; a channel record gives way without hiding the row below its floor', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  await a.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${N40 + 1}, remove: false, nick: 'bob', own: true }])`);
  b.buffers[`${NET}/alice`] = [];
  await b.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await b.run(`(async () => { const c = loadReactionHistory(true); await c.ready; await updateReactionHistory(reactionHistorySlot(true), c.master, r => { r.delete(sealedWaitKey(${K(NET)}, 'alice')); }); })()`);
  b.buffers[`${NET}/alice`] = structuredClone(a.buffers[`${NET}/alice`]);
  b.run(`renderReactionRow({ _chatReaction: { message: getBuf(${K(NET)}, 'alice')[0], connId: ${K(NET)}, target: 'alice' }, querySelector: () => null })`);
  await b.drain();
  assert.deepEqual(b.shown('alice', s.ref), [['🎉', ['']]]);
  // A channel's record over its size: an entry whose row is below the floor is opened again.
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  await pskChat(alice, [bob]);
  bob.context.__many = Array.from({ length: 600 }, (_, i) => ({ ref: i.toString(16).padStart(4, '0').repeat(8), emoji: FAMILY, actor: 'someone-with-a-long-nick-' + i,
    order: N40 + 1, remove: false, nick: 'someone-with-a-long-nick-' + i, row: 100 + i }));
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', [], Array.from({ length: 1300 }, (_, i) => 100 + i))`);
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', __many, [])`);
  const rec = await bob.record('#ops');
  const evicted = Array.from({ length: 600 }, (_, i) => 100 + i).filter(row => !Object.values(rec.e).some(v => v[5] === row));
  assert.ok(evicted.length > 0, 'some gave way');
  assert.equal(rec.f, 0, 'no floor is raised over opened rows (codex-rx11): it would hide rows never opened');
  assert.ok(evicted.every(row => !bob.run(`sealedRecordHasRow(${K(NET)}, '#ops', ${row})`)), 'none of their rows counts as opened');
});

test('codex-rx10: on a later visit the newest page asks from this browser’s saved position; its messages go as 0.5.49’s, the reactions before its first message after them', async () => {
  const { bob, lines, hidden } = await longStretch();
  // A visit that held everything up to message 130: its position is saved.
  bob.run(`sealedLive.set(reactionLogKey(${K(NET)}, 'alice'), ws); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${lines[129].id}); sealedSavePositionSoon(${K(NET)}, 'alice')`);
  await wait(50);
  // The next visit (a fresh page): the newest page carries the saved position…
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear()`);
  const frame = JSON.parse(bob.run(`JSON.stringify(sealedHistoryFrame({ type: 'get_logs', conn_id: ${K(NET)}, target: 'alice', limit: 200 }))`));
  assert.equal(frame.hidden_after, lines[129].id);
  // …and its answer (messages 131–135, the reaction since that position): two passes.
  bob.buffers[`${NET}/alice`] = lines.slice(130).map(signalRow);
  capturePasses(bob);
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, ${lines[134].id}, false, null, ${lines[129].id}, true); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines.slice(130);
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(passes(bob), [['messages', lines.slice(130).map(l => l.id)], ['reactions', [hidden.id]]]);
});

test('codex-rx10: rows that did not open leave the queue (no place held), and rows another browser opened leave it on the record’s word; a record’s replay exception beats this browser’s own list', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 69999)`);
  const rows = Array.from({ length: 1024 }, (_, i) => ({ id: 70000 + i, ts: now(), from: 'alice', text: 'e2r1:' + i, kind: SEALED }));
  p.run(`registerSealedRows(${K(NET)}, 'alice', ${K(rows)}, 80000, false, 69999)`);
  p.run(`for (let id = 70000; id < 70600; id++) sealedRowFailed(${K(NET)}, 'alice', sealedRows.get(reactionLogKey(${K(NET)}, 'alice')).get(id))`);
  assert.equal(p.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'alice')).size`), 424, 'the failed ones left the queue');
  assert.equal(p.run(`addSealedRow(${K(NET)}, 'alice', { id: 90000, ts: ${now()}, from: 'alice', text: 'e2r1:x' })`), 'added', 'so there is room');
  // An unlock puts them back to be tried again.
  p.run('sealedRetryFailed()');
  assert.equal(p.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'alice')).size`), 1024);
  // A replay exception of the record (an entry that gave way) wins over this browser's list.
  await p.run(`(async () => { const c = loadReactionHistory(true); await c.ready; await updateReactionHistory(reactionHistorySlot(true), c.master, r => { markSealedDone(r, ${K(NET)}, 'alice', [5]); }); })()`);
  const name = await p.run(`sealedRecordName(${K(NET)}, 'alice')`);
  p.run(`sealedRecordNames.set(reactionLogKey(${K(NET)}, 'alice'), ${K(name)}); sealedRecords.set(${K(name)}, { connId: ${K(NET)}, target: 'alice', snap: { blob: '', rec: { v: 1, e: Object.create(null), r: Object.create(null), d: [], f: 10, g: [5], n: 0 }, clear: 0 }, loading: null, gen: 1, read: 1 })`);
  assert.equal(p.run(`sealedRowDone(${K(NET)}, 'alice', 5)`), false);
});

test('codex-rx10: a click is never numbered below one this account already sent in the chat, also after the record gave way for that entry', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref, message } = await pskChat(alice, [bob]);
  const phone = withReactions(await party('bob', { sibling: bob }));
  phone.buffers[`${NET}/#ops`] = structuredClone(bob.buffers[`${NET}/#ops`]);
  for (const p of [bob, phone]) p.run(`var __seqs = []; e2eEncryptReaction = async (t, pt) => { __seqs.push(JSON.parse(pt).s); throw new Error('stop'); };
    showToast = () => {}; encryptionDeviceLocked = () => false; e2eTargetState = () => ({ mode: 'psk' });`);
  const click = (p, remove) => p.run(`sendChatReaction(${K(NET)}, '#ops', ${K(ref)}, '🔥', ${remove}, true, ${message.id})`);
  for (let i = 0; i < 4; i++) await click(bob, i % 2 === 1);
  await click(bob, false);   // 5: the latest, an add
  // The record gives way for that entry and its claim (as when it is full).
  await bob.run(`sealedRecordUpdate(${K(NET)}, '#ops', next => { for (const k of Object.keys(next.e)) delete next.e[k]; for (const k of Object.keys(next.r)) delete next.r[k]; return true; })`);
  await click(phone, true);
  assert.ok(JSON.parse(phone.run('JSON.stringify(__seqs)'))[0] > 5, 'above what was sent');
});

test('codex-rx10: another device clearing one private chat while this browser is locked removes only that chat’s kept copies (at unlock, up to the clear’s mark)', async () => {
  const { alice, bob } = await established();
  const m1 = await send(alice, 'bob', 'kept for alice');
  const carolWire = (await send(alice, 'bob', 'pretend carol')).wire;
  await bob.run(`(async () => {
    await e2eRememberDmHistory(${K(NET)}, 'alice', 'alice', ${K(m1.wire)}, 'kept for alice', false, [40, ${now()}]);
    await e2eRememberDmHistory(${K(NET)}, 'carol', 'carol', ${K(carolWire)}, 'pretend carol', false, [41, ${now()}]);
  })()`);
  const count = () => bob.run(`_e2eIdbOp('readonly', store => store.get(['dm-history-index', _e2eUser()]), 2000).then(v => (v || []).length)`);
  assert.equal(await count(), 2);
  // Locked: the clear of alice's chat waits; carol's copy (and alice's, for now) stay.
  bob.run(`var __k = E2E.e2eEncKey; E2E.keyReady = false; E2E.e2eEncKey = null`);
  await bob.run(`e2eClearDmHistory(${K(NET)}, 'alice', 50)`);
  assert.equal(await count(), 2, 'nothing of other chats goes');
  bob.run(`E2E.e2eEncKey = __k; E2E.keyReady = true`);
  await bob.run('e2eRunDeferredHistoryClears()');
  assert.equal(await count(), 1, 'at unlock: alice’s copy goes, carol’s stays');
});

test('codex-rx11: the record never counts a row as opened by a floor over rows no browser saw; the saved position stays behind rows owed a retry; one name with the server (non-ASCII)', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  await pskChat(alice, [bob]);
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', [], Array.from({ length: 1300 }, (_, i) => 1000 + i))`);
  assert.equal(bob.run(`sealedRecordHasRow(${K(NET)}, '#ops', 50)`), false, 'an older row never opened is not taken for opened');
  // A row set aside to be tried again keeps the saved position behind it.
  bob.run(`sealedLive.set(reactionLogKey(${K(NET)}, 'carol'), ws); sealedInstalled.set(reactionLogKey(${K(NET)}, 'carol'), 500);
    sealedFailedRows.set(reactionLogKey(${K(NET)}, 'carol'), new Map([[300, { id: 300, ts: 1, from: 'carol', text: 'e2r1:x' }]]));
    sealedSavePositionSoon(${K(NET)}, 'carol')`);
  await wait(60);
  assert.equal(bob.run(`sealedSavedPositions()[bk(${K(NET)}, 'carol')]`), 299);
  // The record's name, as the server computes it (src/irc.rs a_reaction_record_is_named_alike_by_server_and_browser).
  assert.equal(await bob.run(`sealedRecordName('0f7e3c1a-1111-4222-8333-944455556666', '#CAFÉ')`), '__rx_9d5185b484ae97f774133a6cf679aa4e');
});

test('codex-rx11 / final review: while a catch-up’s reactions did not all fit, its messages are all opened (never held for them); Clear All Data keeps reactions after its mark', async () => {
  const { bob, lines } = await longStretch();
  const rows = Array.from({ length: 1100 }, (_, i) => ({ id: 70000 + i, ts: now(), from: 'alice', text: 'e2r1:' + i, kind: SEALED }));
  bob.run(`registerSealedRows(${K(NET)}, 'zed', ${K(rows)}, 80000, false, 69999)`);
  assert.equal(bob.run(`sealedFull.get(reactionLogKey(${K(NET)}, 'zed'))?.at`), 71024, 'held from the first row not kept');
  bob.run(`sealedFull.set(reactionLogKey(${K(NET)}, 'alice'), { connId: ${K(NET)}, target: 'alice', msgAfter: 0, at: ${lines[132].id} })`);
  bob.buffers[`${NET}/alice`] = lines.slice(130).map(signalRow);
  capturePasses(bob);
  bob.context.__lines = lines.slice(130);
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
  await bob.drain();
  assert.deepEqual(passes(bob)[0], ['messages', lines.slice(130).map(l => l.id)], 'every message of the answer: never held for reactions');
  // Clear All Data with its mark.
  await bob.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => {
      r.set(reactionHistoryKey(${K(NET)}, 'alice', 40), { reference: ${K('b'.repeat(32))}, entries: [['👍', [['alice', 'alice']]]] });
      r.set(reactionHistoryKey(${K(NET)}, 'carol', 60), { reference: ${K('c'.repeat(32))}, entries: [['👍', [['carol', 'carol']]]] }); }); })()`);
  bob.run('forgetSavedReactions(undefined, undefined, 50)');
  await bob.drain();
  await wait(50);
  const kept = Object.fromEntries(await bob.stored());
  assert.equal(kept[K([NET, 'alice', 40])], undefined, 'at or below the mark: gone');
  assert.ok(kept[K([NET, 'carol', 60])], 'after it: kept');
});

test('codex-rx12 / final review: an answer whose reactions did not all fit asks the rest of them alone; a full queue holds its reactions — never its messages — until the rest came', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'zed'), 40)`);
  p.sent.length = 0;
  p.run(`var __c = registerSealedRows(${K(NET)}, 'zed', [], 150, true, 100, 40, false, false); sealedInstallCover(${K(NET)}, 'zed', __c)`);
  const next = p.sent.find(f => f.type === 'sync');
  assert.deepEqual([next?.after_id, next?.hidden_after], [150, 150], 'the rest of its reactions; its messages were all in it');
  // The hold: the chat's reactions' pass carries reactions only; its messages are opened by their
  // own pass, whatever the hold.
  const { bob, lines } = await longStretch();
  bob.run(`sealedFull.set(reactionLogKey(${K(NET)}, 'alice'), { connId: ${K(NET)}, target: 'alice', msgAfter: 0, at: ${lines[132].id}, asked: false })`);
  bob.buffers[`${NET}/alice`] = lines.slice(130).map(signalRow);
  capturePasses(bob);
  const after = lines[134].id + 1;
  bob.run(`registerSealedRows(${K(NET)}, 'alice', ${K([{ id: lines[131].id + 0, ts: now(), from: 'alice', text: 'e2r1:held', kind: SEALED },
    { id: after, ts: now(), from: 'alice', text: 'e2r1:after', kind: SEALED }])})`);
  bob.context.__lines = lines.slice(130);
  bob.run(`sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${after}); e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); e2eStageSealedReactions(${K(NET)}, 'alice')`);
  await bob.drain();
  const all = passes(bob);
  assert.deepEqual(all[0], ['messages', lines.slice(130).map(l => l.id)], 'its messages, as 0.5.49');
  assert.ok(all.slice(1).every(([kind, ids]) => kind === 'reactions' && ids.every(id => id === lines[131].id || id === after)), `reactions alone after them: ${K(all)}`);
  bob.run(`sealedDrained(reactionLogKey(${K(NET)}, 'alice'))`);
  assert.equal(bob.run(`sealedFull.get(reactionLogKey(${K(NET)}, 'alice'))?.at`), lines[132].id, 'asking for the rest does not lift it');
  bob.run(`registerSealedRows(${K(NET)}, 'alice', [], ${lines[134].id}, false, null, ${lines[131].id})`);
  assert.equal(bob.run(`sealedFull.has(reactionLogKey(${K(NET)}, 'alice'))`), false, 'the answer from before it does');
});

test('codex-rx12: a chat’s record is named by the case rule the server announced (its state snapshot), not RFC1459 by default; replay exceptions and a clear keep what they should', async () => {
  const p = withReactions(await party('bob'));
  p.context._chanKeyFold = () => s => String(s || '').replace(/[\[\]\\~]/g, c => ({ '[': '{', ']': '}', '\\': '|', '~': '^' })[c]).toLowerCase();
  p.context.networks[0].casemapping = 'ascii';
  const a = await p.run(`sealedRecordName(${K(NET)}, '#a[b]')`), b = await p.run(`sealedRecordName(${K(NET)}, '#a{b}')`);
  assert.notEqual(a, b, 'two chats on an ASCII network, two records');
  // An evicted channel entry's row: a replay exception that beats this browser's own list.
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  await pskChat(alice, [bob]);
  bob.context.__many = Array.from({ length: 600 }, (_, i) => ({ ref: i.toString(16).padStart(4, '0').repeat(8), emoji: FAMILY, actor: 'someone-with-a-long-nick-' + i,
    order: N40 + 1, remove: false, nick: 'someone-with-a-long-nick-' + i, row: 100 + i }));
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', __many, __many.map(e => e.row))`);
  const rec = await bob.record('#ops');
  const evicted = Array.from({ length: 600 }, (_, i) => 100 + i).find(row => !Object.values(rec.e).some(v => v[5] === row));
  await bob.run(`(async () => { const c = loadReactionHistory(true); await c.ready; await updateReactionHistory(reactionHistorySlot(true), c.master, r => { markSealedDone(r, ${K(NET)}, '#ops', [${evicted}]); }); })()`);
  assert.equal(bob.run(`sealedRowDone(${K(NET)}, '#ops', ${evicted})`), false);
  // Clear All Data: a pending change with no message id but its row after the mark stays.
  await bob.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => { putSealedShare(r, { connId: ${K(NET)}, target: '#ops', ref: ${K('e'.repeat(32))}, emoji: '👍', remove: false, order: 1, nick: 'alice', actor: 'alice', own: false, row: 900, id: 0 }); }); })()`);
  bob.run('forgetSavedReactions(undefined, undefined, 500)');
  await bob.drain();
  await wait(50);
  assert.equal((Object.fromEntries(await bob.stored())[K(['sealed-share'])] || []).length, 1, 'kept');
});

// Accepted limit (owner decision after codex-rx15): a live Signal message is opened at once, as in
// CryptIRC 0.5.49 — never held for the chat's catch-up. An away reaction more than E2E_MAX_SKIP
// messages before it, not yet caught up, is then lost (its key is gone); the messages are not.
test('a live Signal message before the chat’s catch-up opens at once, as in 0.5.49; an away reaction 101 messages back is then lost (accepted limit, real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const messages = [];
  for (let i = 1; i <= 3; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, messages[1].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  for (let i = 4; i <= 104; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const liveMsg = await send(alice, 'bob', 'are you there?');
  const base = now() - 3000;
  const lines = messages.map((m, i) => logLine('alice', m.wire, 'privmsg', base + i));
  const hidden = logLine('alice', wire, SEALED, base + 3);
  [...lines.slice(0, 3), hidden, ...lines.slice(3)].forEach((line, i) => { line.id = 20000 + i; });
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  assert.equal((await receive(bob, 'alice', liveMsg.wire)).plaintext, 'are you there?', 'opened at once');
  const page = lines.slice(4);
  bob.buffers[`${NET}/alice`] = page.map(signalRow);
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, ${page[page.length - 1].id}, false, null, 0, true); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = page;
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(await bob.results(), [], 'the reaction’s key is gone');
});

test('accepted limit: an older Signal page opens only reactions within its own messages — one after its last message waits for the page that holds it (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const messages = [];
  for (let i = 1; i <= 5; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, messages[4].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const base = now() - 3000;
  const lines = messages.map((m, i) => logLine('alice', m.wire, 'privmsg', base + i));
  lines.forEach((line, i) => { line.id = 44000 + i; });
  const hidden = { id: 44010, ts: base + 5, from: 'alice', text: wire, kind: SEALED };
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...lines, hidden] };
  bob.run(`var __h = takeSealedRows(__ev), __o = registerSealedRows(${K(NET)}, 'alice', __h, null); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __ev.lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await bob.drain();
  assert.ok(bob.buffers[`${NET}/alice`].every(r => r._dmHistoryState === 'ready'), 'every message opens');
  assert.deepEqual(await bob.results(), [], 'the reaction after the last message waits');
});

// codex-rx19: two history answers put in the page at the same time (overlapping); a reaction one
// of them brought must not join the other's pass — opened there, ahead of the messages before
// it, it made 25 older messages unreadable (real ratchet). And an answer of reactions alone
// opens them in its own pass.
async function overlapping(overlap) {
  const { bob, lines, hidden } = await longStretch();
  bob.run(`var _historyView = { bk: bk(${K(NET)}, 'alice') }; sealedInstalled.clear(); sealedLive.clear();`);
  const answer = (msgs, rows) => { bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...msgs, ...rows] };
    return bob.run(`(() => { const h = takeSealedRows(__ev); registerSealedRows(${K(NET)}, 'alice', h, null); sealedHistoryStart(${K(NET)}, 'alice'); return __ev; })()`); };
  const stage = ev => { bob.context.__l = ev.lines;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map()); sealedHistoryDone(${K(NET)}, 'alice')`); };
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  const first = answer(lines.slice(0, 5), []);
  let second = overlap ? answer(lines.slice(30), [hidden]) : null;
  stage(first);
  if (!overlap) { await bob.drain(); second = answer(lines.slice(30), [hidden]); }
  stage(second);
  await bob.drain();
  stage(answer(lines.slice(5, 30), []));
  await bob.drain();
  return bob.buffers[`${NET}/alice`].slice(5, 30).filter(row => row._dmHistoryState !== 'ready').length;
}
test('codex-rx19: overlapping history answers keep their own reactions — no older message is left unreadable (real ratchet)', async () => {
  assert.equal(await overlapping(false), 0);
  assert.equal(await overlapping(true), 0, 'also when the answers overlap');
});

// codex-rx20 (fallback): an answer of reactions alone opens nothing — the reaction waits for the
// page that holds the messages around it. Opened ahead of older messages in a chat with no readable
// message yet, it left them locked; now every older message opens (real ratchet).
for (const installed of [false, true]) test(`codex-rx20: after an answer of reactions alone, every older message still opens (real ratchet${installed ? ', catch-up position past it' : ''})`, async () => {
  const { bob, lines, hidden, all } = await longStretch();
  bob.run(`sealedInstalled.clear(); sealedLive.clear()`);
  if (installed) bob.run(`sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${all[all.length - 1].id})`);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__ev = { conn_id: NET, target: 'alice', lines: [hidden] };
  bob.run(`var __h = takeSealedRows(__ev), __o = registerSealedRows(${K(NET)}, 'alice', __h, null); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __ev.lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await bob.drain();
  // (Past the chat's catch-up position or not, it never opens ahead of the messages before it: it
  // waits for them — e2e.js noSkip, rule 0.)
  assert.deepEqual(await bob.results(), [], 'nothing opened ahead of the messages');
  for (const page of [lines.slice(75), lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__lines = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
    await bob.drain();
  }
  assert.deepEqual(bob.buffers[`${NET}/alice`].filter(r => r._dmHistoryState !== 'ready').map(r => r.id), [], 'every older message opens');
  if (installed) assert.deepEqual(await bob.results(), [hidden.id], 'then the reaction, with the key the messages’ pass kept for it');
});

test('accepted limits: a new Signal session retries only reactions it set aside; a private shared-key chat’s record entries that give way stay counted as opened', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear();
    sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 50000);
    addSealedRow(${K(NET)}, 'alice', { id: 45001, ts: ${now()}, from: 'alice', text: 'e2r1:queued' });
    var __kicked = []; kickSealedPass = (c, t) => { __kicked.push(t); }; sealedSessionReplaced(${K(NET)}, 'alice')`);
  assert.deepEqual(JSON.parse(p.run('JSON.stringify(__kicked)')), [], 'nothing set aside: no extra pass');
  const rows = Array.from({ length: 600 }, (_, i) => 10000 + i);
  p.context.__rows = rows;
  p.context.__many = rows.map((row, i) => ({ ref: i.toString(16).padStart(32, '0'), emoji: '👍', actor: 'carol', order: 2 ** 40 + 1, remove: false, nick: 'carol', row }));
  p.run(`e2eTargetState = (t) => ({ mode: 'psk' })`);
  await p.run(`sealedRecordPut(${K(NET)}, 'carol', __many, __rows)`);
  const rec = await p.record('carol');
  const removed = rows.filter(row => !Object.values(rec.e).some(v => v[5] === row));
  assert.ok(removed.length > 0);
  assert.deepEqual(removed.filter(row => !p.run(`sealedRecordHasRow(${K(NET)}, 'carol', ${row})`)), [], 'they stay counted as opened (only channels’ can open again)');
});

// codex-rx21: an ignore of a host the log does not keep (here: everyone from one host) keeps the
// chat's Signal messages from being opened from history, as in 0.5.49; the encrypted reactions of
// someone it does not name by nick still open (host masks apply live only). A nick ignore keeps
// both out.
for (const [mask, opens] of [['*!*@spam.example', true], ['alice!*@*', false]]) test(`codex-rx21: missed Signal reactions under the ignore ${mask} ${opens ? 'wait for the messages 0.5.49 leaves locked' : 'stay out'} (real ratchet)`, async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  appFunctions(bob, ['wildcardMatch', 'isIgnored', 'e2eCanRecoverSignalHistory', '_isDMTarget', 'stageLogSignalRecovery']);
  bob.run(`var ignoreList = new Set([${K(mask)}])`);
  const messages = [];
  for (let i = 1; i <= 3; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, messages[1].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  for (let i = 4; i <= 5; i++) messages.push(await send(alice, 'bob', `message ${i}`));
  const base = now() - 3000;
  const lines = messages.map((m, i) => logLine('alice', m.wire, 'privmsg', base + i));
  lines.forEach((line, i) => { line.id = 46000 + i + (i >= 3 ? 1 : 0); });
  const hidden = { id: 46003, ts: base + 3, from: 'alice', text: wire, kind: SEALED };
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...lines, hidden] };
  bob.run(`var __h = takeSealedRows(__ev), __o = registerSealedRows(${K(NET)}, 'alice', __h, null); sealedHistoryStart(${K(NET)}, 'alice');
    stageLogSignalRecovery(${K(NET)}, 'alice', __ev.lines, getBuf(${K(NET)}, 'alice')); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await bob.drain();
  // (Under the host mask its messages stay locked here, as in 0.5.49: the reaction after them waits
  // for them — never opened past their keys, rule 0 — accepted limit. A nick ignore sets it aside.)
  assert.deepEqual(await bob.results(), [], 'nothing opened ahead of the messages');
  if (opens) assert.equal(bob.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.has(${hidden.id}) === true`), true, 'it waits');
  assert.ok(bob.buffers[`${NET}/alice`].every(r => r._dmHistoryState !== 'ready'), 'no message opened from history, as in production');
});

// codex-rx21: IRC's confirmation of a click made before the upgrade (no operation number) comes
// after another browser of the account took the reaction back with a numbered change, which this
// browser read from the shared record: the reaction stays removed.
test('codex-rx21: an unnumbered confirmation from before the upgrade never brings back a reaction a numbered change removed', async () => {
  const s = await addThenRemove();
  const a = s.bob, b = await device(a, s.before, { buffer: a.buffers[`${NET}/alice`] });
  const id = '2c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d6';
  await a.run(`journalReaction(${K(id)}, { encrypted: true, connId: ${K(NET)}, target: 'alice', reference: ${K(s.ref)}, emoji: '🎉', remove: false, msgId: ${s.message.id}, body: 'x' })`);
  await b.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${2 ** 40 + 1}, remove: false, nick: 'bob', own: true }])`);
  await b.run(`sealedRecordPut(${K(NET)}, 'alice', [{ ref: ${K(s.ref)}, emoji: '🎉', actor: '', order: ${2 ** 40 + 2}, remove: true, nick: 'bob', own: true }])`);
  await a.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await a.drain();
  assert.deepEqual(a.shown('alice', s.ref), [], 'removed here (read from the record)');
  await a.run(`settleReactionReceipt(${K(NET)}, { request_id: ${K(id)}, expires_at: 1000 }, true)`);
  await a.drain();
  assert.deepEqual(a.shown('alice', s.ref), [], 'the old confirmation does not bring it back');
  const stored = Object.fromEntries(await a.stored());
  assert.ok(!(stored[K(['sealed-share'])] || []).some(e => e.ref === s.ref && e.emoji === '🎉' && !e.remove), 'nor is it shared again');
});

// codex-rx22: a chat whose shared key was turned off, with more older reactions than its queue
// holds: they cannot be opened now, so they are set aside (to be tried again) and the chat's
// catch-up goes on to its newer messages instead of waiting behind them.
test('codex-rx22: reactions that cannot be opened now never hold a chat’s message catch-up back (shared key turned off)', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear(); sealedFull.clear()`);
  const rows = Array.from({ length: 1100 }, (_, i) => ({ id: 50001 + i, ts: now(), from: 'carol', kind: SEALED,
    text: `e2r1p:${String(i).padStart(16, '0')}.${'C'.repeat(40)}.${now()}.0` }));
  p.context.__rows = rows;
  p.run(`e2eTargetState = () => ({ mode: 'none' });
    var __c = registerSealedRows(${K(NET)}, 'carol', __rows, 51200, true); sealedHistoryStart(${K(NET)}, 'carol')`);
  assert.ok(p.run(`sealedFull.has(reactionLogKey(${K(NET)}, 'carol'))`), 'the queue filled');
  p.sent.length = 0;
  p.run(`sealedHistoryDone(${K(NET)}, 'carol', __c)`);
  await p.drain();
  assert.ok(p.sent.some(f => f.type === 'sync' && f.target === 'carol'), `the catch-up goes on: ${JSON.stringify(p.sent.map(f => f.type))}`);
  assert.ok(p.run(`sealedFailedRows.get(reactionLogKey(${K(NET)}, 'carol'))?.size`) > 0, 'set aside, to be tried again');
  assert.equal(p.run(`sealedRowDone(${K(NET)}, 'carol', 50001)`), false, 'not counted as opened');
  // The key turned on again: they go back in the queue.
  p.run(`e2eTargetState = () => ({ mode: 'psk' }); runSealedPskPass = () => {}; sealedKeysChanged()`);
  assert.ok(p.run(`sealedPendingRows(${K(NET)}, 'carol', 'psk').length`) > 0, 'tried again once a key is there');
});

test('codex-rx22: Signal reactions a chat cannot open now (no session here) never hold its message catch-up back once its queue filled', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear(); sealedFull.clear()`);
  p.context.__rows = Array.from({ length: 1100 }, (_, i) => ({ id: 53001 + i, ts: now(), from: 'dave', kind: SEALED,
    text: `e2r1:${'A'.repeat(87)}.0.${i}.${'B'.repeat(40)}` }));
  p.run(`var __c = registerSealedRows(${K(NET)}, 'dave', __rows, 54200, true); sealedHistoryStart(${K(NET)}, 'dave')`);
  assert.ok(p.run(`sealedFull.has(reactionLogKey(${K(NET)}, 'dave'))`), 'the queue filled');
  p.sent.length = 0;
  p.run(`sealedHistoryDone(${K(NET)}, 'dave', __c)`);
  await p.drain();
  assert.ok(p.sent.some(f => f.type === 'sync' && f.target === 'dave'), `the catch-up goes on: ${JSON.stringify(p.sent.map(f => f.type))}`);
  assert.equal(p.run(`sealedRowDone(${K(NET)}, 'dave', 53001)`), false, 'not counted as opened');
});

// codex-rx22: a shared-key reaction first seen while its sender was ignored opens once they are
// no longer ignored and the history comes again — it was never counted as opened.
test('codex-rx22: a shared-key reaction set aside while its sender was ignored opens after unignoring, when history comes again', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const row = { ...logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED), id: 52001 };
  bob.context.__row = row;
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear();
    isIgnored = n => String(n).toLowerCase() === 'alice';
    var __c = registerSealedRows(${K(NET)}, '#ops', [__row], 52005); sealedHistoryStart(${K(NET)}, '#ops'); sealedHistoryDone(${K(NET)}, '#ops', __c)`);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [], 'not while ignored');
  assert.equal(bob.run(`sealedRowDone(${K(NET)}, '#ops', 52001)`), false, 'not counted as opened');
  bob.run(`isIgnored = () => false;
    var __c2 = registerSealedRows(${K(NET)}, '#ops', [__row], 52005); sealedHistoryStart(${K(NET)}, '#ops'); sealedHistoryDone(${K(NET)}, '#ops', __c2)`);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'opened once no longer ignored');
});

// codex-rx23: a private chat that moved from Signal to a shared key, with more older Signal
// reactions than its queue holds: its Signal pass no longer opens them (the chat's method is
// the shared key), and the one rule (sealedUnstall) sets them aside so the catch-up goes on.
test('codex-rx23: Signal reactions a chat that moved to a shared key no longer opens never hold its message catch-up back', async () => {
  const { bob } = await established();
  withReactions(bob);
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear(); sealedFull.clear();
    e2eTargetState = () => ({ mode: 'psk' })`);
  bob.context.__rows = Array.from({ length: 1100 }, (_, i) => ({ id: 55001 + i, ts: now(), from: 'alice', kind: SEALED,
    text: `e2r1:${'A'.repeat(87)}.0.${i}.${'B'.repeat(40)}` }));
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', __rows, 56200, true); sealedHistoryStart(${K(NET)}, 'alice')`);
  assert.ok(bob.run(`sealedFull.has(reactionLogKey(${K(NET)}, 'alice'))`), 'the queue filled');
  bob.sent.length = 0;
  bob.run(`sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.ok(bob.sent.some(f => f.type === 'sync' && f.target === 'alice'), `the catch-up goes on: ${JSON.stringify(bob.sent.map(f => f.type))}`);
  assert.equal(bob.run(`sealedRowDone(${K(NET)}, 'alice', 55001)`), false, 'not counted as opened');
  assert.ok(bob.run(`sealedFailedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.size`) > 0, 'set aside, to be tried again');
});

// codex-rx23: a chat whose method is now Signal still has its saved shared key for older
// messages — and their reactions open with it, as the messages do.
test('codex-rx23: a missed shared-key reaction opens with the saved key after the chat moved to Signal (real key)', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const row = { ...logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED), id: 57001 };
  bob.context.__row = row;
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear();
    e2eTargetState = () => ({ mode: 'dm' });
    var __c = registerSealedRows(${K(NET)}, '#ops', [__row], 57005); sealedHistoryStart(${K(NET)}, '#ops'); sealedHistoryDone(${K(NET)}, '#ops', __c)`);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
});

// Final review: a Signal reaction from history that the server could not keep (no row) is never
// opened as it comes — it would open ahead of the chat's older messages; a kept copy comes with
// history.
test('final review: a Signal reaction from history with no kept row is not opened as it comes', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(s.rAdd), msg_id: 0, history: true })));
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'not opened');
});

// Final review: an answer's messages are never left out because of reactions, so an answer that
// says `more` (its reactions did not all fit) keeps no message position: the rest of its reactions
// is asked alone — from the newest message this page has, the rows from where they are — and the
// chat's next catch-up goes on from its newest line, as in 0.5.49.
test('final review: an answer whose reactions did not all fit asks the rest of its reactions alone; catch-ups ask as 0.5.49', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFull.clear();
    sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 59000)`);
  p.sent.length = 0;
  p.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], 60000, true, 59000); sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  const next = p.sent.filter(f => f.type === 'sync').at(-1);
  assert.deepEqual([next?.after_id, next?.hidden_after], [60000, 60000], 'the rest of its reactions');
  const frame = JSON.parse(p.run(`JSON.stringify(sealedHistoryFrame({ type: 'sync', conn_id: ${K(NET)}, target: 'alice', after_id: 70000 }))`));
  assert.equal(frame.after_id, 70000, 'the next catch-up from its newest line, as 0.5.49');
});

// codex-rx25: a 0.5.49 browser's (unnumbered) shared-key reaction whose history copy the
// catch-up saw first is still taken once when its live copy comes.
test('codex-rx25: a live unnumbered shared-key reaction is taken although the catch-up skipped its history copy first', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const row = { ...logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 0), true), SEALED), id: 59001 };
  bob.context.__row = row;
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear();
    var __c = registerSealedRows(${K(NET)}, '#ops', [__row], 59005); sealedHistoryStart(${K(NET)}, '#ops'); sealedHistoryDone(${K(NET)}, '#ops', __c)`);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [], 'not from history');
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(row), target: '#ops' })));
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'its live copy is taken');
});

// codex-rx25: a chat that now uses a shared key for new messages still has its Signal session:
// an older Signal reaction (its message readable here) opens with it.
test('codex-rx25: an older Signal reaction opens with the session this browser has after the chat moved to a shared key (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'still readable');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'still readable');
  const ref = await refOf(bob, m.wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const message = { ...logLine('alice', m.wire), id: 58000 };
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(message), text: 'still readable', _dmHistoryState: 'ready', reactionRef: ref }];
  bob.context.__hidden = { id: 58001, ts: now(), from: 'alice', text: wire, kind: SEALED };
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); e2eTargetState = () => ({ mode: 'psk' });
    var __c = registerSealedRows(${K(NET)}, 'alice', [__hidden], 58005); sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(await bob.results(), [58001]);
});

// ═══ Second final review (codex-rxfinal2): ordinary messages exactly as production 7b60c0f ═══
// b HIGH 3: a bouncer's playback out of time order. The 60 Signal messages a history answer opens,
// and the order it opens them in, are 0.5.49's — by IRC time, then id — with no reaction at all.
test('codex-rxfinal2 b-HIGH-3: playback out of time order opens the same 60 messages as 0.5.49, in its order (no reaction at all)', async () => {
  const { bob } = await established();
  withReactions(bob);
  const base = now() - 4000;
  // 70 lines in arrival (log) order; the last 10 are a bouncer's playback, older by their IRC time.
  const lines = Array.from({ length: 70 }, (_, i) => ({ id: 30000 + i, ts: i < 60 ? base + 100 + i : base + (i - 60),
    from: 'alice', text: '[e2edm2]' + 'x'.repeat(40) + i, kind: 'privmsg' }));
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  capturePasses(bob);
  bob.context.__lines = lines;
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map())`);
  await bob.drain();
  const expected = [...lines].sort((a, b) => a.ts - b.ts || a.id - b.id).slice(-60).map(l => l.id);
  assert.deepEqual(passes(bob), [['messages', expected]], 'the newest 60 by IRC time, in that order');
});

// b HIGH 2 / feat MED: the chat's shared reaction record never answers. Its history and its live
// messages are opened all the same; only the reactions wait.
test('codex-rxfinal2 b-HIGH-2: a chat’s messages never wait for its shared reaction record — history or live (real ratchet)', async () => {
  const { alice, bob, lines, hidden } = await longStretch();
  bob.run(`var __rx = _e2eRequestSession; _e2eRequestSession = partner => partner.startsWith('__rx_') ? new Promise(() => {}) : __rx(partner);
    sealedRecordsStale()`);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...lines.slice(75), hidden] };
  bob.run(`var __h = takeSealedRows(__ev), __o = registerSealedRows(${K(NET)}, 'alice', __h, 999999, false, null, null, true); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __ev.lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await Promise.race([bob.drain(), wait(3000)]);
  assert.equal(bob.buffers[`${NET}/alice`].slice(75).filter(r => r._dmHistoryState === 'ready').length, 60, 'its history is opened');
  // A live message of the chat, through the chat's queue.
  const m = await send(alice, 'bob', 'live meanwhile');
  bob.context.__w = m.wire;
  bob.run(`var __live = null; _e2eEnqueue(${K(NET)}, 'alice', async () => { __live = await e2eDecryptIncoming('alice', 'alice', __w,
    { conn_id: ${K(NET)}, live: true, prefix: 'alice!~u@host.example', row: { id: 99001, ts: ${now()} } }); })`);
  await Promise.race([bob.drain(), wait(3000)]);
  assert.equal(bob.run('__live?.plaintext'), 'live meanwhile', 'a live message is not held behind the record');
  assert.deepEqual(bob.shown('alice', await refOf(bob, lines[4].text)), [], 'the reaction waits for its record');
});

// b HIGH 1 / s HIGH: the newest page leaves out a message a bouncer played back (logged among
// its messages, older by its IRC time). The reaction after it (a follow-up of reactions alone)
// never opens ahead of it: the account's other browser, loading that message's page, opens it as
// with 0.5.49 — and this browser opens the reaction once the message is opened (real ratchet).
test('codex-rxfinal2 b-HIGH-1 / s-HIGH: a reaction after a message the newest page left out never opens ahead of it (real ratchet)', async () => {
  const { alice, bob } = await established();
  const desk = withReactions(bob);
  const one = await send(alice, 'bob', 'one'), two = await send(alice, 'bob', 'two'), late = await send(alice, 'bob', 'played back');
  const ref = await refOf(desk, two.wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const base = now() - 600;
  const l1 = logLine('alice', one.wire, 'privmsg', base + 1), l2 = logLine('alice', two.wire, 'privmsg', base + 2);
  const lL = logLine('alice', late.wire, 'privmsg', base - 300), lR = logLine('alice', wire, SEALED, base + 3);
  desk.run(`sealedLive.clear(); sealedInstalled.clear()`);
  desk.buffers[`${NET}/alice`] = [l1, l2].map(signalRow);
  // The newest page: messages one and two; its reactions stop before the message it left out.
  desk.context.__ev = { conn_id: NET, target: 'alice', lines: [l1, l2] };
  desk.run(`var __o = registerSealedRows(${K(NET)}, 'alice', [], ${lL.id - 1}, true, null, null, true, false, ${l1.id}); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __ev.lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  await desk.drain();
  // The follow-up of reactions alone (the server's Sync): the reaction beyond the gap.
  desk.run(`var __f = registerSealedRows(${K(NET)}, 'alice', ${K([lR])}, ${lR.id}, false, ${l2.id}, ${lL.id - 1}); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', [], new Map()); sealedHistoryDone(${K(NET)}, 'alice', __f)`);
  await desk.drain();
  assert.deepEqual(desk.buffers[`${NET}/alice`].map(r => r.text), ['one', 'two']);
  assert.deepEqual(await desk.results(), [], 'the reaction waits');
  // The account's other browser, with the session as this one has it now, loads the older page.
  const phone = await device(desk, desk.session('alice'));
  phone.buffers[`${NET}/alice`] = [signalRow(lL)];
  phone.context.__older = [lL];
  phone.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
  await phone.drain();
  assert.equal(phone.buffers[`${NET}/alice`][0].text, 'played back', 'it opens there, as with 0.5.49');
  // This browser loads it too: then the reaction opens.
  desk.buffers[`${NET}/alice`].unshift(signalRow(lL));
  desk.context.__older = [lL];
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
  await desk.drain();
  assert.equal(desk.buffers[`${NET}/alice`][0].text, 'played back');
  assert.deepEqual(desk.shown('alice', ref), [['👍', ['alice']]], 'then the reaction');
});

// b MED 1: the reactions' background pass (no history answer with it) opens no message: one 0.5.49
// leaves locked by its clock ("in the future" here) stays locked, and the reaction after it waits.
test('codex-rxfinal2 b-MED-1: the reactions’ background pass opens no message; one left locked by the clock stays locked (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'from ahead');
  const ref = await refOf(bob, m.wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const lm = logLine('alice', m.wire, 'privmsg', now() + 600), lr = logLine('alice', wire, SEALED);
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  bob.buffers[`${NET}/alice`] = [signalRow(lm)];
  bob.context.__lines = [lm];
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', ${K([lr])}, 999999, false, null, null, true, false, ${lm.id}); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  bob.run(`kickSealedPass(${K(NET)}, 'alice')`);
  await bob.drain();
  assert.equal(bob.buffers[`${NET}/alice`][0]._dmHistoryState === 'ready', false, 'left locked, as 0.5.49');
  assert.deepEqual(bob.shown('alice', ref), [], 'the reaction waits for it');
});

// ═══ DIFFERENTIAL PROPERTY (codex-rxfinal2): ordinary messages exactly as production 7b60c0f ═══
// Two browsers of bob's take the same random inputs: one runs production 7b60c0f's static/e2e.js,
// reactions.js and app.js parts, the other this build's. Inputs: alice's Signal chain of messages
// and (when on) encrypted reactions; log ids in arrival order with a bouncer's playback (lines
// logged late with their old IRC time); the browser's clock slow, fast or right, moved during the
// run; the chat trusted or not; history answers — newest pages, catch-ups and older pages, each
// with exactly production's messages — and, for this build, their reactions in random parts
// (pages of reactions alone, follow-ups, gaps); live lines; and the chat's shared reaction record
// answering at once, slowly, never, or refusing. The ratchet is a model (one receiving chain:
// its next position, the kept keys of skipped ones, the history rules — and `noSkip`).
// After every input both pages settle; then each must have opened exactly the same messages, in
// the same order (production's, step for step — never later, never one production leaves locked).
// At the end, every message neither opened is still openable on this build — on this browser and,
// from the session the account's browsers share, on any other — wherever it is on production.
const PROD_REF = '7b60c0f';
const prodSource = path => execFileSync('git', ['show', `${PROD_REF}:${path}`], { cwd: new URL('..', import.meta.url), encoding: 'utf8', maxBuffer: 64 << 20 });
const DIFF_SEEDS = process.env.DIFF_SEEDS ? process.env.DIFF_SEEDS.split('-').map(Number) : [1, 3001];
async function differentialPage(engine, reactions, app) {
  const { alice, bob } = await (async () => {
    const alice = await party('alice'), bob = await party('bob', { engine });
    await alice.publish(); await bob.publish();
    await keyAnswer(alice, 'bob', bob.bundle());
    await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));
    const first = await send(alice, 'bob', 'hello bob');
    assert.equal((await receive(bob, 'alice', first.wire)).plaintext, 'hello bob');
    return { alice, bob };
  })();
  void alice;
  withReactions(bob, { reactions, app });
  bob.run(String.raw`
    // The model ratchet: one receiving chain (positions), its next position, the kept keys.
    var __rt = { Nr: 0, skipped: new Set() }, __plain = new Map(), __opened = [], __step = 0;
    _ratchetDecryptInner = async (nick, envelope, opts = {}) => {
      const h = _e2eEnvHeader(envelope), n = h.n, pt = __plain.get(n);
      if (pt === undefined) throw new Error('no such line');
      const commit = async () => { if (opts.beforeCommit && !(await opts.beforeCommit(pt))) throw Object.assign(new Error('not kept'), { sealedNotStored: true }); };
      if (__rt.skipped.has(n)) {
        if (opts.historyCurrent && !opts.historyCurrent()) throw new Error('changed');
        await commit(); __rt.skipped.delete(n); if (opts.reaction) __rt.reactions = (__rt.reactions || 0) + 1; return pt;
      }
      if (opts.historyCurrent && (opts.historyPast || n < __rt.Nr)) throw new Error('gone');
      if (n < __rt.Nr) throw new Error('gone');
      if (opts.noSkip && n !== __rt.Nr) { __rt.waits = (__rt.waits || 0) + 1; throw Object.assign(new Error('wait'), { sealedWait: true }); }
      await commit();
      if (opts.reaction) __rt.reactions = (__rt.reactions || 0) + 1;
      for (let k = __rt.Nr; k < n; k++) __rt.skipped.add(k);
      __rt.Nr = n + 1;
      return pt;
    };
    var __applyHeld = applyHeldDmHistory;
    applyHeldDmHistory = (cid, t, from, wire, plaintext, ...rest) => {
      const row = getBuf(cid, t).find(m => m._dmHistoryWire === wire && m._dmHistoryState !== 'ready');
      const ok = __applyHeld(cid, t, from, wire, plaintext, ...rest);
      if (ok && row) __opened.push([__step, row.id]);
      return ok;
    };`);
  return bob;
}
test(`codex-rxfinal2: DIFFERENTIAL PROPERTY — ordinary messages open as on production ${PROD_REF}: the same ones, in the same order, at the same step; none left unopenable (seeds ${DIFF_SEEDS[0]}..${DIFF_SEEDS[1] - 1})`, async () => {
  const prod = await differentialPage(prodSource('static/e2e.js'), prodSource('static/reactions.js'), prodSource('static/app.js'));
  const mine = await differentialPage(ENGINE, REACTIONS, APP);
  const pages = [prod, mine];
  const realNow = Date.now;
  const D = 'A'.repeat(88), D87 = 'A'.repeat(87);
  const cOf = (seed, n) => Buffer.from(`s${seed}p${n}`.padEnd(32, '.')).toString('base64');
  const dmWire = (seed, n) => '[e2edm2]' + btoa(JSON.stringify({ h: { d: D, p: 0, n }, c: cOf(seed, n) }));
  const rxWire = (seed, n) => `e2r1:${D87}.0.${n}.${Buffer.from(`s${seed}p${n}`.padEnd(32, '.')).toString('base64url')}`;
  const failed = [], stats = { opened: 0, reactions: 0, waits: 0 };
  for (let seed = DIFF_SEEDS[0]; seed < DIFF_SEEDS[1]; seed++) {
    let a = seed * 2654435761 >>> 0;
    const rng = () => { a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
    const R = n => Math.floor(rng() * n);
    const withReactions_ = rng() < 0.75, trusted = rng() < 0.4;
    const recordMode = ['ok', 'slow', 'hang', 'refuse'][R(4)];
    // alice's chain, in the order she wrote it.
    const K_ = 6 + R(22), T0 = Math.floor(realNow() / 1000) - R(900);
    const chain = Array.from({ length: K_ }, (_, n) => ({ n, kind: withReactions_ && n > 0 && rng() < 0.3 ? 'row' : 'msg', ts: T0 + n * 5 }));
    // The order the server logged them in (its ids): a bouncer's playback logs some late.
    const arrival = [], late = [];
    for (const item of chain) {
      if (item.kind === 'msg' && rng() < 0.15) { late.push({ item, after: 1 + R(4) }); continue; }
      arrival.push(item);
      for (const l of late.filter(l => --l.after <= 0)) { arrival.push(l.item); late.splice(late.indexOf(l), 1); }
    }
    arrival.push(...late.map(l => l.item));
    arrival.forEach((item, i) => { item.id = 50000 + i; });
    let clock = [0, -120000, 600000, -3 * 3600000, 2 * 86400000][R(5)];
    for (const p of pages) {
      p.idb.data.clear();
      p.context.__now = () => realNow() + clock;
      p.run(`Date.now = () => __now(); __rt = { Nr: 0, skipped: new Set() }; __plain = new Map(); __opened = []; __step = 0;
        if (typeof reactionHistory !== 'undefined') reactionHistory.clear();
        for (const k of Object.keys(buffers)) delete buffers[k];
        if (typeof sealedRows !== 'undefined') for (const m of [sealedRows, sealedFailed, sealedFailedRows, sealedInstalled, sealedLive, sealedPositions,
          sealedMore, sealedBusy, sealedFull, sealedAsked, sealedSkipPending, sealedAnswerFrom, sealedAnswerStarts, sealedRecords, sealedRecordNames]) m.clear();
        if (typeof _e2eServerSample !== 'undefined') _e2eServerSample = null;
        E2E.state.dm[${K(key('alice'))}] = ${trusted ? '{ on: 1 }' : '{}'};`);
      for (const item of chain) p.run(`__plain.set(${item.n}, ${K(item.kind === 'msg' ? `m${seed}:${item.n}` : '{}')})`);
    }
    // The shared reaction record (only this build reads or writes one).
    mine.context.__acct.records.clear(); mine.context.__acct.clears.clear();
    mine.context.__recordMode = recordMode;
    mine.run(`if (!globalThis.__rxReq) globalThis.__rxReq = _e2eRequestSession;
      _e2eRequestSession = partner => !partner.startsWith('__rx_') || __recordMode === 'ok' ? __rxReq(partner)
        : __recordMode === 'slow' ? new Promise(r => __realSetTimeout(() => r(__rxReq(partner)), 5))
        : __recordMode === 'hang' ? new Promise(() => {}) : Promise.resolve(null);
      __acct.refuse = __recordMode === 'refuse';`);
    // The server: what is logged so far; this page's newest message id.
    let logged = 0, connected = false, lastId = 0, oldest = null;
    const shownIds = new Set();
    const linesOf = items => items.map(it => ({ id: it.id, ts: it.ts, from: 'alice', text: it.kind === 'msg' ? dmWire(seed, it.n) : rxWire(seed, it.n),
      kind: it.kind === 'msg' ? 'privmsg' : SEALED }));
    const loggedItems = () => arrival.slice(0, logged);
    const byTime = (x, y) => x.ts - y.ts || x.id - y.id;
    const answer = (msgs, rows, type) => {
      const lines = linesOf(msgs);
      for (const l of lines) { shownIds.add(l.id); lastId = Math.max(lastId, l.id); if (!oldest || byTime(l, oldest) < 0) oldest = l; }
      const rowLines = linesOf(rows);
      const upto = loggedItems().length ? Math.max(...loggedItems().map(i => i.id)) : 0;
      // (This build's reactions of the answer: what they cover — nothing for an older page, now and
      // then nothing at all (a read cut off) — and whether more of them follow.)
      const covered = type === 'older' || (rows.length && rng() < 0.3) ? 'null' : upto, more = rng() < 0.3;
      for (const p of pages) {
        p.context.__lines = lines; p.context.__rows = rowLines;
        p.run(`(() => {
          const buf = getBuf(${K(NET)}, 'alice');
          for (const l of __lines) if (!buf.some(m => m.id === l.id)) buf.push({ id: l.id, ts: l.ts, from: l.from, kind: 'privmsg', encrypted: true, text: '🔒', _dmHistoryWire: l.text, _dmHistoryState: 'unavailable' });
          buf.sort((x, y) => x.id - y.id);
          const readable = new Map(__lines.filter(l => buf.some(m => m.id === l.id && m._dmHistoryState === 'ready')).map(l => [l, true]));
          const sealed = typeof registerSealedRows === 'function';
          if (sealed) e2eNoteServerTime(${Math.floor(realNow() / 1000)});
          const cover = sealed ? registerSealedRows(${K(NET)}, 'alice', __rows, ${covered}, ${more},
            ${type === 'sync' ? lastId : 'null'}, null, ${type === 'newest'}, false, null, null) : null;
          if (sealed) sealedHistoryStart(${K(NET)}, 'alice');
          e2eStageSignalHistory(${K(NET)}, 'alice', __lines, readable);
          if (sealed) sealedHistoryDone(${K(NET)}, 'alice', cover);
        })()`);
      }
    };
    const rowsFor = () => withReactions_ ? loggedItems().filter(it => it.kind === 'row' && rng() < 0.7) : [];
    const live = async item => {
      for (const p of pages) {
        p.context.__l = linesOf([item])[0];
        if (item.kind === 'msg') {
          p.run(`_e2eEnqueue(${K(NET)}, 'alice', async () => {
            const r = await e2eDecryptIncoming('alice', 'alice', __l.text, { conn_id: ${K(NET)}, live: true, prefix: 'alice!~u@host.example', row: { id: __l.id, ts: __l.ts } });
            const buf = getBuf(${K(NET)}, 'alice'), ok = r?.encrypted && r.plaintext === __plain.get(${item.n});
            if (ok) __opened.push([__step, __l.id]);
            if (!buf.some(m => m.id === __l.id)) buf.push({ id: __l.id, ts: __l.ts, from: 'alice', kind: 'privmsg', encrypted: true, text: ok ? r.plaintext : '🔒',
              _dmHistoryWire: __l.text, _dmHistoryState: ok ? 'ready' : 'unavailable' });
          })`);
        } else {
          p.context.__ev = { conn_id: NET, target: 'alice', from: 'alice', prefix: 'alice!~u@host.example', body: body(p.context.__l.text), own: false, msg_id: item.id, ts: item.ts };
          p.run(`receiveSealedReaction(__ev)`);
        }
      }
      if (item.kind === 'msg') { shownIds.add(item.id); lastId = Math.max(lastId, item.id); }
    };
    const settleBoth = async () => {
      for (let i = 0, idle = 0; i < 200 && idle < 3; i++) {
        await settle(4);
        idle = pages.every(p => p.run('_e2eQueues.size') === 0) ? idle + 1 : 0;
      }
    };
    let problem = null;
    const check = step => {
      const [a, b] = pages.map(p => JSON.parse(p.run('JSON.stringify(__opened)')));
      if (JSON.stringify(a) !== JSON.stringify(b)) problem ||= `step ${step}: production opened ${K(a)}, this build ${K(b)}`;
    };
    // Away: some of the chain is logged before the page loads.
    logged = Math.min(arrival.length, 2 + R(arrival.length));
    const events = 4 + R(10);
    for (let step = 1; step <= events && !problem; step++) {
      for (const p of pages) p.run(`__step = ${step}`);
      const roll = rng();
      if (!shownIds.size || roll < 0.15) {
        const msgs = loggedItems().filter(it => it.kind === 'msg').sort(byTime).slice(-(1 + R(8)));
        answer(msgs.sort((x, y) => x.id - y.id), rowsFor(), 'newest'); connected = true;
      } else if (roll < 0.35) {
        answer(loggedItems().filter(it => it.kind === 'msg' && it.id > lastId), rowsFor(), 'sync');
      } else if (roll < 0.5 && oldest) {
        const msgs = loggedItems().filter(it => it.kind === 'msg' && byTime(it, oldest) < 0).sort(byTime).slice(-(1 + R(6)));
        answer(msgs.sort((x, y) => x.id - y.id), withReactions_ && rng() < 0.5 ? rowsFor() : [], 'older');
      } else if (roll < 0.6 && withReactions_) {
        answer([], rowsFor(), 'sync');   // reactions alone (a follow-up)
      } else if (roll < 0.68) {
        clock = rng() < 0.5 ? 0 : [-120000, 600000][R(2)];
      } else if (logged < arrival.length) {
        const item = arrival[logged++];
        if (connected && rng() < 0.7) await live(item);
      }
      await settleBoth();
      check(step);
    }
    // The end: every message neither page opened is as openable here as on production.
    if (!problem) {
      const [pr, mr] = pages.map(p => JSON.parse(p.run('JSON.stringify({ Nr: __rt.Nr, skipped: [...__rt.skipped] })')));
      const opened = new Set(JSON.parse(prod.run('JSON.stringify(__opened.map(o => o[1]))')));
      for (const item of chain.filter(it => it.kind === 'msg' && !opened.has(it.id))) {
        const here = r => item.n >= r.Nr || r.skipped.includes(item.n);
        if (here(pr) && !here(mr)) { problem = `message ${item.id} (place ${item.n}) unopenable here, openable on production`; break; }
        if (item.n >= pr.Nr && item.n < mr.Nr) { problem = `message ${item.id} (place ${item.n}) passed in the shared session`; break; }
      }
    }
    if (problem) failed.push([seed, problem, { recordMode, trusted, withReactions_, clock }]);
    await settleBoth();
    // (What the run exercised, so a run that opened nothing cannot pass unnoticed.)
    stats.opened += prod.run('__opened.length');
    stats.reactions += mine.run('__rt.reactions || 0');
    stats.waits += mine.run('__rt.waits || 0');
  }
  if (process.env.DIFF_DEBUG) console.log('differential:', stats);
  assert.deepEqual(failed.slice(0, 3), [], `${failed.length} of ${DIFF_SEEDS[1] - DIFF_SEEDS[0]} seeds differ from production`);
  assert.ok(stats.opened > (DIFF_SEEDS[1] - DIFF_SEEDS[0]) && stats.reactions > 0 && stats.waits > 0, `what the run exercised: ${K(stats)}`);
});

// codex-rx26: the method is decided for each row of the pass: an unread Signal message in a
// chat that now uses a shared key stays as it is (as in 0.5.49), and an older Signal reaction in
// the same pass still opens with the session this browser has.
test('codex-rx26: an unread Signal message after a move to a shared key does not keep an older Signal reaction from opening (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m1 = await send(alice, 'bob', 'readable');
  assert.equal((await receive(bob, 'alice', m1.wire)).plaintext, 'readable');
  const ref = await refOf(bob, m1.wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const m2 = await send(alice, 'bob', 'unread here');
  const l1 = { ...logLine('alice', m1.wire), id: 58100 }, l2 = { ...logLine('alice', m2.wire), id: 58102 };
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(l1), text: 'readable', _dmHistoryState: 'ready', reactionRef: ref }, signalRow(l2)];
  bob.context.__hidden = { id: 58101, ts: now(), from: 'alice', text: wire, kind: SEALED };
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); e2eTargetState = () => ({ mode: 'psk' });
    var __c = registerSealedRows(${K(NET)}, 'alice', [__hidden], 58105); sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(await bob.results(), [58101], 'the reaction opens');
  assert.notEqual(bob.buffers[`${NET}/alice`][1]._dmHistoryState, 'ready', 'the message stays as it is, as in 0.5.49');
});

// codex-rx27: two history answers overlap and the later one is put in the page first: a
// reaction it holds waits until the earlier answer's older messages are handled — every older
// Signal message still opens, and so does the reaction (real ratchet).
test('codex-rx27: a reaction of a later overlapping answer put in the page first never leaves older Signal messages locked (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const messages = [];
  for (let i = 0; i < 10; i++) messages.push(await send(alice, 'bob', `m${i}`));
  const ref = await refOf(bob, messages[2].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  for (let i = 10; i < 15; i++) messages.push(await send(alice, 'bob', `m${i}`));
  const base = now() - 3000;
  const lines = messages.map((m, i) => ({ ...logLine('alice', m.wire, 'privmsg', base + i), id: 61000 + i + (i >= 10 ? 1 : 0) }));
  const hidden = { id: 61010, ts: base + 10, from: 'alice', text: wire, kind: SEALED };
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 61020)`);
  const answer = (msgs, rows) => { bob.context.__ev = { conn_id: NET, target: 'alice', lines: [...msgs, ...rows] };
    return bob.run(`(() => { const h = takeSealedRows(__ev); registerSealedRows(${K(NET)}, 'alice', h, null); sealedHistoryStart(${K(NET)}, 'alice'); return __ev; })()`); };
  const stage = ev => { bob.context.__l = ev.lines; bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map()); sealedHistoryDone(${K(NET)}, 'alice')`); };
  const earlier = answer(lines.slice(0, 7), []), later = answer(lines.slice(5), [hidden]);
  stage(later);
  await bob.drain();
  stage(earlier);
  await bob.drain();
  assert.deepEqual(bob.buffers[`${NET}/alice`].filter(r => r._dmHistoryState !== 'ready').map(r => r.id), [], 'every message opens');
  assert.deepEqual(await bob.results(), [61010], 'and the reaction');
});

// codex-rx27: someone adds, then removes an emoji in this version (numbered), then adds it again
// from 0.5.49 (no number, live): the chip is back — changes come in the order they came — and a
// delayed copy of the numbered removal does not take it away again.
test('codex-rx27: a live re-add from 0.5.49 after a numbered removal shows; a delayed numbered copy does not undo it', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear()`);
  const deliver = async (text, id) => {
    const row = { ...logLine('alice', await sealShared(alice, text, true), SEALED), id };
    bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(row), target: '#ops' })));
    await bob.drain();
  };
  await deliver(reaction(ref, 4, 0, 1), 59101);
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'added');
  await deliver(reaction(ref, 4, 1, 2), 59102);
  assert.deepEqual(bob.shown('#ops', ref), [], 'removed');
  await deliver(reaction(ref, 4, 0, 0), 59103);
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'added again from 0.5.49');
  await deliver(reaction(ref, 4, 1, 2), 59104);
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'a delayed copy of the numbered removal changes nothing');
  // Another browser of the account learns it from the chat's shared record.
  const other = await device(bob, null);
  other.buffers[`${NET}/#ops`] = structuredClone(bob.buffers[`${NET}/#ops`]);
  await other.run(`sealedRecordLoad(${K(NET)}, '#ops')`);
  await other.drain();
  assert.deepEqual(other.shown('#ops', ref), [['🔥', ['alice']]], 'the account’s other browser too');
});

// codex-rx28: our own reaction made just now on an older browser of this account (0.5.49: no
// number, no shared record) in a shared-key chat shows on the account's browsers that get its
// echo, as in 0.5.49 — also after our own numbered removal on an updated browser.
test('codex-rx28: our own live reaction from an older browser of the account shows on the account’s browsers, also after a numbered removal', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const older = withReactions(await party('bob'));
  await shareKeyOf(bob, older);
  bob.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear()`);
  // Earlier on an updated browser of the account: added, then taken back (numbered).
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', [{ ref: ${K(ref)}, emoji: '🔥', actor: '', order: ${2 ** 40 + 1}, remove: false, nick: 'bob', own: true }])`);
  await bob.run(`sealedRecordPut(${K(NET)}, '#ops', [{ ref: ${K(ref)}, emoji: '🔥', actor: '', order: ${2 ** 40 + 2}, remove: true, nick: 'bob', own: true }])`);
  await bob.run(`sealedRecordLoad(${K(NET)}, '#ops')`);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [], 'taken back');
  // Now added again on the older browser: its echo reaches this one, live.
  older.context.__t = reaction(ref, 4, 0, 0);
  const wire = await older.run(`channelEncrypt(${K(SLOT)}, __t, 'bob', true, ${K(NET)})`);
  const echo = K({ conn_id: NET, target: '#ops', from: 'bob', prefix: 'bob!~u@host.example', body: body(wire), own: true, ts: now() });
  const other = await device(bob, null);
  await shareKeyOf(bob, other);
  other.run(`var __seenPsk = new Set(); _e2ePskAdmitLive = async id => __seenPsk.has(id) ? 'duplicate' : (__seenPsk.add(id), 'accepted');`);
  other.buffers[`${NET}/#ops`] = structuredClone(bob.buffers[`${NET}/#ops`]);
  await other.run(`sealedRecordLoad(${K(NET)}, '#ops')`);
  await other.drain();
  for (const p of [bob, other]) { p.run(`receiveSealedReaction(__ev)`.replace('__ev', echo)); await p.drain(); }
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['']]], 'shown here');
  assert.deepEqual(other.shown('#ops', ref), [['🔥', ['']]], 'and on the account’s other browser that gets the echo');
});

// codex-rx28: a reaction made while this account's browsers were away, then a newer message
// opened live on the desktop (past the reaction: its key is kept on the desktop only). The
// desktop catches the chat's reactions up at once and opens it with that key; the phone, whose
// session moved on without it, shows it from the chat's record.
test('codex-rx28: a missed Signal reaction skipped by a newer live message is opened at once by that browser and reaches the account’s other one (real ratchet)', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${s.message.id})`);
  const m2 = await send(s.alice, 'bob', 'later');
  desk.sent.length = 0;
  assert.equal((await receive(desk, 'alice', m2.wire)).plaintext, 'later', 'the newer message opens at once');
  const asked = desk.sent.find(f => f.type === 'sync' && f.target === 'alice');
  assert.ok(asked, `the chat's reactions are caught up at once: ${JSON.stringify(desk.sent.map(f => f.type))}`);
  // Its answer: the reaction (its row after the message it is about).
  const row = { ...s.rAdd, id: s.message.id + 1 };
  desk.context.__row = row;
  desk.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [__row], ${s.message.id + 5}, false, ${asked.after_id}, ${asked.hidden_after});
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [['👍', ['alice']]], 'opened with the kept key');
  const phone = await device(desk, desk.session('alice'), { buffer: desk.buffers[`${NET}/alice`] });
  await phone.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await phone.drain();
  assert.deepEqual(phone.shown('alice', s.ref), [['👍', ['alice']]], 'the account’s other browser shows it from the record');
});

// codex-rx29: the same, when the newer message is opened by the Messages inbox's preview (the
// chat's history is not in the page): the desktop asks for the chat's newest page at once, its
// pass opens the reaction with the kept key, and the phone shows it from the record.
test('codex-rx29: a missed Signal reaction skipped by an inbox preview is opened at once by that browser and reaches the account’s other one (real ratchet)', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); var _historyLoaded = new Set();`);
  const m2 = await send(s.alice, 'bob', 'later');
  const l2 = { ...logLine('alice', m2.wire), id: s.message.id + 2 };
  // The inbox preview: the chat's newest line alone, opened by its history pass.
  desk.buffers[`${NET}/alice`] = [{ ...signalRow(l2), _msgsPreview: true }];
  desk.context.__l = [l2];
  desk.sent.length = 0;
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map())`);
  await desk.drain();
  assert.equal(desk.buffers[`${NET}/alice`][0]._dmHistoryState, 'ready', 'the preview opens, as before');
  const asked = desk.sent.find(f => f.type === 'get_logs' && f.target === 'alice');
  assert.ok(asked, `the chat is caught up at once: ${JSON.stringify(desk.sent.map(f => f.type))}`);
  // Its newest page: the messages and the reaction (its row after the message it is about).
  const message = { ...s.message };
  desk.buffers[`${NET}/alice`] = [{ ...signalRow(message), text: 'pizza tonight?', _dmHistoryState: 'ready', reactionRef: s.ref },
    { ...signalRow(l2), text: 'later', _dmHistoryState: 'ready' }];
  desk.context.__row = { ...s.rAdd, id: s.message.id + 1 };
  desk.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [__row], ${s.message.id + 5}, false, null, null, true, false, ${s.message.id});
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [['👍', ['alice']]], 'opened with the kept key');
  const phone = await device(desk, desk.session('alice'), { buffer: desk.buffers[`${NET}/alice`] });
  await phone.run(`sealedRecordLoad(${K(NET)}, 'alice')`);
  await phone.drain();
  assert.deepEqual(phone.shown('alice', s.ref), [['👍', ['alice']]], 'the account’s other browser shows it from the record');
});

// codex-rx30: the one rule — any path that opens a Signal message past keys it skips catches the
// chat's reactions up: also a replayed message (a bouncer's), not only a live one.
test('codex-rx30: a replayed Signal message that skips a reaction catches the chat’s reactions up too (real ratchet)', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); if (typeof sealedSkipPending !== 'undefined') sealedSkipPending.clear(); sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), ${s.message.id})`);
  const m2 = await send(s.alice, 'bob', 'replayed later');
  desk.sent.length = 0;
  assert.equal((await receive(desk, 'alice', m2.wire, { live: false })).plaintext, 'replayed later');
  assert.ok(desk.sent.some(f => f.type === 'sync' && f.target === 'alice'), `caught up: ${JSON.stringify(desk.sent.map(f => f.type))}`);
});

// codex-rx30: the catch-up an inbox preview asked for stays pending until a history answer of the
// chat is in the page: a connection that dropped before the answer asks again after the reconnect
// (once per connection), and not after the answer came.
test('codex-rx30: a skipped-key catch-up cut off by a reconnect is asked again, once, until its answer is in the page', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); if (typeof sealedSkipPending !== 'undefined') sealedSkipPending.clear(); var _historyLoaded = new Set();`);
  const m2 = await send(s.alice, 'bob', 'later');
  const l2 = { ...logLine('alice', m2.wire), id: s.message.id + 2 };
  desk.buffers[`${NET}/alice`] = [{ ...signalRow(l2), _msgsPreview: true }];
  desk.context.__l = [l2];
  desk.sent.length = 0;
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map())`);
  await desk.drain();
  const asks = () => desk.sent.filter(f => f.type === 'get_logs' && f.target === 'alice').length;
  assert.equal(asks(), 1, 'asked');
  desk.run(`sealedCatchUpSkipped(${K(NET)}, 'alice')`);
  assert.equal(asks(), 1, 'once per connection');
  // The connection drops before the answer; after the reconnect it is asked again.
  desk.run(`ws = { readyState: 1 }`);
  await desk.run(`retrySealedReactions()`);
  await desk.drain();
  assert.equal(asks(), 2, 'asked again after the reconnect');
  // Its answer is in the page: done; another reconnect asks nothing.
  desk.context.__req = desk.sent.filter(f => f.type === 'get_logs' && f.target === 'alice').at(-1).req;
  desk.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], ${s.message.id + 5}, false, null, null, true, false, ${s.message.id}, __req);
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c); ws = { readyState: 1 }`);
  await desk.run(`retrySealedReactions()`);
  await desk.drain();
  assert.equal(asks(), 2, 'not after its answer came');
});

// codex-rx31: an answer that is not the one asked for — here a catch-up from elsewhere on the
// same connection — leaves the skipped-key catch-up pending; it is asked again after a reconnect.
test('codex-rx31: another history answer does not end a pending skipped-key catch-up', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedSkipPending.clear(); var _historyLoaded = new Set();`);
  const m2 = await send(s.alice, 'bob', 'later');
  const l2 = { ...logLine('alice', m2.wire), id: s.message.id + 2 };
  desk.buffers[`${NET}/alice`] = [{ ...signalRow(l2), _msgsPreview: true }];
  desk.context.__l = [l2];
  desk.sent.length = 0;
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map())`);
  await desk.drain();
  const asks = () => desk.sent.filter(f => f.type === 'get_logs' && f.target === 'alice').length;
  assert.equal(asks(), 1);
  // Another answer of the chat (a catch-up from elsewhere, not a newest page) on the same connection.
  desk.run(`var __o = registerSealedRows(${K(NET)}, 'alice', [], ${s.message.id + 9}, false, ${s.message.id + 5}, ${s.message.id + 5});
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  assert.ok(desk.run(`sealedSkipPending.has(bk(${K(NET)}, 'alice'))`), 'still pending');
  desk.run(`ws = { readyState: 1 }`);
  await desk.run(`retrySealedReactions()`);
  await desk.drain();
  assert.equal(asks(), 2, 'asked again after the reconnect');
});

// codex-rx32: only the answer to the skipped-key catch-up's own request ends it — a delayed
// answer of another request of the chat, however much it covers, does not — and an unlock (the
// vault was locked meanwhile, on another device) asks it again.
test('codex-rx32: a skipped-key catch-up ends only with the answer to its own request, and is asked again after an unlock', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedSkipPending.clear(); var _historyLoaded = new Set();`);
  const m2 = await send(s.alice, 'bob', 'later');
  const l2 = { ...logLine('alice', m2.wire), id: s.message.id + 2 };
  desk.buffers[`${NET}/alice`] = [{ ...signalRow(l2), _msgsPreview: true }];
  desk.context.__l = [l2];
  desk.sent.length = 0;
  desk.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __l, new Map())`);
  await desk.drain();
  // (Its newest page first; a catch-up from what the page holds once it holds some.)
  const asked = () => desk.sent.filter(f => (f.type === 'get_logs' || f.type === 'sync') && f.target === 'alice' && !String(f.req).startsWith('rxq'));
  assert.equal(asked().length, 1, 'asked');
  const own = asked()[0].req;
  assert.equal(typeof own, 'string', 'with its own request id');
  // A delayed newest page of the chat, asked before (another request), on the same connection.
  desk.run(`var __o = registerSealedRows(${K(NET)}, 'alice', [], ${s.message.id + 1}, false, null, null, true, false, ${s.message.id}, 'h41');
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __o)`);
  assert.ok(desk.run(`sealedSkipPending.has(bk(${K(NET)}, 'alice'))`), 'still pending after another answer');
  // The vault is locked and unlocked again (same connection): asked again, under a new id.
  desk.run(`E2E._lockGen++`);
  await desk.run(`retrySealedReactions()`);
  await desk.drain();
  assert.equal(asked().length, 2, 'asked again after the unlock');
  const again = asked()[1].req;
  assert.ok(typeof again === 'string' && again !== own, 'a new request id');
  // The answer to the first request (it came late): not the current one.
  desk.run(`var __a = registerSealedRows(${K(NET)}, 'alice', [], ${s.message.id + 5}, false, null, null, true, false, ${s.message.id}, ${K(own)});
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __a)`);
  assert.ok(desk.run(`sealedSkipPending.has(bk(${K(NET)}, 'alice'))`), 'pending until the answer to the current request');
  desk.run(`var __b = registerSealedRows(${K(NET)}, 'alice', [], ${s.message.id + 5}, false, null, null, true, false, ${s.message.id}, ${K(again)});
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __b)`);
  assert.equal(desk.run(`sealedSkipPending.has(bk(${K(NET)}, 'alice'))`), false, 'done with its answer');
});

// codex-rx32/34: a catch-up whose read the server cut off covers nothing. The chat no longer
// counts as caught up: a newer live reaction never moves its position past the rows it missed,
// and its next catch-up — from a live reaction, a reconnect, a reload — goes from where it was:
// its reactions' position, or its messages' when those are caught up only partly (codex-rx34:
// no retry of its own, accepted limit).
test('codex-rx32: a catch-up cut off by a vault lock leaves the chat to its next catch-up, from where it was', async () => {
  const s = await addThenRemove();
  const p = s.bob;
  const RK = `reactionLogKey(${K(NET)}, 'alice')`, BK = `bk(${K(NET)}, 'alice')`;
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedMore.clear(); sealedBusy.clear(); sealedAsked.clear(); sealedFull.clear();
    _pendingSyncs.clear(); _pendingLogs.clear(); sealedSkipPending.clear(); var _historyLoaded = new Set();
    sealedLive.set(${RK}, ws); sealedInstalled.set(${RK}, 70000)`);
  assert.equal(p.run(`sealedCaughtUp(${K(NET)}, 'alice')`), true, 'caught up');
  // A catch-up of this page (its request id) answered with nothing covered.
  p.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], null, false, null, null, false, false, null, 'rxq900');
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  assert.equal(p.run(`sealedCaughtUp(${K(NET)}, 'alice')`), false, 'not caught up after it');
  // Its next catch-up: from its reactions' position.
  p.sent.length = 0;
  p.run(`sealedAsk(${K(NET)}, 'alice')`);
  const syncs = () => p.sent.filter(f => f.type === 'sync' && f.target === 'alice');
  assert.equal(syncs().length, 1);
  assert.equal(syncs()[0].after_id, 70000, 'from its reactions’ position');
  // Its messages' catch-ups ask as 0.5.49 (from the newest line).
  const f = JSON.parse(p.run(`JSON.stringify(sealedHistoryFrame({ type: 'sync', conn_id: ${K(NET)}, target: 'alice', after_id: 72000 }))`));
  assert.equal(f.after_id, 72000, 'as 0.5.49');
  // Another source's answer (no request id of this page) is not one of its catch-ups.
  p.run(`sealedLive.set(${RK}, ws); var __e = registerSealedRows(${K(NET)}, 'alice', [], null, false, null, null, false, false, null, null);
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __e)`);
  assert.equal(p.run(`sealedLive.get(${RK}) === ws`), true, 'still caught up');
});

// codex-rx32: in the private Signal chat with the user named "status", the history pass checks how
// far THAT window's messages have loaded (not the network's console): a reaction after where they
// are caught up to waits.
test('codex-rx32: the private chat with "status" opens no reaction past where its messages are caught up to', async () => {
  const status = await party('status'), bob = await party('bob');
  await status.publish(); await bob.publish();
  await keyAnswer(status, 'bob', bob.bundle());
  await receive(bob, 'status', offerWire(offerOf(status, 'bob')));
  const first = await send(status, 'bob', 'hello from status');
  assert.equal((await receive(bob, 'status', first.wire)).plaintext, 'hello from status');
  const reply = await send(bob, 'status', 'hello status');
  assert.equal((await receive(status, 'bob', reply.wire)).plaintext, 'hello status');
  withReactions(bob);
  bob.run(`_dmTarget = t => String(t).toLowerCase() === 'status' ? '\\u200bstatus' : t; _e2eRealTarget = t => t === '\\u200bstatus' ? 'status' : t;`);
  const QUERY = '​status';
  const messages = [];
  for (let i = 1; i <= 3; i++) messages.push(await send(status, 'bob', `query ${i}`));
  withReactions(status);
  const ref = await refOf(bob, messages[0].wire);
  status.context.__r = reaction(ref, 7);
  const wire = await status.run(`e2eEncryptReaction('bob', __r, ${K(NET)}, 'dm')`);
  const lines = messages.map(m => logLine('status', m.wire));
  const r = logLine('status', wire, SEALED);
  // (Logged after the first message: within the answer's messages.)
  const first0 = lines[0].id;
  r.id = first0 + 1; lines[1].id = first0 + 2; lines[2].id = first0 + 3;
  bob.buffers[`${NET}/${QUERY}`] = lines.map(signalRow);
  bob.buffers[`${NET}/status`] = [{ id: 1, ts: now(), from: '*', text: 'server line', kind: 'notice' }];
  // The window's messages are caught up only to its first one (an unfinished catch-up).
  bob.run(`if (typeof sealedMsgPos !== 'undefined') sealedMsgPos.set(bk(${K(NET)}, ${K(QUERY)}), { pos: ${lines[0].id}, req: null, ws: null, at: 0 })`);
  bob.run(`var __c = registerSealedRows(${K(NET)}, ${K(QUERY)}, ${K([r])}, 999999); sealedHistoryStart(${K(NET)}, ${K(QUERY)})`);
  bob.context.__lines = lines;
  // (The pass names the person, "status", as the history of their window does.)
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'status', __lines, new Map()); sealedHistoryDone(${K(NET)}, ${K(QUERY)}, __c)`);
  await bob.drain();
  assert.deepEqual(bob.shown(QUERY, ref), [], 'the reaction waits for the messages before it');
});

// codex-rx33: the newest change of each emoji is remembered apart from the 20 shown: after 20
// other emoji were added and removed on a message, an older copy of a removed emoji's add (the
// chat's shared record catching up) does not bring its chip back.
test('codex-rx33: a removed emoji stays removed after 20 other emoji came and went on the message', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const others = ['😀', '😃', '😄', '😁', '😆', '😅', '😂', '🤣', '😊', '😇', '🙂', '🙃', '😉', '😌', '😍', '🥰', '😘', '😗', '😙', '😚'];
  const op = (emoji, order, remove) => desk.run(`applySealedOps(${K(NET)}, 'alice', [{ row: 0, ref: ${K(s.ref)}, emoji: ${K(emoji)}, actor: 'alice', order: ${order}, remove: ${remove}, from: 'alice' }], null, [])`);
  for (const e of others) { await op(e, N40 + 1, false); await op(e, N40 + 2, true); }
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'all 20 came and went');
  await op('🎉', N40 + 1, false);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [['🎉', ['alice']]]);
  await op('🎉', N40 + 2, true);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'removed');
  // An older copy of its add (the shared record catching up).
  await op('🎉', N40 + 1, false);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'it stays removed');
});

// codex-rx33: a catch-up the server cut off (the vault was locked while it read) brought nothing:
// the chat's catch-ups go on from where it was asked — not from a newer live line, also after a
// reconnect — until an answer covers it.
test('codex-rx33 / rule 0: a catch-up cut off by a lock keeps its messages as read (as 0.5.49) and covers none of its reactions', async () => {
  const s = await addThenRemove();
  const p = s.bob;
  const RK = `reactionLogKey(${K(NET)}, 'alice')`;
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedMore.clear(); sealedBusy.clear(); sealedAsked.clear(); sealedFull.clear();
    _pendingSyncs.clear(); _pendingLogs.clear(); sealedSkipPending.clear(); var _historyLoaded = new Set();
    sealedLive.set(${RK}, ws); sealedInstalled.set(${RK}, 70000)`);
  // The server's answer to a catch-up read across a lock: its messages, no rows, covering nothing.
  p.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], null, false, null, null, false, false, null, 'rxq77');
    sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  assert.equal(p.run(`sealedCaughtUp(${K(NET)}, 'alice')`), false, 'its reactions are not counted as caught up');
  assert.equal(p.run(`sealedInstalled.get(${RK})`), 70000, 'nor its position moved');
  const frame = after => JSON.parse(p.run(`JSON.stringify(sealedHistoryFrame({ type: 'sync', conn_id: ${K(NET)}, target: 'alice', after_id: ${after} }))`));
  assert.equal(frame(72000).after_id, 72000, 'the next catch-up of messages asks as 0.5.49');
});

// codex-rx34: a message's state keeps more than the 20 emoji it shows: a catch-up that brings a
// new emoji's add before the removal of one of the 20 shown leaves 20 shown, the new one too.
test('codex-rx34: a catch-up that replaces one of 20 shown emoji shows the new one, whatever order it brings them in', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const twenty = ['😀', '😃', '😄', '😁', '😆', '😅', '😂', '🤣', '😊', '😇', '🙂', '🙃', '😉', '😌', '😍', '🥰', '😘', '😗', '😙', '😚'];
  const op = (emoji, order, remove) => ({ row: 0, ref: s.ref, emoji, actor: 'alice', order, remove, from: 'alice' });
  for (const e of twenty) await desk.run(`applySealedOps(${K(NET)}, 'alice', ${K([op(e, N40 + 1, false)])}, null, [])`);
  await desk.drain();
  assert.equal(desk.shown('alice', s.ref).length, 20);
  await desk.run(`applySealedOps(${K(NET)}, 'alice', ${K([op('🎉', N40 + 1, false), op(twenty[0], N40 + 2, true)])}, null, [])`);
  await desk.drain();
  const shown = desk.shown('alice', s.ref).map(([e]) => e);
  assert.equal(shown.length, 20, `20 shown: ${shown}`);
  assert.ok(shown.includes('🎉') && !shown.includes(twenty[0]), `the new one instead of the removed one: ${shown}`);
});

// codex-rx34: a Clear History learnt while encryption is locked here is kept with its position:
// at the unlock, what is at or below it goes — and what came after it (saved meanwhile by another
// tab, or our own change waiting to be passed on) stays.
test('codex-rx34: a Clear History kept while encryption is locked here keeps what came after it', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const share = (id, ref) => ({ connId: NET, target: 'alice', id, ref, emoji: '👍', remove: false, order: N40 + 1, nick: 'bob' });
  desk.context.__share = [share(100, 'a'.repeat(32)), share(200, 'b'.repeat(32))];
  await desk.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, records => {
      records.set(reactionHistoryKey(${K(NET)}, 'alice', 100), { reference: ${K('a'.repeat(32))}, entries: [['👍', [['alice', 'alice']]]] });
      records.set(reactionHistoryKey(${K(NET)}, 'alice', 200), { reference: ${K('b'.repeat(32))}, entries: [['👍', [['alice', 'alice']]]] });
      records.set(SEALED_SHARE_KEY, __share);
    }); })()`);
  desk.run('globalThis.__key = E2E.e2eEncKey; E2E.e2eEncKey = null; E2E.keyReady = false; clearEncryptedChatReactions();');
  desk.run(`forgetSavedReactions(${K(NET)}, 'alice', 150)`);
  await desk.drain();
  desk.run('E2E.e2eEncKey = globalThis.__key; E2E.keyReady = true;');
  const stored = Object.fromEntries(await desk.stored());
  assert.ok(!stored[K([NET, 'alice', 100])], 'the message before the clear loses its reactions');
  assert.ok(stored[K([NET, 'alice', 200])], 'the one after it keeps them');
  const ids = (stored[desk.run('SEALED_SHARE_KEY')] || []).map(e => e.id);
  assert.deepEqual(ids, [200], 'our change after the clear still waits to be passed on');
});

// Accepted limit (codex-rx34): the private chat with the user named "status" has no reaction
// catch-up — its history answers never cover anything, so it never gets a catch-up position,
// and a skipped Signal key there asks for nothing (its reactions are live only, as in 0.5.49).
test('codex-rx34: the private chat with "status" gets no catch-up position and no skipped-key catch-up', async () => {
  const s = await addThenRemove();
  const p = s.bob;
  p.run(`_dmTarget = t => String(t).toLowerCase() === 'status' ? '\\u200bstatus' : t; sealedSkipPending.clear()`);
  const f = JSON.parse(p.run(`JSON.stringify(sealedHistoryFrame({ type: 'sync', conn_id: ${K(NET)}, target: '\\u200bstatus', after_id: 5 }))`));
  assert.equal(f.after_id, 5, 'asked as 0.5.49');
  p.sent.length = 0;
  p.run(`sealedCatchUpSkipped(${K(NET)}, 'status')`);
  await p.drain();
  assert.equal(p.sent.filter(f => f.type === 'sync' || f.type === 'get_logs').length, 0, 'nothing asked');
  assert.equal(p.run(`sealedSkipPending.size`), 0);
});

// codex-rx35: a Clear History up to a position keeps what waits here from after it also when its
// message is not in the page: a pending change and a waiting copy go by their own row then.
test('codex-rx35: a Clear History keeps pending changes and waiting copies made after it whose message is not here', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const share = (chat, row) => ({ connId: NET, target: chat, id: 0, row, own: false, actor: chat, ref: 'c'.repeat(32), emoji: '👍', remove: false, order: N40 + 1, nick: chat });
  const wait = row => ({ ref: 'c'.repeat(32), emoji: '👍', actor: 'x', order: N40 + 1, remove: false, from: 'x', row });
  desk.context.__share = [share('alice', 100), share('alice', 200), share('carol', 100), share('carol', 200)];
  desk.context.__wait = [wait(100), wait(200)];
  await desk.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, records => {
      records.set(SEALED_SHARE_KEY, __share);
      records.set(sealedWaitKey(${K(NET)}, 'alice'), __wait);
      records.set(sealedWaitKey(${K(NET)}, 'carol'), __wait);
    }); })()`);
  // carol's chat is cleared here (encryption open); alice's while it is locked.
  await desk.run(`sealedPurgeCleared(${K(NET)}, 'carol', 150)`);
  desk.run('globalThis.__key = E2E.e2eEncKey; E2E.e2eEncKey = null; E2E.keyReady = false; clearEncryptedChatReactions();');
  desk.run(`forgetSavedReactions(${K(NET)}, 'alice', 150)`);
  await desk.drain();
  desk.run('E2E.e2eEncKey = globalThis.__key; E2E.keyReady = true;');
  const stored = Object.fromEntries(await desk.stored());
  const shared = (stored[desk.run('SEALED_SHARE_KEY')] || []).map(e => `${e.target}:${e.row}`).sort();
  assert.deepEqual(shared, ['alice:200', 'carol:200'], 'the pending changes after the clear stay');
  for (const chat of ['alice', 'carol']) {
    const waiting = (stored[desk.run(`sealedWaitKey(${K(NET)}, ${K(chat)})`)] || []).map(w => w.row);
    assert.deepEqual(waiting, [200], `${chat}: the waiting copy after the clear stays`);
  }
});

// codex-rx35: which 20 of more different emoji a message shows is one rule of its state — the
// same on every browser, whatever order the changes came in.
test('codex-rx35: the 20 chips shown are the same whatever order the emoji came in', async () => {
  const p = withReactions(await party('bob'));
  const emoji = ['😀', '😃', '😄', '😁', '😆', '😅', '😂', '🤣', '😊', '😇', '🙂', '🙃', '😉', '😌', '😍', '🥰', '😘', '😗', '😙', '😚', '🎉'];
  p.context.__a = emoji;
  p.context.__b = [...emoji.slice(1), emoji[0]];
  const shown = order => JSON.parse(p.run(`JSON.stringify(typeof reactionChipsShown === 'function'
    ? reactionChipsShown(new Map(${order}.map(e => [e, new Map([['x', 'x']])]))).map(([e]) => e).sort()
    : ${order}.slice(0, 20).sort())`));
  assert.deepEqual(shown('__a'), shown('__b'), 'one set');
  assert.equal(shown('__a').length, 20);
});

// Accepted limit (codex-rx35): the private chat with the user named "status" goes through
// 0.5.49's live reaction handling — no number claimed in a shared record when sending (nor one
// sent), and no shared record read for it.
test('codex-rx35: the private chat with "status" sends and reads its reactions with no shared record', async () => {
  const s = await addThenRemove();
  const p = s.bob;
  const QUERY = '​status';
  p.run(`_dmTarget = t => String(t).toLowerCase() === 'status' ? '\\u200bstatus' : t; _e2eRealTarget = t => t === '\\u200bstatus' ? 'status' : t;
    var __reserved = 0, __pts = []; sealedReserveSeq = async () => { __reserved++; return 1; };
    e2eEncryptReaction = async (t, pt) => { __pts.push(pt); throw new Error('stop'); }; showToast = () => {}; encryptionDeviceLocked = () => false;
    e2eTargetState = () => ({ mode: 'psk' });`);
  p.buffers[`${NET}/${QUERY}`] = [{ id: 4242, ts: now(), from: 'status', kind: 'privmsg', encrypted: true, text: 'hi', _pskHistoryState: 'ready', reactionRef: 'd'.repeat(32) }];
  await p.run(`sendChatReaction(${K(NET)}, ${K(QUERY)}, ${K('d'.repeat(32))}, '👍', false, true, 4242)`);
  assert.equal(p.run('__reserved'), 0, 'no number claimed in a shared record');
  const pts = JSON.parse(p.run('JSON.stringify(__pts)'));
  assert.equal(pts.length, 1, 'sent');
  assert.equal(JSON.parse(pts[0]).s, undefined, 'with no number, as 0.5.49');
  p.frames.length = 0;
  assert.equal(await p.run(`sealedRecordLoad(${K(NET)}, ${K(QUERY)}, true)`), null, 'no shared record read');
  assert.equal(p.frames.filter(f => /e2e/.test(f.type || '')).length, 0, 'nothing asked of the server');
});

// codex-rx36: a reaction kept while we were away by someone using the nick we have now is theirs
// (the server keeps rows only of reactions that were not ours when they came): it opens and
// shows as theirs, never set aside as if it were ours.
test('codex-rx36: a reaction from a nick that is ours now, kept while we were away, opens as theirs', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  // bob came back as "alice" (the other alice left meanwhile).
  bob.run(`networks[0].nick = 'alice'; networks[0].config.nick = 'alice'; getNick = () => 'alice'`);
  assert.equal(bob.run(`getNick(${K(NET)})`), 'alice');
  const row = logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED);
  bob.answer('#ops', [row]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'shown as theirs');
});

// codex-rx37: a live Signal reaction that comes while the chat is catching up is queued with the
// server's word that it is live; it opens when the catch-up reaches it, whatever this browser's
// clock says (here two minutes behind the server's).
test('codex-rx37: a live Signal reaction queued during a catch-up opens with it, whatever this browser’s clock says', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedAsked.clear();
    Date.now = (n => () => n() - 120000)(Date.now)`);
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'waits for the catch-up');
  desk.answer('alice', []);
  await desk.drain();
  assert.equal(desk.shown('alice', s.ref).length, 1, `opened with the catch-up: ${JSON.stringify(desk.shown('alice', s.ref))}`);
});

// codex-rx38: in a Signal chat changes keep the order of the clicks (their numbers), never the
// log's: a reaction put back stays when an earlier removal (sent late by another browser of
// theirs) comes after it.
test('codex-rx38: in a Signal chat a re-added reaction stays when an earlier removal comes later in the log', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  s.alice.context.__r = reaction(s.ref, 1, 0, 3);
  const readd = await s.alice.run(`e2eEncryptReaction('bob', __r, ${K(NET)}, 'dm')`);
  const rAdd = s.rAdd, rReadd = logLine('alice', readd, SEALED), rRemove = { ...s.rRemove, id: rReadd.id + 1 };
  desk.answer('alice', [rAdd, rReadd, rRemove]);
  await desk.drain();
  assert.equal(desk.shown('alice', s.ref).length, 1, `the re-add stays: ${JSON.stringify(desk.shown('alice', s.ref))}`);
});

// codex-rx38: a Signal reaction made while the account's browsers were closed is opened on return
// whatever this browser's clock says (two minutes behind the server's): its time is the server's.
test('codex-rx38: a saved Signal reaction opens on return with this browser’s clock behind the server’s', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`Date.now = (n => () => n() - 120000)(Date.now)`);
  desk.answer('alice', [s.rAdd]);
  await desk.drain();
  assert.equal(desk.shown('alice', s.ref).length, 1, `opened: ${JSON.stringify(desk.shown('alice', s.ref))}`);
});

// codex-rx39: a reaction never opens ahead of an earlier Signal message the history pass leaves
// for later for its time (this browser's clock two minutes behind: "in the future", as 0.5.49
// judges it): it waits; once the clock is right, the messages open, then the reaction (real
// ratchet). (Only the history pass of the answer here: the chat's other pass is left out.)
test('codex-rx39: no reaction opens ahead of Signal messages the history pass leaves for later by its clock; all open once it is right (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const sent = [];
  for (let i = 1; i <= 5; i++) sent.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, sent[0].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const lines = sent.map(m => logLine('alice', m.wire));
  const r = logLine('alice', wire, SEALED);
  // (Logged before the last message: within the answer's own messages.)
  r.id = lines[4].id; lines[4].id = r.id + 1;
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__lines = lines;
  bob.run(`var __realNow = Date.now; Date.now = () => __realNow() - 120000; e2eStageSealedReactions = () => {}`);   // two minutes behind
  const pass = () => bob.run(`(() => { const c = registerSealedRows(${K(NET)}, 'alice', ${K([r])}, 999999); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', c); })()`);
  const pending = () => bob.run(`!!sealedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.has(${r.id})`);
  pass();
  await bob.drain();
  assert.equal(bob.buffers[`${NET}/alice`].filter(m => m._dmHistoryState === 'ready').length, 0, 'the messages are left for later, as 0.5.49 does');
  assert.equal(pending(), true, 'the reaction waits for them');
  bob.run(`Date.now = __realNow`);
  pass();
  await bob.drain();
  assert.deepEqual(bob.buffers[`${NET}/alice`].map(m => m.text), sent.map((_, i) => `message ${i + 1}`), 'every message opens');
  assert.equal(bob.shown('alice', ref).length, 1, 'then the reaction');
});

// codex-rx40: the rule is the chat's, not one pass's: while Signal messages a history answer left
// for later by this browser's clock (two minutes behind) wait in the chat, a reaction logged after
// them opens neither from a later history answer nor live; once the messages open, it does (real
// ratchet). (The passes are run one at a time here.)
test('codex-rx40 / rule 0: no Signal reaction opens ahead of messages an earlier answer left for later — not from a later answer, not live; once 0.5.49’s pass opens them, it opens (real ratchet)', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const sent = [];
  for (let i = 1; i <= 5; i++) sent.push(await send(alice, 'bob', `message ${i}`));
  const ref = await refOf(bob, sent[0].wire);
  const wire = await sealReaction(alice, 'bob', ref, 1);
  const later = await send(alice, 'bob', 'message 6');
  const lines = sent.map(m => logLine('alice', m.wire));
  const r = logLine('alice', wire, SEALED), l6 = logLine('alice', later.wire);
  bob.buffers[`${NET}/alice`] = lines.map(signalRow);
  bob.context.__lines = lines;
  bob.context.__l6 = [l6];
  bob.run(`var __realNow = Date.now, __stage = e2eStageSealedReactions; Date.now = () => __realNow() - 120000; e2eStageSealedReactions = () => {}`);
  const pending = () => bob.run(`!!sealedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.has(${r.id})`);
  // The first answer: its messages are left for later ("in the future" by this clock).
  bob.run(`(() => { const c = registerSealedRows(${K(NET)}, 'alice', [], 999999); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', c); })()`);
  await bob.drain();
  assert.equal(bob.buffers[`${NET}/alice`].filter(m => m._dmHistoryState === 'ready').length, 0, 'left for later, as 0.5.49 does');
  // A later answer brings the reaction (and a newer message): it waits.
  bob.buffers[`${NET}/alice`].push(signalRow(l6));
  bob.run(`(() => { const c = registerSealedRows(${K(NET)}, 'alice', ${K([r])}, 999999); sealedHistoryStart(${K(NET)}, 'alice');
    e2eStageSignalHistory(${K(NET)}, 'alice', __l6, new Map()); sealedHistoryDone(${K(NET)}, 'alice', c); })()`);
  await bob.drain();
  assert.equal(pending(), true, 'not from a later answer');
  // It comes live too (the chat caught up here): it waits.
  bob.run(`sealedLive.set(reactionLogKey(${K(NET)}, 'alice'), ws)`);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(r))));
  await bob.drain();
  assert.equal(pending(), true, 'not live');
  // The clock is right, and the chat's next history answer holds them: 0.5.49's pass opens the
  // messages, then the reaction opens with the key it kept.
  bob.run(`Date.now = __realNow; e2eStageSealedReactions = __stage; kickSealedPass(${K(NET)}, 'alice')`);
  await bob.drain();
  assert.equal(bob.buffers[`${NET}/alice`].filter(m => /^message/.test(m.text)).length, 0, 'no message opened by a reactions’ pass');
  assert.equal(pending(), true, 'still waiting');
  bob.context.__all = [...lines, l6];
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __all, new Map())`);
  await bob.drain();
  assert.deepEqual(bob.buffers[`${NET}/alice`].filter(m => /^message/.test(m.text)).length, 6, 'every message opens');
  assert.equal(bob.shown('alice', ref).length, 1, 'then the reaction');
});

// codex-rx40: the server's time is kept as its sample plus the time elapsed since by this browser's
// monotonic clock: correcting the browser's clock meanwhile never makes a fresh reaction look old.
test('codex-rx40: correcting the browser clock after the server’s time came never makes a fresh reaction look old', async () => {
  const p = withReactions(await party('bob'));
  const real = Math.floor(Date.now() / 1000);
  p.run(`var __realNow = Date.now; Date.now = () => __realNow() - 20 * 60000;
    if (typeof e2eNoteServerTime === 'function') e2eNoteServerTime(${real});
    Date.now = __realNow`);   // the clock is corrected
  assert.equal(p.run(`_e2eSavedRowTimeOk({ id: 7, ts: ${real - 60} }, false, Date.now())`), true, 'a minute old');
});

// codex-rx40: a saved shared-key reaction from history is judged by the server's time, not this
// browser's clock (here two hours behind, past the hour a shared-key line may be ahead): it opens.
test('codex-rx40: a saved shared-key reaction opens with this browser’s clock behind the server’s', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const real = Math.floor(Date.now() / 1000);
  bob.run(`var __realNow = Date.now; Date.now = () => __realNow() - 2 * 3600000;
    if (typeof e2eNoteServerTime === 'function') e2eNoteServerTime(${real})`);
  const row = logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED);
  bob.answer('#ops', [row]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
});

// codex-rx39: the age of a saved reaction row is judged by the server's time (the `server_now` of
// its history answer), never this browser's clock alone: with the clock twenty minutes fast, in a
// chat whose settings have not caught up (not yet marked encrypted), a reaction kept a minute ago
// is young enough; one kept an hour ago is not.
test('codex-rx39: a saved reaction row is aged by the server’s time, not a fast browser clock', async () => {
  const p = withReactions(await party('bob'));
  const real = Math.floor(Date.now() / 1000);
  p.run(`var __realNow = Date.now; Date.now = () => __realNow() + 20 * 60000;
    if (typeof e2eNoteServerTime === 'function') e2eNoteServerTime(${real})`);
  const ok = ts => p.run(`_e2eSavedRowTimeOk({ id: 7, ts: ${ts} }, false, Date.now())`);
  assert.equal(ok(real - 60), true, 'kept a minute ago (server time): young enough');
  assert.equal(ok(real - 3600), false, 'kept an hour ago: not');
});


test('codex-rx20: a tab that missed Clear History drops the chips it shows also when another tab saved the clear first', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`applyChatReaction(${K(NET)}, 'alice', ${K(s.ref)}, '🎉', false, 'alice', false, true)`);
  await desk.drain();
  assert.ok(desk.run(`[...chatReactions.keys()].some(k => k.includes('alice'))`), 'a chip shown');
  // Another tab of this browser saved the clear (the store has its mark already; its entry of the
  // message is still read here, as a stale copy could be).
  await desk.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    c.records.set(JSON.stringify([...sealedChatKey(${K(NET)}, 'alice'), 'sealed-clear']), ${s.message.id + 10}); })()`);
  await desk.run(`sealedPurgeCleared(${K(NET)}, 'alice', ${s.message.id + 10})`);
  assert.ok(!desk.run(`[...chatReactions.entries()].some(([k, st]) => st.encrypted && k.includes('alice'))`), 'this page’s own state dropped');
  const drawn = desk.run(`(() => { const m = getBuf(${K(NET)}, 'alice')[0]; const r = messageReactionFor({ _chatReaction: { message: m, connId: ${K(NET)}, target: 'alice' } });
    return r ? [...(r.counts?.keys() || [])].length : -1; })()`);
  assert.equal(drawn, 0, 'no chip drawn for a message at or below the clear');
});

test('codex-rx17: an older shared-key page shown in a window of the past (search, an old notice) opens the reactions its answer brought', async () => {
  const p = withReactions(await party('bob'));
  const wire = `e2r1p:${'Q'.repeat(16)}.${'C'.repeat(40)}.${now()}.0`;
  p.run(`var _historyView = { bk: bk(${K(NET)}, '#ops') }, __psk = []; runSealedPskPass = (c, t) => { __psk.push(t); };
    var __o = registerSealedRows(${K(NET)}, '#ops', ${K([{ id: 43001, ts: now(), from: 'carol', text: wire, kind: SEALED }])}, null);
    sealedHistoryStart(${K(NET)}, '#ops'); sealedHistoryDone(${K(NET)}, '#ops', __o)`);
  await p.drain();
  assert.deepEqual(JSON.parse(p.run('JSON.stringify(__psk)')), ['#ops']);
});

test('codex-rx14: when a contact’s Signal session is set up anew, their reactions the session before could not open are tried again with it', async () => {
  const { alice, bob } = await pair();
  withReactions(bob);
  bob.run(`var __replaced = [], __real = sealedSessionReplaced; sealedSessionReplaced = (c, n) => { __replaced.push(n); }`);
  await keyAnswer(alice, 'bob', bob.bundle());
  await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));
  await wait(30);
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__replaced)')), ['alice'], 'told when the session is set up');
  // A row the session before could not open, set aside; then the new session: back in the queue, a pass kicked.
  bob.run(`sealedSessionReplaced = __real; var __kicked = []; kickSealedPass = (c, t) => { __kicked.push(t); };
    sealedInstalled.set(reactionLogKey(${K(NET)}, 'alice'), 50000);
    addSealedRow(${K(NET)}, 'alice', { id: 40001, ts: ${now()}, from: 'alice', text: 'e2r1:old' });
    sealedRowFailed(${K(NET)}, 'alice', sealedRows.get(reactionLogKey(${K(NET)}, 'alice')).get(40001));`);
  assert.equal(bob.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.has(40001) || false`), false, 'set aside');
  bob.run(`sealedSessionReplaced(${K(NET)}, 'alice')`);
  assert.equal(bob.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'alice'))?.has(40001) || false`), true, 'back in the queue');
  assert.equal(bob.run(`sealedFailed.get(reactionLogKey(${K(NET)}, 'alice'))?.has(40001) || false`), false);
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__kicked)')), ['alice'], 'its pass is run');
});

test('codex-rx14: on an ASCII network Älice and älice are two people reacting, not one', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`networks[0].casemapping = 'ascii'`);
  for (const who of ['Älice', 'älice']) desk.run(`applyChatReaction(${K(NET)}, 'alice', ${K(s.ref)}, '🎉', false, ${K(who)}, false, true)`);
  await desk.drain();
  const party = desk.shown('alice', s.ref).find(([e]) => e === '🎉');
  assert.equal(party?.[1]?.length, 2, `two people: ${JSON.stringify(party)}`);
  assert.notEqual(desk.run(`sealedActor(${K(NET)}, { own: false, from: 'Älice' })`), desk.run(`sealedActor(${K(NET)}, { own: false, from: 'älice' })`));
  // (Under RFC1459 a letter case is the same person, and [ ] are { }.)
  desk.run(`networks[0].casemapping = 'rfc1459'`);
  assert.equal(desk.run(`sealedActor(${K(NET)}, { own: false, from: 'Sam[w]' })`), desk.run(`sealedActor(${K(NET)}, { own: false, from: 'sam{w}' })`));
});

test('codex-rx15: a shared-key private reaction the server kept is opened as addressed to the nick it came to (ours then), not ours now', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear()`);
  const wire = `e2r1p:${'N'.repeat(16)}.${'C'.repeat(40)}.${now()}.0`;
  p.run(`var __c = registerSealedRows(${K(NET)}, 'carol', ${K([{ id: 41001, ts: now(), from: 'carol', text: wire, kind: SEALED, irc_recipient: 'oldbob' }])}, 41005);
    sealedHistoryStart(${K(NET)}, 'carol')`);
  assert.equal(p.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'carol'))?.get(41001)?.recipient`), 'oldbob');
  // The shared-key pass hands that nick to the opening.
  p.run(`var __ingress = []; _e2eCapturePskIngress = (...a) => { __ingress.push(a); return null; };
    e2eTargetState = () => ({ mode: 'psk' }); runSealedPskPass(${K(NET)}, 'carol')`);
  await p.drain();
  assert.equal(p.run('__ingress[0]?.[5]'), 'oldbob');
  // A live one is kept with our nick of the moment.
  p.run(`parkSealedReaction({ conn_id: ${K(NET)}, target: 'dave', from: 'dave', msg_id: 41010, ts: ${now()} }, ${K(wire)})`);
  assert.equal(p.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'dave'))?.get(41010)?.recipient`), 'bob');
});

test('codex-rx16: a private shared-key reaction to our earlier nick: the nick the server kept wins over our nick of now, also on a copy queued or set aside before the history came', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFailed.clear(); sealedFailedRows.clear()`);
  const wire = n => `e2r1p:${String(n).repeat(16).slice(0, 16)}.${'C'.repeat(40)}.${now()}.0`;
  const row = (id, extra = {}) => p.run(`sealedRows.get(reactionLogKey(${K(NET)}, 'carol'))?.get(${id})?.${extra.field || 'recipient'}`);
  // The server's replay event names it.
  p.run(`parkSealedReaction({ conn_id: ${K(NET)}, target: 'carol', from: 'carol', msg_id: 42001, ts: ${now()}, irc_recipient: 'oldbob' }, ${K(wire(1))})`);
  assert.equal(row(42001), 'oldbob');
  // A copy queued with our nick of now (an older server's event), then the history: it takes the kept nick.
  p.run(`parkSealedReaction({ conn_id: ${K(NET)}, target: 'carol', from: 'carol', msg_id: 42002, ts: ${now()} }, ${K(wire(2))})`);
  assert.equal(row(42002), 'bob');
  p.run(`registerSealedRows(${K(NET)}, 'carol', ${K([{ id: 42002, ts: now(), from: 'carol', text: wire(2), kind: SEALED, irc_recipient: 'oldbob' }])}, 42005)`);
  assert.equal(row(42002), 'oldbob');
  // One already set aside (it did not open with our nick of now): back in the queue with the kept nick.
  p.run(`parkSealedReaction({ conn_id: ${K(NET)}, target: 'carol', from: 'carol', msg_id: 42003, ts: ${now()} }, ${K(wire(3))});
    sealedRowFailed(${K(NET)}, 'carol', sealedRows.get(reactionLogKey(${K(NET)}, 'carol')).get(42003))`);
  assert.equal(row(42003), undefined, 'set aside');
  p.run(`registerSealedRows(${K(NET)}, 'carol', ${K([{ id: 42003, ts: now(), from: 'carol', text: wire(3), kind: SEALED, irc_recipient: 'oldbob' }])}, 42005)`);
  assert.equal(row(42003), 'oldbob', 'tried again with it');
});

test('codex-rx15: a reaction CryptIRC 0.5.49 saved for Älice under `älice` goes when she removes it (ASCII network)', async () => {
  const p = withReactions(await party('bob'));
  p.run(`networks[0].casemapping = 'ascii'; var __records = new Map(), __hk = reactionHistoryKey(${K(NET)}, 'alice', 60001);
    __records.set(__hk, { reference: 'r1', ownOrder: {}, entries: [['🎉', [['älice', 'Älice'], ['bob2', 'bob2']]]] });`);
  assert.equal(p.run(`saveReactionChange(__records, __hk, null, 'r1', '🎉', true, 'Älice', sealedActor(${K(NET)}, { own: false, from: 'Älice' }), 0)`), true);
  assert.deepEqual(JSON.parse(p.run('JSON.stringify(__records.get(__hk).entries)')), [['🎉', [['bob2', 'bob2']]]], 'her saved reaction goes, the other stays');
});

test('codex-rx13: a new reaction that comes once a full queue has room again never moves the position past the rows still waiting outside it', async () => {
  const p = withReactions(await party('bob'));
  const key = `reactionLogKey(${K(NET)}, 'zed')`;
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFull.clear()`);
  // A first visit's catch-up with more rows than fit here: kept 1000…2023, held from 2024.
  const rows = Array.from({ length: 1100 }, (_, i) => ({ id: 1000 + i, ts: now(), from: 'zed', text: 'e2r1:' + i, kind: SEALED }));
  p.run(`var __c = registerSealedRows(${K(NET)}, 'zed', ${K(rows)}, 5000, false, null, 999, true); sealedHistoryStart(${K(NET)}, 'zed');
    sealedHistoryDone(${K(NET)}, 'zed', __c)`);
  assert.equal(p.run(`sealedFull.get(${key})?.at`), 2024);
  assert.equal(p.run(`sealedInstalled.get(${key})`), 2023);
  // One row is opened and leaves; a new live reaction takes its place in the queue.
  p.run(`dropSealedRow(${K(NET)}, 'zed', 1000)`);
  assert.equal(p.run(`parkSealedReaction({ conn_id: ${K(NET)}, target: 'zed', from: 'zed', msg_id: 6000, ts: ${now()} }, 'e2r1:new')`), true);
  await p.run(`kickSealedPass(${K(NET)}, 'zed')`);
  await p.drain(); await wait(100);
  assert.equal(p.run(`sealedCaughtUp(${K(NET)}, 'zed')`), false, 'not caught up while rows wait outside the queue');
  assert.ok(p.run(`sealedInstalled.get(${key})`) < 2024, `the position stays before the first row not kept: ${p.run(`sealedInstalled.get(${key})`)}`);
  assert.deepEqual(p.run(`JSON.stringify(sealedPendingRows(${K(NET)}, 'zed', 'dm').filter(r => r.id >= 2024).map(r => r.id))`), '[]',
    'the new reaction is not opened ahead of them');
  assert.ok(!(p.run(`sealedSavedPositions()[bk(${K(NET)}, 'zed')]`) >= 2024), 'nor saved past them');
});

test('codex-rx13: a chat whose waiting reactions give way to 64 other chats’ goes back before them, and is never saved past them', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear(); sealedRows.clear(); sealedFull.clear()`);
  const chat = i => `peer${i}`;
  for (let i = 0; i <= 64; i++) {
    const row = { id: 3000 + i * 10, ts: now(), from: chat(i), text: 'e2r1:' + i, kind: SEALED };
    p.run(`var __c = registerSealedRows(${K(NET)}, ${K(chat(i))}, ${K([row])}, ${3005 + i * 10}, false, null, ${2999 + i * 10}, true);
      sealedInstallCover(${K(NET)}, ${K(chat(i))}, __c)`);
  }
  const first = `reactionLogKey(${K(NET)}, ${K(chat(0))})`;
  assert.equal(p.run(`sealedRows.has(${first})`), false, 'the first chat’s queue gave way');
  assert.equal(p.run(`sealedInstalled.get(${first})`), 2999, 'its position is back before its row');
  assert.equal(p.run(`sealedLive.has(${first})`), false, 'its next catch-up brings the row again');
  p.run(`sealedSavePositionSoon(${K(NET)}, ${K(chat(0))})`);
  await wait(60);
  assert.ok(!(p.run(`sealedSavedPositions()[bk(${K(NET)}, ${K(chat(0))})]`) >= 3000), 'never saved past it');
});

test('codex-rx3 #1: our own reaction goes into the chat’s record when IRC confirms it; if that write fails it waits in the send journal’s place and is written at the next connection', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'own one');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'own one');
  const ref = await refOf(bob, m.wire);
  const message = logLine('alice', m.wire);
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(message), text: 'own one', _dmHistoryState: 'ready', reactionRef: ref }];
  const id = '0c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5';
  await bob.run(`journalReaction(${K(id)}, { encrypted: true, connId: ${K(NET)}, target: 'alice', reference: ${K(ref)}, emoji: '🎉', remove: false, msgId: ${message.id}, body: 'x', seq: 1 })`);
  bob.context.__acct.refuse = true;   // the server does not answer the record write now
  bob.run('var __toasts = []; showToast = t => __toasts.push(t)');
  bob.context.__ev = { conn_id: NET, receipts: [{ request_id: id, expires_at: 1000 }] };
  await bob.run('receiveReactionReceipts(__ev)');
  await bob.drain();
  assert.deepEqual(bob.shown('alice', ref), [['🎉', ['']]], 'shown here');
  assert.deepEqual(JSON.parse(bob.run('JSON.stringify(__toasts)')), ['Your encrypted reaction was sent, but is not on your other devices yet. This device passes it on when it is connected again.'],
    'and it says once, in a notice that goes by, that this device passes it on (codex-rx5 M)');
  bob.context.__acct.refuse = false;
  bob.run('retrySealedReactions()');   // the next connection or unlock
  await bob.drain();
  const other = await device(bob, bob.session('alice'), { buffer: bob.buffers[`${NET}/alice`] });
  other.answer('alice', []);
  await other.drain();
  assert.deepEqual(other.shown('alice', ref), [['🎉', ['']]], 'our other browser shows it as ours');
});

test('an own encrypted reaction made on one browser shows on the account’s other browser that was away, add then remove', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'own reactions');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'own reactions');
  const ref = await refOf(bob, m.wire);
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(logLine('alice', m.wire)), text: 'own reactions', _dmHistoryState: 'ready', reactionRef: ref }];
  await bob.run(`shareOwnSealed(${K(NET)}, 'alice', { ref: ${K(ref)}, emoji: '🎉', remove: false, order: ${2 ** 40 + 1} })`);
  const other = await device(bob, bob.session('alice'), { buffer: bob.buffers[`${NET}/alice`] });
  other.answer('alice', []);
  await other.drain();
  assert.deepEqual(other.shown('alice', ref), [['🎉', ['']]], 'as our own reaction');
  await bob.run(`shareOwnSealed(${K(NET)}, 'alice', { ref: ${K(ref)}, emoji: '🎉', remove: true, order: ${2 ** 40 + 2} })`);
  other.run(`receiveSealedRecordChanged({ partner: ${K(await bob.run(`sealedRecordName(${K(NET)}, 'alice')`))} })`);
  await other.drain();
  assert.deepEqual(other.shown('alice', ref), [], 'taken back there too, at once');
});

test('codex-rx2 #5: a reaction the server marks as ours is ours only when this browser can prove it', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const wire = await sealShared(alice, reaction(ref, 4, 0, 0), true);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(logLine('alice', wire, SEALED)), target: '#ops', own: true, msg_id: 0, ts: 0 })));
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]], 'alice’s, not bob’s');
  alice.context.__t = reaction(ref, 0, 0, 0);
  const claim = await alice.run(`channelEncrypt(${K(SLOT)}, __t, 'bob', true, ${K(NET)})`);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K({ ...live(logLine('bob', claim, SEALED)), from: 'bob', target: '#ops', own: true, msg_id: 0, ts: 0 })));
  await bob.drain();
  // (A live shared-key line IRC marks as ours — our nick — is shown as ours, as in 0.5.49
  // (codex-rx28: one from an older browser of the account showed nowhere else); it is never put
  // in the account's record, which the account's other browsers trust as ours.)
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']], ['❤️', ['']]], 'shown as ours, as in 0.5.49');
  const rec = await bob.record('#ops');
  assert.ok(!Object.keys(rec?.e || {}).some(k => k.includes('❤️')), 'never in the account’s record');
});

// ═══ Recovery-code change ════════════════════════════════════════════════════════════════════
test('codex-rx3 #2/#3: the chat records are sealed again by the recovery-code change itself; nothing sealed with the old key is trusted after it', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  const name = await desk.run(`sealedRecordName(${K(NET)}, 'alice')`);
  const before = desk.context.__acct.records.get(name);
  assert.ok(before?.startsWith('e2e3.'));
  // The change seals every key record again with the new key (the real step), the chat's too.
  desk.context.__new = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const resealed = await desk.run(`(async () => (await _e2eRekeyRecord({ kind: 'session', name: ${K(name)} }, ${K(before)},
    { oldKey: E2E.e2eEncKey, newKey: __new, user: currentUser })).blob)()`);
  // Someone with the old recovery code writes a record with the old key afterwards (the server
  // refuses a write that names the old keyring; this one is put there directly).
  const forged = await desk.run(`(async () => { const rec = { v: 1, e: { [${K(s.ref + '|🔥|alice')}]: [${2 ** 40 + 9}, 0, 'alice', 0, 1] }, d: [], f: 0 };
    return aesEncryptBlob(new TextEncoder().encode(JSON.stringify(rec)), _e2eCtxSession(${K(name)})); })()`);
  for (const [blob, want] of [[resealed, [['👍', ['alice']]]], [forged, []]]) {
    desk.context.__acct.records.set(name, blob);
    const after = await device(desk, s.before, { buffer: desk.buffers[`${NET}/alice`] });
    after.context.__new = desk.context.__new;
    after.run('E2E.e2eEncKey = __new');
    after.answer('alice', []);
    await after.drain();
    assert.deepEqual(after.shown('alice', s.ref), want);
  }
  // No separate result key, no inventory from the server.
  assert.ok(!REACTIONS.includes('__rxkeys__') && !REACTIONS.includes('sealed_result_digests'));
});

// ═══ Shared-key rows while keys change ═══════════════════════════════════════════════════════
test('codex-rx3 #6: shared-key rows that come while the chat is not ready, or its key is rotating, wait and open once it is', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref } = await pskChat(alice, [bob]);
  const r = logLine('alice', await sealShared(alice, reaction(ref, 4, 0, 1), true), SEALED);
  // Settings being checked:
  bob.run(`var __realState = e2eTargetState; e2eTargetState = () => ({ mode: 'blocked', readiness: 'checking' });`);
  bob.answer('#ops', [r]);
  await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), []);
  // …then a rotated key is being loaded (a key that does not open it yet):
  bob.run('e2eTargetState = __realState');
  await bob.run(`(async () => { const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    __keep = E2E.channelKeys[${K(SLOT)}]; E2E.channelKeys[${K(SLOT)}] = k; })()`.replace('__keep =', 'globalThis.__keep ='));
  await wait(60); await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [], 'not with the wrong key');
  // The right key is back (installed as e2e.js installs one: a new generation, and the
  // reaction side told, sealedKeysChanged): opened.
  bob.run(`E2E.channelKeys[${K(SLOT)}] = globalThis.__keep; E2E._chanKeyGen[${K(SLOT)}] = (E2E._chanKeyGen[${K(SLOT)}] || 0) + 1; sealedKeysChanged()`);
  await wait(60); await bob.drain();
  assert.deepEqual(bob.shown('#ops', ref), [['🔥', ['alice']]]);
});

// ═══ Coverage, history frames ════════════════════════════════════════════════════════════════
test('codex-rx2 #1: a live reaction that comes before the chat’s first history answer never opens early, however late that answer is (real ratchet)', async () => {
  const { bob, ref, lines, hidden } = await longStretch();
  bob.run(`sealedLive.clear(); sealedInstalled.clear()`);
  bob.buffers[`${NET}/alice`] = [];
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(hidden))));
  await bob.drain();
  await wait(200);
  assert.deepEqual(await bob.results(), [], 'not opened');
  assert.ok(bob.sent.filter(f => f.type === 'get_logs' && f.target === 'alice').length >= 2, 'its history is asked for, and again');
  bob.buffers[`${NET}/alice`] = lines.slice(0, 100).map(signalRow);
  bob.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], ${lines[99].id}, true); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines.slice(0, 100);
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  await bob.drain();
  assert.deepEqual(await bob.results(), [], 'not before the rest of the catch-up');
  bob.buffers[`${NET}/alice`].push(...lines.slice(100).map(signalRow));
  bob.run(`var __c2 = registerSealedRows(${K(NET)}, 'alice', ${K([hidden])}, 999999, false, ${lines[99].id}); sealedHistoryStart(${K(NET)}, 'alice')`);
  bob.context.__lines = lines.slice(100);
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Map()); sealedHistoryDone(${K(NET)}, 'alice', __c2)`);
  await bob.drain();
  for (const page of [lines.slice(15, 75), lines.slice(0, 15)]) {
    bob.context.__older = page;
    bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __older, new Map())`);
    await bob.drain();
  }
  assert.deepEqual(bob.buffers[`${NET}/alice`].filter(r => r._dmHistoryState !== 'ready').map(r => r.id), [], 'every one of the 135 messages opens');
  assert.deepEqual(await bob.results(), [hidden.id]);
  assert.deepEqual(bob.shown('alice', ref), [['👍', ['alice']]]);
});

test('codex-rx3 #8: what an answer covers counts only once it is in the page, and a catch-up extends only from a range the page holds', async () => {
  const p = withReactions(await party('bob'));
  p.run(`sealedLive.clear(); sealedInstalled.clear()`);
  const key = `reactionLogKey(${K(NET)}, 'alice')`;
  p.run(`var __c = registerSealedRows(${K(NET)}, 'alice', [], 50)`);
  assert.equal(p.run(`sealedInstalled.get(${key}) || 0`), 0, 'not before it is in the page');
  p.run(`sealedHistoryStart(${K(NET)}, 'alice'); sealedHistoryDone(${K(NET)}, 'alice', __c)`);
  assert.equal(p.run(`sealedInstalled.get(${key})`), 50);
  // A catch-up from 80 (a gap after 50): nothing extended; one from 50: extended.
  p.run(`var __g = registerSealedRows(${K(NET)}, 'alice', [], 120, false, 80); sealedHistoryDone(${K(NET)}, 'alice', __g)`);
  assert.equal(p.run(`sealedInstalled.get(${key})`), 50);
  p.run(`var __h = registerSealedRows(${K(NET)}, 'alice', [], 110, false, 50); sealedHistoryDone(${K(NET)}, 'alice', __h)`);
  assert.equal(p.run(`sealedInstalled.get(${key})`), 110);
  // A catch-up it asks for starts from what the page holds, not from the newest live message.
  p.context._lastMsgId = { [`${NET}/alice`]: 500 };
  p.run(`sealedAsk(${K(NET)}, 'alice')`);
  assert.deepEqual(p.sent.filter(f => f.type === 'sync').map(f => f.after_id).slice(-1), [110]);
});

test('history requests ask for hidden rows, and they never become chat rows', async () => {
  const p = withReactions(await party('bob'));
  assert.equal(p.run(`sealedHistoryFrame({ type: 'sync', conn_id: ${K(NET)}, target: 'zed', after_id: 10 }).sealed`), true);
  assert.equal(p.run(`sealedHistoryFrame({ type: 'get_logs', conn_id: ${K(NET)}, target: 'zed', limit: 1 }).sealed`), undefined, 'inbox previews: no');
  p.context.__ev = { type: 'sync_lines', conn_id: NET, target: 'zed', lines: [
    { id: 30, ts: now(), from: 'zed', text: '[e2edm2]x', kind: 'privmsg' },
    { id: 40, ts: now(), from: 'zed', text: 'e2r1:' + 'A'.repeat(60), kind: SEALED }] };
  const hidden = p.run('takeSealedRows(__ev)');
  assert.deepEqual([...p.context.__ev.lines.map(l => l.id)], [30]);
  assert.deepEqual([...hidden.map(l => l.id)], [40]);
  for (const kind of ['log_lines', 'sync_lines']) {
    const at = APP.indexOf(`case '${kind}': {`);
    const handler = APP.slice(at, APP.indexOf('break;\n    }', at));
    const take = handler.indexOf('takeSealedRows(ev)');
    assert.ok(take > 0 && handler.indexOf('ev.lines') > take, `${kind}: hidden rows taken out first`);
  }
});

// ═══ Locks, unlock, notices ══════════════════════════════════════════════════════════════════
test('reactions that arrive while encryption is locked here open at unlock; a row that does not open is reported once, plainly', async () => {
  const { alice, bob } = await established();
  withReactions(bob);
  const m = await send(alice, 'bob', 'locked meanwhile');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'locked meanwhile');
  const ref = await refOf(bob, m.wire);
  bob.buffers[`${NET}/alice`] = [{ ...signalRow(logLine('alice', m.wire)), text: 'locked meanwhile', _dmHistoryState: 'ready', reactionRef: ref }];
  const r = logLine('alice', await sealReaction(alice, 'bob', ref, 2), SEALED);
  // (A row that does not open: a reaction at the chat's next place whose text was changed.)
  const next = await sealReaction(alice, 'bob', ref, 3);
  const forged = logLine('alice', next.slice(0, -6) + (next.endsWith('AAAAAA') ? 'BBBBBB' : 'AAAAAA'), SEALED);
  bob.run(`clearEncryptedChatReactions(); E2E.keyReady = false;`);
  bob.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(r))));
  await bob.drain();
  bob.run(`E2E.keyReady = true;`);
  bob.answer('alice', [forged]);
  bob.run('retrySealedReactions()');
  await bob.drain();
  assert.deepEqual(bob.shown('alice', ref), [['😂', ['alice']]]);
  await wait(60);
  const said = bob.notices.filter(n => /could not be opened on this device/.test(n.text));
  assert.equal(said.length, 1);
  assert.match(said[0].text, /^🔐 An encrypted reaction in this chat could not be opened on this device\. This device tries again when you reload the page or unlock encrypted chats\.$/);
  assert.doesNotMatch(said[0].text, /another of your devices|key is not here/, 'no promise or claim it cannot know');
});

test('codex-rx2 #6 / codex-rx10: a Signal reaction’s ratchet position is saved only once what it says is kept — in the chat’s record, or pending in this browser’s store (real ratchet)', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  const savedBefore = desk.slots.get(key('alice'));
  // Neither the record nor this browser's store can be written: nothing is saved.
  desk.context.__acct.refuse = true;
  desk.run(`var __upd = updateReactionHistory; updateReactionHistory = async () => false;`);
  desk.answer('alice', [s.rAdd]);
  await desk.drain();
  assert.deepEqual(desk.shown('alice', s.ref), [], 'not shown');
  assert.equal(desk.slots.get(key('alice')), savedBefore, 'the ratchet position is not saved');
  // Another browser, whose store works (the record still cannot be written): kept there, pending.
  const phone = await device(desk, s.before, { buffer: desk.buffers[`${NET}/alice`] });
  phone.answer('alice', [s.rAdd]);
  await phone.drain();
  assert.deepEqual(phone.shown('alice', s.ref), [['👍', ['alice']]], 'another browser can still open it');
  assert.equal((Object.fromEntries(await phone.stored())[K(['sealed-share'])] || []).length, 1, 'kept pending for the record');
  assert.notEqual(phone.slots.get(key('alice')), savedBefore, 'kept: then its position is saved');
});

test('codex-rx2 #9: what an encrypted reaction says is not told by its length', async () => {
  const alice = withReactions(await party('alice')), bob = withReactions(await party('bob'));
  await sharedKey(alice, bob);
  const { ref, message } = await pskChat(alice, [bob]);
  bob.run(`var __pts = []; e2eEncryptReaction = async (t, pt) => { __pts.push(pt); throw new Error('stop'); }; showToast = () => {}; encryptionDeviceLocked = () => false; e2eTargetState = () => ({ mode: 'psk' });`);
  for (const e of ['❤️', '👍', '👨‍👩‍👧‍👦']) await bob.run(`sendChatReaction(${K(NET)}, '#ops', ${K(ref)}, ${K(e)}, false, true, ${message.id})`);
  const sizes = JSON.parse(bob.run('JSON.stringify(__pts.map(p => new TextEncoder().encode(p).length))'));
  assert.equal(sizes.length, 3);
  assert.deepEqual([...new Set(sizes)], [160], `one length: ${sizes}`);
  assert.equal(Buffer.byteLength(bob.run(`sealedReactionPlaintext(${K(ref)}, ${K('\u{1F468}\u200D\u{1F469}\u200D\u{1F467}\u200D\u{1F466}\uFE0F\uFE0F')}, true, ${2 ** 31}, 'AbCdEfGhIjKlMnOp')`)), 160, 'the longest still fits');
});

// ═══ Clear History ═══════════════════════════════════════════════════════════════════════════
test('Clear History removes what was kept for the chat (also its shared record); other chats keep theirs', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  await desk.run(`applySealedOps(${K(NET)}, 'carol', [{ row: 77, ref: ${K('c'.repeat(32))}, emoji: '👍', actor: 'carol', order: ${2 ** 40 + 1}, remove: false, from: 'carol' }], null, [77])`);
  const name = await desk.run(`sealedRecordName(${K(NET)}, 'alice')`);
  assert.ok(desk.context.__acct.records.has(name));
  desk.frames.length = 0;
  desk.run(`forgetSavedReactions(${K(NET)}, 'alice')`);
  await desk.drain();
  const left = (await desk.stored()).map(([k]) => k);
  assert.ok(!left.some(k => k.startsWith(K([NET, 'alice']).slice(0, -1))), `nothing of the chat is kept: ${left}`);
  assert.ok(left.includes(K([NET, 'carol', 'sealed-done'])), 'carol’s chat keeps its own');
  // (The server removes the shared record itself, with the history: codex-rx5 F. A browser's
  // own delete could remove the first record another browser writes after the clear.)
  assert.ok(!desk.frames.some(f => f.type === 'e2e_delete_session' && f.partner === name), 'the browser sends no delete of its own');
  assert.ok(!desk.run(`[...sealedRecords.keys()].includes(${K(name)})`), 'and keeps no copy of it');
});

test('codex-rx2 #10 / codex-rx3 #11: a clear while locked leaves other chats, runs before anything is used at unlock, and a clear added meanwhile stays', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  await desk.run(`applySealedOps(${K(NET)}, 'carol', [{ row: 77, ref: ${K('c'.repeat(32))}, emoji: '👍', actor: 'carol', order: 1, remove: false, from: 'carol' }], null, [77])`);
  await desk.run(`applySealedOps(${K(NET)}, 'alice', [{ row: 78, ref: ${K('a'.repeat(32))}, emoji: '👍', actor: 'alice', order: 1, remove: false, from: 'alice' }], null, [78])`);
  const keys = async () => (await desk.stored()).map(([k]) => k);
  desk.run('globalThis.__key = E2E.e2eEncKey; E2E.e2eEncKey = null; E2E.keyReady = false; clearEncryptedChatReactions();');
  desk.run(`forgetSavedReactions(${K(NET)}, 'alice')`);
  await desk.drain();
  desk.run('E2E.e2eEncKey = globalThis.__key; E2E.keyReady = true;');
  const left = await keys();
  assert.ok(left.includes(K([NET, 'carol', 'sealed-done'])), `carol’s chat keeps its records: ${left}`);
  // The first read of the store after the unlock already has alice's records gone.
  const after = await keys();
  assert.ok(!after.some(k => k.startsWith(K([NET, 'alice']).slice(0, -1))), `alice’s records go before anything is used: ${after}`);
  // A clear for another chat added while one was being carried out stays for the next time.
  await desk.run(`requestSealedClear([${K(JSON.stringify([NET, 'zed']).slice(0, -1) + ',')}])`);
  const list = await desk.run(`_e2eIdbOp('readonly', store => store.get(sealedClearSlot()), 2000)`);
  assert.equal(list.length, 1);
});

test('codex-rx3 #10: a reaction attaches only to the message whose verified reference it names, never by a saved record’s id', async () => {
  const s = await addThenRemove();
  const desk = s.bob;
  // A message whose saved record (by its id) claims the reference, but whose own reference differs.
  const other = { id: 99999, ts: now(), from: 'alice', kind: 'privmsg', encrypted: true, text: 'another', _dmHistoryState: 'ready', reactionRef: 'f'.repeat(32) };
  desk.buffers[`${NET}/alice`] = [other];
  await desk.run(`(async () => { const c = loadReactionHistory(true); await c.ready;
    await updateReactionHistory(reactionHistorySlot(true), c.master, r => { r.set(reactionHistoryKey(${K(NET)}, 'alice', 99999), { reference: ${K(s.ref)}, entries: [] }); }); })()`);
  desk.run(`receiveSealedReaction(__ev)`.replace('__ev', K(live(s.rAdd))));
  await desk.drain();
  const stored = Object.fromEntries(await desk.stored())[K([NET, 'alice', 99999])];
  assert.deepEqual(stored?.entries || [], [], 'nothing put on the other message');
});

test('a reaction from the user named "status" catches up in their query window, never ahead of their messages', async () => {
  const status = await party('status'), bob = await party('bob');
  await status.publish(); await bob.publish();
  await keyAnswer(status, 'bob', bob.bundle());
  await receive(bob, 'status', offerWire(offerOf(status, 'bob')));
  const first = await send(status, 'bob', 'hello from status');
  assert.equal((await receive(bob, 'status', first.wire)).plaintext, 'hello from status');
  const reply = await send(bob, 'status', 'hello status');
  assert.equal((await receive(status, 'bob', reply.wire)).plaintext, 'hello status');
  withReactions(bob);
  bob.run(`_dmTarget = t => String(t).toLowerCase() === 'status' ? '\\u200bstatus' : t; _e2eRealTarget = t => t === '\\u200bstatus' ? 'status' : t;`);
  const QUERY = '​status';
  const messages = [];
  for (let i = 1; i <= 3; i++) messages.push(await send(status, 'bob', `query ${i}`));
  withReactions(status);
  const ref = await refOf(bob, messages[0].wire);
  status.context.__r = reaction(ref, 7);
  const wire = await status.run(`e2eEncryptReaction('bob', __r, ${K(NET)}, 'dm')`);
  const lines = messages.map(m => logLine('status', m.wire));
  const r = logLine('status', wire, SEALED);
  bob.buffers[`${NET}/${QUERY}`] = lines.map(signalRow);
  bob.buffers[`${NET}/status`] = [{ id: 1, ts: now(), from: '*', text: 'server line', kind: 'notice' }];
  bob.run(`var __c = registerSealedRows(${K(NET)}, ${K(QUERY)}, ${K([r])}, 999999); sealedHistoryStart(${K(NET)}, ${K(QUERY)})`);
  bob.context.__lines = lines;
  bob.run(`e2eStageSignalHistory(${K(NET)}, ${K(QUERY)}, __lines, new Map()); sealedHistoryDone(${K(NET)}, ${K(QUERY)}, __c)`);
  await bob.drain();
  // (Its messages from history as 0.5.49 shows them in that window — not opened there; the reaction
  // after them waits for them, never opened past their keys: accepted limit.)
  assert.deepEqual(bob.buffers[`${NET}/${QUERY}`].map(m => m.text), ['🔒', '🔒', '🔒'], 'as 0.5.49');
  assert.deepEqual(bob.shown(QUERY, ref), []);
  assert.equal(bob.run(`sealedRows.get(reactionLogKey(${K(NET)}, ${K(QUERY)}))?.has(${r.id}) === true`), true, 'the reaction waits');
  // Once its messages open (here: live, as they would on the live path), the reaction opens.
  for (const m of messages) await receive(bob, 'status', m.wire);
  bob.buffers[`${NET}/${QUERY}`].forEach((row, i) => { row.text = `query ${i + 1}`; row._dmHistoryState = 'ready'; });
  bob.run(`kickSealedPass(${K(NET)}, ${K(QUERY)})`);
  await bob.drain();
  assert.deepEqual(bob.shown(QUERY, ref), [['🙏', ['status']]]);
  assert.equal(bob.buffers[`${NET}/status`].length, 1, 'the server window is untouched');
});
