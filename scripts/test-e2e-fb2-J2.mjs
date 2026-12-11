// Round 2, follow-up of fixer J's work (session setup), after an independent review:
//   R-1 (FB2-1-6)  the limit of new contacts holds when key exchanges arrive at the same time
//   R-2 (FB2-1-2)  /encrypt classic counts for the one item it answers, never for the nick
//   R-3 (FB2-1-3)  /encrypt accept keeps the held messages when this account's keys load late
//   R-4 (FB2-1-5)  a listed prekey slot that answers but does not open no longer stops the scrub
// Offline: the shipped static/e2e.js (and pq-mlkem.js) run in node vm contexts, one per person,
// with real WebCrypto keys, key bundles, key exchanges and ratchets, an in-memory IndexedDB and
// a stand-in for the account server (the harness of scripts/test-e2e-fb2-J.mjs). No servers,
// browser, network or user data.
// Usage: node scripts/test-e2e-fb2-J2.mjs [path/to/e2e.js]
// (with the e2e.js of the round-2 integration before this fix, every test here fails.)
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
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
async function party(me, { mlkem = true, engine = ENGINE } = {}) {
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
  context.__keys = { dhKeyPair: dh, signKeyPair: sign };
  context.__master = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  context.__idb = idb.op; context.__slots = slots; context.__frames = frames;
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
    _e2eRequestSession = async partner => ({ blob: partner === '__state__' ? 'state' : (__slots.get(partner) || ''), floor_blob: '' });
    _e2eDecodeState = async () => E2E.state;
    _e2eRefreshAccountState = async () => true;
    _e2eWatchMissingOffer = () => {};
    _e2eDeleteSlot = async msg => { __slots.delete(msg.partner); return true; };
    _e2eWs = async msg => { __frames.push(msg); if (msg.type === 'e2e_store_session') __slots.set(msg.partner, msg.blob);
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
// The account server answers lookups of the account's own key slots like src/main.rs does (the
// blob, or '' for an empty slot), through the page's own lookup code. `queued(partner)`: how
// long the request waits in the page's paced send queue before it leaves; `answer(partner)`:
// false = the server never answers (a shed command, a dropped connection).
function serveLookups(p, { queued = () => 0, answer = () => true } = {}) {
  p.context.__serve = { queued, answer };
  p.run(`loadSessionBlobFromCache = __realLoad;
    _e2eWs = async msg => {
      __frames.push(msg);
      if (msg.type === 'e2e_store_session') __slots.set(msg.partner, msg.blob);
      if (msg.type === 'e2e_delete_session') __slots.delete(msg.partner);
      if (msg.type === 'e2e_load_session' && String(msg.partner).startsWith('__')) {
        const ms = __serve.queued(msg.partner);
        if (ms) await new Promise(r => __realSetTimeout(r, ms));
        if (__serve.answer(msg.partner)) __realSetTimeout(() => e2eHandleEvent({ type: 'e2e_session', partner: msg.partner, blob: __slots.get(msg.partner) || '' }), 2);
      }
      return true;
    };`);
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
// alice sets up a chat with bob whose key answer reached her without its post-quantum prekey
// (stripped on the way: one flag of the key request or one member of the answer). Her side
// has nothing that says bob supports it, so her key exchange is classic; bob's account has a
// post-quantum key published.
async function classicFromAlice() {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }));
  const offer = offerOf(alice, 'bob');
  assert.equal(offer.pq_ct, undefined, 'a classic key exchange');
  const first = await send(alice, 'bob', 'hi bob');
  return { alice, bob, offer, first };
}
const heldNoPq = /alice set up encryption with you without post-quantum protection, although both of you support it/;
const ownLine = /your account has not published its post-quantum key yet/;

// ═══ FB2-1-5 (fixture of scripts/test-e2e-fbl-D.mjs: real lookups, a server stand-in, timers by hand) ═══
const sha = text => createHash('sha256').update(text).digest('hex');
const plain = v => JSON.parse(JSON.stringify(v ?? null));
const DAY = 86400 * 1000;
class Server {
  constructor(clock) { this.clock = clock; this.sessions = new Map(); this.bundle = null; this.idHash = ''; this.devices = new Set(); this.dropReply = null; }
  fetchBundle() { return plain(this.bundle); }
  receive(device, message) { const msg = plain(message); queueMicrotask(() => { try { this.handle(device, msg); } catch (e) { console.error(e); } }); return true; }
  reply(device, event, msg) { if (!(this.dropReply && this.dropReply(msg))) device.deliver(event); }
  ids(prefix) { return [...this.sessions.keys()].filter(n => n.startsWith(prefix) && /^\d+$/.test(n.slice(prefix.length))).map(n => Number(n.slice(prefix.length))).sort((a, b) => a - b); }
  handle(device, m) {
    switch (m.type) {
      case 'e2e_load_session': return this.reply(device, { type: 'e2e_session', partner: m.partner, blob: this.sessions.get(m.partner) || '', req: m.req,
        ...(m.with_floor ? { floor_blob: '' } : {}) }, m);
      case 'e2e_store_session':
        this.sessions.set(m.partner, m.blob);
        if (m.req) this.reply(device, { type: 'e2e_session_committed', partner: m.partner, req: m.req, ok: true, storage_retry: false, identity_changed: false }, m);
        return;
      case 'e2e_commit_session': {
        const current = this.sessions.get(m.partner) || '';
        const ok = current ? sha(current) === m.expect : m.expect === '';
        if (ok) this.sessions.set(m.partner, m.blob);
        return this.reply(device, { type: 'e2e_session_committed', partner: m.partner, req: m.req, ok, storage_retry: false, identity_changed: false, ...(ok ? {} : { conflict: current }) }, m);
      }
      case 'e2e_prekey_status':
        return this.reply(device, { type: 'e2e_prekey_status', req: m.req, ok: true, alias: this.sessions.get('__spk__') || '',
          spk_id: this.bundle.signed_prekey.key_id, spk_pub: this.bundle.signed_prekey.public_key,
          pq_id: this.bundle.pq_prekey ? this.bundle.pq_prekey.key_id : null, spk_slots: this.ids('__spk__'), pq_slots: this.ids('__pqspk__'),
          legacy: [], now: this.clock.t }, m);
      case 'e2e_prekeys_update': {
        const current = this.sessions.get('__spk__') || '';
        if (m.id_hash !== this.idHash) return this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: false }, m);
        if (current !== m.alias && !(current ? sha(current) === m.expect : m.expect === ''))
          return this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: false, conflict: true }, m);
        if (m.rotate) {
          const r = m.rotate;
          this.sessions.set(`__spk__${r.signed_prekey.key_id}`, r.spk_blob);
          if (r.pq_prekey) { this.sessions.set(`__pqspk__${r.pq_prekey.key_id}`, r.pq_blob); this.sessions.set('__pqspk__', r.pq_alias); this.bundle.pq_prekey = r.pq_prekey; }
          this.bundle.signed_prekey = r.signed_prekey;
        }
        for (const id of m.retire?.spk || []) if (id !== this.bundle.signed_prekey.key_id) this.sessions.delete(`__spk__${id}`);
        for (const id of m.retire?.pq || []) if (id !== this.bundle.pq_prekey?.key_id) this.sessions.delete(`__pqspk__${id}`);
        this.sessions.set('__spk__', m.alias);
        return this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: true }, m);
      }
      default: return;
    }
  }
}
function device(account) {
  const timers = [], clock = account.clock, local = new Map();
  const self = { account, server: account.server, clock, timers, errors: [] };
  const sandboxDate = class extends Date { constructor(...a) { if (a.length) super(...a); else super(clock.t); } static now() { return clock.t; } };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, structuredClone, Date: sandboxDate,
    console: { log() {}, warn() {}, error: (...a) => self.errors.push(a.map(String).join(' ')) },
    localStorage: { getItem: k => local.has(k) ? local.get(k) : null, setItem: (k, v) => local.set(k, String(v)), removeItem: k => local.delete(k) },
    currentUser: account.name, getNick: () => account.name, _isServiceNick: () => false, _dmTarget: n => n,
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout: id => { if (timers[id - 1]) timers[id - 1].fn = null; },
    wsend: msg => account.server.receive(self, msg), _wsReady: () => true,
    sysMsg: () => {}, updateE2EIndicator: () => {}, showToast: () => {}, networks: [{ config: { id: NET }, connected: true }], active: { conn_id: NET, target: 'status' },
  });
  context.window = context;
  self.context = context;
  self.run = code => vm.runInContext(code, context);
  self.run(MLKEM);
  self.run(ENGINE);
  context._e2eWs = (msg, stillPending = null) => Promise.resolve(stillPending && !stillPending() ? false : context.wsend(msg) !== false);
  context._e2eIdbOp = fakeIdb().op;
  context.e2eSaveState = async () => {};
  context.__keys = account.identity; context.__master = account.master; context.__idHash = account.idHash;
  self.run(`E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true; E2E._bootPhase = 'ready';
    E2E.e2eEncKey = __master; E2E.identityKeys = __keys; _e2eIdentityRevisions.set(__keys, __idHash);
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  self.deliver = event => { Promise.resolve().then(() => context.e2eHandleEvent(plain(event))).catch(e => self.errors.push(String(e))); };
  // A request that gets no answer ends by its time-out: run waiting time-outs until `promise` settles.
  self.untilTimedOut = async promise => {
    let done = false;
    const result = Promise.resolve(promise).finally(() => { done = true; });
    for (const end = Date.now() + 20000; !done && Date.now() < end;) {
      await settle();
      for (const timer of timers.splice(0)) { if (timer.fn && timer.ms >= 3000 && timer.ms <= 8000) timer.fn(); else timers.push(timer); }
      if (!done) await wait(1);
    }
    assert.ok(done, 'still waiting after 20 s');
    return result;
  };
  self.pass = () => self.untilTimedOut(self.run('_e2ePrekeyPass()'));
  self.seal = async (value, slot) => context.aesEncryptBlob(new TextEncoder().encode(JSON.stringify(value)), context._e2eCtxSession(slot));
  self.open = async (blob, slot) => JSON.parse(new TextDecoder().decode(await context.aesDecryptBlob(blob, context._e2eCtxSession(slot))));
  self.session = nick => context.E2E.dmSessions[key(nick)];
  account.server.devices.add(self);
  return self;
}
async function newAccount(name, clock) {
  const curve = (algorithm, uses) => webcrypto.subtle.generateKey({ name: algorithm, namedCurve: 'P-256' }, true, uses);
  const account = { name, clock, server: new Server(clock), idHash: sha('identity of ' + name),
    master: await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    identity: { dhKeyPair: await curve('ECDH', ['deriveKey', 'deriveBits']), signKeyPair: await curve('ECDSA', ['sign', 'verify']) } };
  account.server.idHash = account.idHash;
  account.pub = { dh: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', account.identity.dhKeyPair.publicKey))),
    sign: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', account.identity.signKeyPair.publicKey))) };
  return account;
}
async function signedPrekey(dev, id) {
  const { account } = dev;
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const pub = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)));
  const priv = await webcrypto.subtle.exportKey('jwk', pair.privateKey);
  const signature = b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, account.identity.signKeyPair.privateKey, Buffer.from(pub, 'base64'))));
  account.server.sessions.set(`__spk__${id}`, await dev.seal({ spk_priv: priv, spk_pub: pub, spk_id: id }, `__spk__${id}`));
  return { id, pub, priv, signed: { key_id: id, public_key: pub, signature } };
}
// An account as 0.5.49 left it after one re-publication: signed prekeys #1 (older) and #2
// (current, the `__spk__` record), a post-quantum prekey; and a contact (carol) who set up a
// chat against #1, whose key exchange was accepted but who has not written yet: the session
// keeps #1's private half as its ratchet key.
async function accountWithOlderPrekey(prev = null) {
  const clock = { t: Date.UTC(2026, 11, 1) };
  const alice = await newAccount('alice', clock), carol = await newAccount('carol', clock);
  const a = device(alice), c = device(carol);
  const older = await signedPrekey(a, 1), current = await signedPrekey(a, 2);
  alice.server.sessions.set('__spk__', await a.seal({ spk_priv: current.priv, spk_pub: current.pub, spk_id: 2, ...(prev ? { pk: { v: 1, t: clock.t, pq: null, prev } } : {}) }, '__spk__'));
  const pq = await a.context._e2eMakePqPrekey(0x40000007);
  alice.server.sessions.set('__pqspk__1073741831', pq.byId); alice.server.sessions.set('__pqspk__', pq.current);
  alice.server.bundle = { identity_dh_key: alice.pub.dh, identity_sign_key: alice.pub.sign, signed_prekey: current.signed, pq_prekey: plain(pq.prekey) };
  a.context.E2E._spkBlob = alice.server.sessions.get('__spk__');
  // carol's key exchange against #1.
  const bundle = { ...alice.server.fetchBundle(), signed_prekey: older.signed };
  const x = await c.context.x3dhInitiate(bundle);
  const header = { sender_ik: carol.pub.dh, sender_sign_ik: carol.pub.sign, ephemeral_pub: x.ephemeralPub, spk_id: 1, pq_key_id: x.pq.key_id, pq_ct: x.pq.ct };
  const r = await a.untilTimedOut(a.context.x3dhRespond(header));
  a.context.__s = await a.context.ratchetInitRecv(key('carol'), r.sharedSecret, header.sender_ik, r.identityAD, header.ephemeral_pub, r.selectedSpk,
    { connId: NET, theirSignPub: header.sender_sign_ik });
  await a.untilTimedOut(a.run(`_withRatchetLock(${K(key('carol'))}, () => saveSession(${K(key('carol'))}, __s, { create: true }))`));
  assert.equal(a.session('carol').DHs.pub, older.pub, 'the session holds #1 as its ratchet key');
  a.run(`delete E2E._sessionCache['__spk__1']`);
  return { clock, alice, a, older };
}
const holdsPrekey = (dev, nick) => !!dev.session(nick)?.DHs?.priv && dev.session(nick).prekeyGone !== 1;


// ═══ R-1 (FB2-1-6) ══════════════════════════════════════════════════════════════════════
// A first contact's key exchange and its first message, as one line.
async function firstContact(bob, nick, text) {
  const p = await party(nick);
  await p.publish();
  await keyAnswer(p, 'bob', bob.bundle({ otpk: false }));
  const offer = offerOf(p, 'bob');
  const m = await send(p, 'bob', text);
  return '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: offer }));
}
let rx = 0;
function startReceive(who, from, wire) {
  const id = '__rx' + (++rx);
  who.context[id] = { w: wire, o: { conn_id: NET, live: true, prefix: `${from}!~u@host.example`, row: { id: ++logId, ts: now() } } };
  return who.run(`e2eDecryptIncoming(${K(from)}, ${K(from)}, ${id}.w, ${id}.o)`);
}

test('R-1: ten new contacts whose key exchanges arrive at the same time: four are set up, as the limit says', async () => {
  const bob = await party('bob');
  await bob.publish();
  const wires = [];
  for (let i = 0; i < 10; i++) wires.push([`new${i}`, await firstContact(bob, `new${i}`, `hello from new${i}`)]);
  // app.js decrypts with one queue per conversation: these run side by side.
  const results = await Promise.all(wires.map(([n, w]) => startReceive(bob, n, w)));
  await settle(60);
  const sessions = wires.filter(([n]) => bob.session(n)).length;
  const opened = results.filter((r, i) => r?.plaintext === `hello from new${i}`).length;
  assert.equal(sessions, 4, `four sessions (got ${sessions})`);
  assert.equal(opened, 4, 'four first messages open');
  assert.equal(bob.run('E2E._idUnsol.length'), 4, 'four charged');
  assert.equal(bob.run('E2E._idUnsolRes.size'), 0, 'no place left held');
  assert.ok(bob.said(/More people than usual started encrypted chats with you/), 'the refusal is said');
});

test('R-1 (unchanged): places held by setups that fail or are held are given back; the user\'s own requests never count', async () => {
  const bob = await party('bob'), carol = await party('carol');
  await bob.publish(); await carol.publish();
  // Made-up key exchanges (another account's keys, an unknown prekey id) and classic ones
  // (held for the user's choice), all at once.
  const wires = [];
  for (let i = 0; i < 4; i++) {
    const m = await party(`mallory${i}`);
    await m.publish();
    const fake = carol.bundle({ otpk: false });
    fake.signed_prekey = { ...fake.signed_prekey, key_id: 7700 + i };
    await keyAnswer(m, 'bob', fake);
    const msg = await send(m, 'bob', 'made up');
    wires.push([`mallory${i}`, '[e2edm2]' + btoa(JSON.stringify({ ...msg.env, x3dh_header: offerOf(m, 'bob') }))]);
  }
  for (let i = 0; i < 3; i++) {
    const p = await party(`plain${i}`);
    await p.publish();
    await keyAnswer(p, 'bob', bob.bundle({ pq: false, otpk: false }));
    const msg = await send(p, 'bob', 'classic');
    wires.push([`plain${i}`, '[e2edm2]' + btoa(JSON.stringify({ ...msg.env, x3dh_header: offerOf(p, 'bob') }))]);
  }
  await Promise.all(wires.map(([n, w]) => startReceive(bob, n, w).catch(() => null)));
  await settle(60);
  assert.equal(wires.filter(([n]) => bob.session(n)).length, 0, 'none of them is set up');
  assert.equal(bob.run('E2E._idUnsolRes?.size ?? 0'), 0, 'every place is given back');
  assert.equal(bob.run('E2E._idUnsol.length'), 0, 'nothing is charged');
  // bob's own request in the middle of a burst does not count either.
  const zed = await party('zed');
  await zed.publish();
  const burst = [];
  for (let i = 0; i < 4; i++) burst.push([`new${i}`, await firstContact(bob, `new${i}`, `hi ${i}`)]);
  const running = burst.map(([n, w]) => startReceive(bob, n, w));
  const own = await keyAnswer(bob, 'zed', zed.bundle(), { done: () => {} });
  await Promise.all(running); await settle(60);
  assert.ok(own?.x3dhPending, 'bob\'s own request is set up');
  assert.equal(burst.filter(([n]) => bob.session(n)).length, 4, 'the four new contacts are set up');
});

// ═══ R-2 (FB2-1-2) ══════════════════════════════════════════════════════════════════════
// bob asks alice for her keys; the answer comes without her post-quantum prekey although her
// CryptIRC has it: held. bob chooses classic, which asks for her keys again.
async function ownSetupChosenClassic() {
  const { alice, bob } = await pair();
  await keyAnswer(bob, 'alice', alice.bundle({ pq: false }), { readsF1: true });
  assert.ok(bob.run(`E2E._classicHeld.has(${K(key('alice'))})`), 'bob\'s own setup is held');
  bob.frames.length = 0;
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle(60);
  assert.ok(bob.frames.some(f => f.type === 'e2e_fetch_bundle'), 'the keys are asked for again');
  const asked = bob.run(`E2E._pendingOn[${K(key('alice'))}]`);
  assert.ok(asked, 'a new key request');
  return { alice, bob, asked };
}
// Answer bob's key request `request` (the one the command sent).
async function answer(who, nick, bundle, request, readsF1 = true) {
  who.context.__ev = { type: 'e2e_bundle', conn_id: NET, req: request.req, username: nick, bundle, bridge: true, reads_f1: readsF1 };
  await who.run('e2eHandleEvent(__ev)');
  await settle();
  return who.session(nick);
}
async function strippedSetupFrom(alice, bob, text, restart = false) {
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { restart });
  const offer = offerOf(alice, 'bob');
  assert.equal(offer.pq_ct, undefined, 'a classic key exchange');
  const m = await send(alice, 'bob', text);
  return '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: offer }));
}

test('R-2: /encrypt classic for our own held setup goes with the request it sends, not to incoming setups', async () => {
  const { alice, bob, asked } = await ownSetupChosenClassic();
  // The new request goes unanswered (dropped). A classic key exchange from alice arrives.
  bob.run(`delete E2E._pendingOn[${K(key('alice'))}]`);
  bob.notices.length = 0;
  const r = await receive(bob, 'alice', await strippedSetupFrom(alice, bob, 'stripped setup'));
  assert.notEqual(r.plaintext, 'stripped setup', 'not accepted on the choice made for our own request');
  assert.equal(bob.session('alice'), undefined);
  assert.ok(bob.said(heldNoPq), 'held and asked');
  assert.ok(!bob.said(/as you chose/));
  assert.equal(asked.classicOk, true, 'the choice was on the request');
});

test('R-2: our own request that the choice went with, answered complete, leaves nothing behind', async () => {
  const { alice, bob, asked } = await ownSetupChosenClassic();
  const s = await answer(bob, 'alice', alice.bundle(), asked);
  assert.equal(s?.pqxdh, 1, 'a post-quantum session');
  assert.equal(bob.run(`_e2eClassicAllowed(${K(key('alice'))})`), false, 'no allowance for the chat');
  // Their session works; minutes later a stripped restart from alice does not replace it.
  await receive(alice, 'bob', offerWire(offerOf(bob, 'alice')));
  const hi = await send(bob, 'alice', 'hi alice');
  assert.equal((await receive(alice, 'bob', hi.wire)).plaintext, 'hi alice');
  const back = await send(alice, 'bob', 'hi bob');
  assert.equal((await receive(bob, 'alice', back.wire)).plaintext, 'hi bob');
  const before = bob.session('alice').startEph;
  // (alice's side sends classic: her own /encrypt classic for a stripped answer, the same stand-in
  // as the review's: her key request carries the choice.)
  const k = key('bob');
  alice.context.__pend = { t: Date.now(), sentAt: Date.now(), target: 'bob', nick: 'bob', cid: NET, restart: true, req: 'reqR2', settingsChecked: true,
    restartFrom: alice.run(`_e2eRestartFrom(E2E.dmSessions[${K(k)}])`), classicOk: true };
  alice.run(`(E2E._pendingOn ||= Object.create(null))[${K(k)}] = __pend`);
  const again = await answer(alice, 'bob', bob.bundle({ pq: false }), { req: 'reqR2' }, false);
  assert.equal(again.x3dhPending?.pq_ct, undefined, 'alice sends a classic restart');
  const m = await send(alice, 'bob', 'classic restart');
  bob.notices.length = 0;
  const r = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: again.x3dhPending })));
  assert.notEqual(r.plaintext, 'classic restart');
  assert.equal(bob.session('alice').startEph, before, 'the post-quantum session is not replaced without asking');
  assert.equal(bob.session('alice').pqxdh, 1);
  assert.ok(!bob.said(/as you chose/));
});

test('R-2 (unchanged): the stripped answer to the request the choice went with is set up "as you chose", once', async () => {
  const { alice, bob, asked } = await ownSetupChosenClassic();
  const s = await answer(bob, 'alice', alice.bundle({ pq: false }), asked);
  assert.ok(s && s.pqxdh !== 1, 'a classic session, as the user chose');
  assert.ok(bob.said(/set up without post-quantum protection, as you chose/));
  // A later request of bob's (not the one the choice went with) is held again.
  const outcome = [];
  await keyAnswer(bob, 'alice', alice.bundle({ pq: false }), { readsF1: true, restart: true, done: r => outcome.push(r) });
  assert.deepEqual(outcome, ['pq-missing']);
  assert.equal(bob.session('alice').startEph, s.startEph);
});

test('R-2: accepting a held incoming setup accepts that key exchange, not others from the nick', async () => {
  // bob's own setup is held (stripped key answer), and alice's key exchange to him is held too
  // (stripped the same way); its message cannot be opened any more.
  const { alice, bob } = await pair();
  await keyAnswer(bob, 'alice', alice.bundle({ pq: false }), { readsF1: true });
  assert.ok(bob.run(`E2E._classicHeld.has(${K(key('alice'))})`));
  await receive(bob, 'alice', await strippedSetupFrom(alice, bob, 'held setup'));
  const firstOffer = offerOf(alice, 'bob');
  assert.ok(bob.said(heldNoPq));
  bob.run(`for (const k of Object.keys(E2E._classicStash)) E2E._classicStash[k].forEach(item => { item.envelope = { ...item.envelope, c: 'AAAA' }; })`);
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle(60);
  assert.equal(bob.session('alice'), undefined, 'the held key exchange did not open');
  // Another classic key exchange under alice's nick: not the one the user accepted.
  bob.run(`delete E2E._pendingOn[${K(key('alice'))}]`);
  bob.notices.length = 0;
  const second = await strippedSetupFrom(alice, bob, 'another setup', true);
  assert.notEqual(offerOf(alice, 'bob').ephemeral_pub, firstOffer.ephemeral_pub, 'a new key exchange');
  const r = await receive(bob, 'alice', second);
  assert.notEqual(r.plaintext, 'another setup', 'a different key exchange from the nick is not covered by the choice');
  assert.ok(!bob.said(/as you chose/));
});

test('R-2 (unchanged): accepting a held incoming setup opens it, and the choice is used up', async () => {
  const { alice, bob } = await pair();
  await receive(bob, 'alice', await strippedSetupFrom(alice, bob, 'held setup'));
  assert.ok(bob.said(heldNoPq));
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle(60);
  assert.ok(bob.showed('held setup'), 'the held setup is accepted');
  assert.equal(bob.run(`_e2eClassicAllowed(${K(key('alice'))})`), false, 'used up');
});

// ═══ R-3 (FB2-1-3) ══════════════════════════════════════════════════════════════════════
// alice's identity changes (a new device's keys, as bob sees it); her key exchange and first
// message under it are held until bob accepts the new key.
async function changedKey(alone = false) {
  const { bob } = await established();
  bob.context.active = { conn_id: NET, target: 'alice' };
  // (A key exchange that comes alone is taken up at once only where no session is in use.)
  if (alone) bob.run(`delete E2E.dmSessions[${K(key('alice'))}]; __slots.delete(${K(key('alice'))})`);
  const alice2 = await party('alice');
  await alice2.publish();
  await keyAnswer(alice2, 'bob', bob.bundle());
  const offer = offerOf(alice2, 'bob');
  const m = await send(alice2, 'bob', 'under the new key');
  if (alone) await receive(bob, 'alice', offerWire(offer));
  else {
    const r = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: offer })));
    assert.match(r.plaintext, /CHANGED identity key/);
  }
  assert.ok(bob.run(`E2E.trustStore[${K(key('alice'))}].pendingFingerprint`), 'the key change waits for the user');
  bob.context.confirm = () => true;
  // (The old identity's session slot is closed on the server: stood in for, as done.)
  bob.run(`_e2eCloseSessionSlot = async () => true`);
  return { bob, alice2, m };
}

test('R-3: /encrypt accept keeps the held messages when this account\'s keys do not load in time, and says so', async () => {
  const { bob } = await changedKey();
  let answering = false;
  serveLookups(bob, { answer: partner => answering || !partner.startsWith('__otpk__') });
  bob.notices.length = 0;
  await bob.run(`handleEncryptCommand(['accept', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await wait(60); await settle();
  assert.ok(bob.said(/New identity for alice accepted/));
  assert.ok(!bob.showed('under the new key'));
  assert.ok(bob.said(/keys did not load in time.*still held.*\/encrypt accept alice again/), 'the user is told');
  // Run again once the keys load: the held message opens.
  answering = true;
  await bob.run(`handleEncryptCommand(['accept', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await wait(60); await settle();
  assert.ok(bob.showed('under the new key'), 'the held message opens');
  assert.ok(bob.session('alice'));
});

test('R-3: a key exchange that came alone under the new key: a late lookup during /encrypt accept is said, not thrown', async () => {
  const { bob, m } = await changedKey(true);
  assert.ok(bob.run(`E2E._pendingIncomingX3DH?.[${K(key('alice'))}]`), 'the key exchange waits');
  let answering = false;
  serveLookups(bob, { answer: partner => answering || !partner.startsWith('__otpk__') });
  bob.notices.length = 0;
  let threw = null;
  try { await bob.run(`handleEncryptCommand(['accept', 'alice'], ${K(NET)}, 'alice', 'alice')`); } catch (e) { threw = e; }
  await wait(60); await settle();
  assert.equal(threw, null, 'the command does not fail');
  assert.ok(bob.said(/keys did not load in time.*\/encrypt accept alice again/));
  answering = true;
  await bob.run(`handleEncryptCommand(['accept', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await wait(60); await settle();
  assert.ok(bob.session('alice'), 'set up');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'under the new key');
});

test('R-3 (unchanged): /encrypt accept with no key change and nothing held still says so', async () => {
  const { bob } = await established();
  bob.context.active = { conn_id: NET, target: 'alice' };
  bob.notices.length = 0;
  await bob.run(`handleEncryptCommand(['accept', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  assert.ok(bob.said(/No pending key change for alice/));
});

// ═══ R-4 (FB2-1-5) ══════════════════════════════════════════════════════════════════════
test('R-4: a listed prekey slot that answers but does not open no longer keeps old prekeys in sessions', async () => {
  const { alice, a } = await accountWithOlderPrekey();
  // #1 is gone from storage (retired earlier); carol's session still holds a copy of it.
  alice.server.sessions.delete('__spk__1');
  // The server lists a made-up slot on every pass; it answers with something that does not open.
  alice.server.sessions.set('__spk__77', 'bm90IGEgYmxvYg==');
  await a.pass();
  assert.equal(a.session('carol').prekeyGone, 1, 'carol\'s session lets go of #1 (not kept)');
});

test('R-4: a fresh made-up slot on every pass does not keep the scrub off (and a slot with no answer still does)', async () => {
  const { alice, a } = await accountWithOlderPrekey();
  alice.server.sessions.delete('__spk__1');
  // A slot that gets no answer holds it back, as FB2-1-5 requires.
  alice.server.sessions.set('__spk__90', 'x');
  alice.server.dropReply = msg => msg.type === 'e2e_load_session' && msg.partner === '__spk__90';
  await a.pass();
  assert.ok(holdsPrekey(a, 'carol'), 'held back while a slot gives no answer');
  alice.server.sessions.delete('__spk__90');
  alice.server.dropReply = null;
  for (let i = 0; i < 3; i++) {
    alice.server.sessions.set(`__spk__${100 + i}`, '');
    alice.server.sessions.set(`__spk__${200 + i}`, 'bm90IGEgYmxvYg==');
    await a.pass();
  }
  assert.equal(a.session('carol').prekeyGone, 1);
});
