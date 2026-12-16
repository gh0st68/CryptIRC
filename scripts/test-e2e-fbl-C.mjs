// Fable E2E audit, group C: session setup, ratchet, replay and message formats.
//   FBL-1-3  a key answer / key exchange without its post-quantum part is never silent
//   FBL-1-2  a key exchange without its signed date is refused
//   FBL-1-7  a first-contact pin from a key exchange is provisional until a message opens
//   FBL-1-8  a spent key exchange is refused in every chat of the account
//   FBL-2-4 / FBL-11-6  a remembered Signal text belongs to ONE log row; copies are not shown
//   FBL-2-5  a v3 piece cannot pass as a whole message in the older envelope form
//   FBL-2-6  recent message keys expire on the live path; the opened-lines list is per chat
//   FBL-11-1 an older sealed session revision cannot replay read messages after a reload
//   FBL-11-2 a simultaneous start's side session is not rebuilt for delivered messages
// Offline: the shipped static/e2e.js (and pq-mlkem.js, parts of app.js) run in node vm
// contexts, one per person, with real WebCrypto keys, real key bundles, key exchanges and
// ratchets, an in-memory IndexedDB and a stand-in for the account server's session slots.
// No servers, browser, network or user data.
// Usage: node scripts/test-e2e-fbl-C.mjs [path/to/e2e.js] [path/to/app.js]
// (with the 0.5.49 files every test named after a finding fails: that is the attack working.)
// CRYPTIRC_E2E_OLD=<path to the e2e.js of 0.5.47, 0.5.48 or 0.5.49> also runs the "works with
// <older version>" tests at the end: one person on that file, the other on this one, in both
// directions (they are skipped without it: the repository holds only the current file).
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const MLKEM = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const OLD = process.env.CRYPTIRC_E2E_OLD ? readFileSync(process.env.CRYPTIRC_E2E_OLD, 'utf8') : null;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const key = (nick, net = NET) => `@${net}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const tick = () => new Promise(resolve => setImmediate(resolve));
async function settle(n = 30) { for (let i = 0; i < n; i++) await tick(); }
const now = () => Math.floor(Date.now() / 1000);
// Page timers run at once (a wait for a key exchange that never comes ends in 20 ms).
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };

// ── An in-memory IndexedDB object store (get / put / delete; getAll for the format record) ──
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
  return { op, data, keys: prefix => [...data.values()].filter(([k]) => Array.isArray(k) && k[0] === prefix).map(([k]) => k) };
}

// ── One person's page ────────────────────────────────────────────────────────────────────
async function party(me, { mlkem = true, engine = ENGINE, idb = fakeIdb(), master = null, ls = new Map(), slots = new Map(), keys = null } = {}) {
  const notices = [], frames = [], revisions = [], shown = [];
  const localStorage = { getItem: k => ls.has(k) ? ls.get(k) : null, setItem: (k, v) => ls.set(k, String(v)), removeItem: k => ls.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, structuredClone, performance,
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me,
    networks: [{ config: { id: NET }, connected: true }, { config: { id: NET2 }, connected: true }], buffers: {}, active: null,
    wsend: frame => { frames.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => notices.push({ cid, target, text, extras }),
    // Messages the engine shows later by itself (held until their key exchange arrived, …).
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
  const dh = keys?.dhKeyPair || await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = keys?.signKeyPair || await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  context.__keys = { dhKeyPair: dh, signKeyPair: sign };
  context.__master = master || await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  context.__idb = idb.op; context.__slots = slots; context.__revisions = revisions; context.__frames = frames;
  run(`E2E.identityKeys = __keys; E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true;
    E2E._bootPhase = 'ready'; E2E._krReceived = true; E2E._dmPolicyPending = null;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };
    _e2eIdbOp = (mode, fn) => __idb(mode, fn);`);
  context.__ev = { enabled: true, asked: true, explicit: [], plain: [] };
  run('e2eOnDmPolicy(__ev)');
  // The account server: session slots in memory. Every saved session revision is kept sealed,
  // as the server receives them (FBL-11-1 hands an old one back).
  run(`saveSession = async (nick, session) => {
      const previous = E2E.dmSessions[nick];
      session.epoch = Math.max(session.epoch || 0, previous?.epoch || 0, E2E._sessionEpoch[nick] || 0) + 1;
      const { skipped, skippedMeta, recent, _storeRevision, ...persist } = session;
      const blob = await aesEncryptBlob(new TextEncoder().encode(JSON.stringify(persist)), _e2eCtxSession(nick));
      session._storeRevision = await _e2eSha256Hex(blob);
      __revisions.push({ nick, epoch: session.epoch, Nr: session.Nr, blob });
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
  const self = { me, run, context, notices, frames, slots, revisions, idb, ls, master: context.__master,
    dhPub: await pub(dh.publicKey), signPub: await pub(sign.publicKey) };
  self.fp = await run('computeIdentityFingerprint')(self.dhPub, self.signPub);
  // Publish the key bundle like e2ePublishBundle does; the published one-time prekeys are
  // handed out one per key answer.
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
  // The key answer someone else gets for this person.
  self.bundle = ({ pq = true, otpk = true } = {}) => {
    const p = self.published;
    const out = { identity_dh_key: p.identity_dh_key, identity_sign_key: p.identity_sign_key, signed_prekey: p.signed_prekey };
    if (otpk && self.otpks.length) out.one_time_prekey = self.otpks.shift();
    if (pq && p.pq_prekey) out.pq_prekey = p.pq_prekey;
    return structuredClone(out);
  };
  self.session = (nick, net = NET) => run(`E2E.dmSessions[${K(key(nick, net))}]`);
  self.pin = (nick, net = NET) => run(`E2E.trustStore[${K(key(nick, net))}]`);
  self.sealedPin = (nick, net = NET) => run(`E2E.state.trust[${K(key(nick, net))}]`);
  self.said = re => notices.some(n => re.test(n.text));
  self.shown = shown;
  self.showed = text => shown.some(row => row.text === text && row.encrypted === true);
  return self;
}
// The same person's browser after a page reload: the same storage (IndexedDB, localStorage),
// account server and keys; nothing that lived only in the page (side sessions, the list of
// opened lines). Sessions come back as the account server holds them.
async function reload(p, opts = {}) {
  const q = await party(p.me, { idb: p.idb, ls: p.ls, master: p.master, slots: p.slots, keys: p.context.__keys, ...opts });
  q.context.__state = structuredClone(p.run('E2E.state'));
  q.context.__trust = structuredClone(Object.fromEntries(Object.entries(p.run('E2E.trustStore')).map(([k, t]) =>
    [k, { fingerprint: t.fingerprint, verified: !!t.verified, keyChanged: false, pendingFingerprint: null }]).filter(([k]) => p.run('E2E.state.trust')[k])));
  q.run('E2E.state = __state; for (const [k, t] of Object.entries(__trust)) E2E.trustStore[k] = t;');
  q.run(`E2E._spkBlob = __slots.get('__spk__')`);
  for (const nick of Object.keys(p.run('E2E.dmSessions'))) {
    const blob = p.slots.get(nick);
    if (!blob) continue;
    q.context.__n = nick; q.context.__b = blob;
    await q.run(`(async () => { const { pt } = await aesDecryptBlobEx(__b, _e2eCtxSession(__n)); const s = JSON.parse(new TextDecoder().decode(pt));
      s.skipped = s.skipped || {}; s._storeRevision = await _e2eSha256Hex(__b); E2E.dmSessions[__n] = s; })()`);
  }
  q.published = p.published; q.otpks = p.otpks;
  return q;
}

let reqSeq = 0;
// `who` runs /encrypt on|restart <nick> and the key answer `bundle` arrives.
// (`request`: answer that key request of `who`, made by a command, instead of a new one.)
async function keyAnswer(who, nick, bundle, { restart = false, readsF1 = false, done = null, net = NET, request = null } = {}) {
  const k = key(nick, net), req = request?.req || 'req' + (++reqSeq);
  who.context.__pend = request || { t: Date.now(), sentAt: Date.now(), target: nick, nick, cid: net, restart, req, settingsChecked: true,
    restartFrom: who.run(`_e2eRestartFrom(E2E.dmSessions[${K(k)}])`), ...(done ? { done } : {}) };
  who.run(`(E2E._pendingOn ||= Object.create(null))[${K(k)}] = __pend`);
  who.context.__ev = { type: 'e2e_bundle', conn_id: net, req, username: nick, bundle, bridge: true, reads_f1: readsF1 };
  await who.run('e2eHandleEvent(__ev)');
  await settle();
  return who.session(nick, net);
}
// The pending key exchange of `who` for `nick`, as its one-line IRC text, and a message.
const offerOf = (who, nick, net = NET) => structuredClone(who.session(nick, net).x3dhPending);
const offerWire = header => '[e2ex3dh]' + btoa(JSON.stringify(header));
async function send(who, nick, text, piece = null, net = NET) {
  who.context.__t = text; who.context.__p = piece;
  const env = await who.run(`_e2eEncryptAndCommit(${K(key(nick, net))}, __t, false, null, __p)`);
  return { env, wire: '[e2edm2]' + btoa(JSON.stringify(env)) };
}
let logId = 1000;
// A line arrives live at `who` from `from` (opts.row: the log row it was logged in).
async function receive(who, from, wire, opts = {}) {
  who.context.__w = wire;
  who.context.__o = { conn_id: NET, live: true, prefix: `${from}!~u@host.example`, row: { id: ++logId, ts: now() }, ...opts };
  const r = await who.run(`e2eDecryptIncoming(${K(from)}, ${K(from)}, __w, __o)`);
  await settle();
  return r;
}
// Two people with published bundles; alice has a session with bob set up by a real key
// exchange (PQXDH), and both have read one message each way.
async function pair(optsA = {}, optsB = {}) {
  const alice = await party('alice', optsA), bob = await party('bob', optsB);
  await alice.publish(); await bob.publish();
  return { alice, bob };
}
async function established(optsA = {}, optsB = {}) {
  const { alice, bob } = await pair(optsA, optsB);
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  await receive(bob, 'alice', offerWire(offer));
  const first = await send(alice, 'bob', 'hello bob');
  const r1 = await receive(bob, 'alice', first.wire);
  assert.equal(r1.plaintext, 'hello bob');
  const reply = await send(bob, 'alice', 'hello alice');
  const r2 = await receive(alice, 'bob', reply.wire);
  assert.equal(r2.plaintext, 'hello alice');
  return { alice, bob, offer, first };
}

test('harness: a real PQXDH key exchange and ratchet work between two pages', async () => {
  const { alice, bob } = await established();
  assert.equal(alice.session('bob').pqxdh, 1);
  assert.equal(bob.session('alice').pqxdh, 1);
  assert.equal(bob.pin('alice').fingerprint, alice.fp);
  assert.equal(alice.pin('bob').fingerprint, bob.fp);
});

// ═══ FBL-2-5 ════════════════════════════════════════════════════════════════════════════
test('FBL-2-5: a v3 piece re-encoded in the older envelope form is refused, not shown as a whole message', async () => {
  const { alice, bob } = await established();
  const id = 'abcdef' + 'cIRCf1';
  const one = await send(alice, 'bob', 'do NOT pay ', [id, 0, 2]);
  const two = await send(alice, 'bob', 'before I confirm', [id, 1, 2]);
  assert.deepEqual(bob.run('e2ePieceOf')(one.wire) && { ...bob.run('e2ePieceOf')(one.wire) }.n, 2, 'a genuine piece says "part 1 of 2"');
  // The attack: piece 1 with its descriptor moved inside the old-style header; piece 2 dropped.
  const { h, s, c } = one.env;
  const forged = '[e2edm2]' + btoa(JSON.stringify({ header: { dh: h.d, pn: h.p, n: h.n, s }, ciphertext: c }));
  assert.equal(bob.run('e2ePieceOf')(forged), null, 'no parser sees a piece in it');
  const r = await receive(bob, 'alice', forged);
  assert.notEqual(r.plaintext, 'do NOT pay ', 'the piece is not shown as a complete message');
  assert.match(r.plaintext, /invalid encrypted message/);
  // The genuine pieces still open, with their tag.
  assert.equal((await receive(bob, 'alice', one.wire)).plaintext, 'do NOT pay ');
  assert.equal((await receive(bob, 'alice', two.wire)).plaintext, 'before I confirm');
  // An f1 descriptor hidden the same way is refused too.
  bob.context.__e = { header: { dh: h.d, pn: h.p, n: 9, f: ['AAAAAAAA', 2] }, ciphertext: c };
  assert.equal(bob.run('_e2eEnvelopeOk(__e)'), false);
});

test('FBL-2-5: the older envelope form with only the ratchet key and counters still opens', async () => {
  const { alice, bob } = await established();
  const m = await send(alice, 'bob', 'from an old client');
  const { h, c } = m.env;
  // Any key order an old sender might have used authenticates as it arrives.
  const old = '[e2edm2]' + btoa(JSON.stringify({ header: { dh: h.d, pn: h.p, n: h.n }, ciphertext: c }));
  assert.equal((await receive(bob, 'alice', old)).plaintext, 'from an old client');
});

// ═══ FBL-2-6 ════════════════════════════════════════════════════════════════════════════
test('FBL-2-6: a message key another tab left behind does not open a replay an hour later', async () => {
  const { alice, bob } = await established();
  const m = await send(alice, 'bob', 'pay 500 to carol');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'pay 500 to carol');
  // A second tab of bob's browser: same session copy (with the recent keys), open since
  // before the message, never processed the line itself.
  const tab2 = await party('bob', { idb: bob.idb, master: bob.master, ls: bob.ls });
  tab2.context.__s = structuredClone(bob.session('alice'));
  tab2.context.__keys = bob.context.__keys;
  tab2.run(`E2E.identityKeys = __keys; E2E.dmSessions[${K(key('alice'))}] = __s; E2E.trustStore[${K(key('alice'))}] = { fingerprint: ${K(alice.fp)} };
    E2E.state.dm[${K(key('alice'))}] = { on: 1, n: 1 }; E2E._pageStart = Date.now() - 3 * 3600 * 1000;`);
  const sk = `${key('alice')}/${m.env.h.d}/${m.env.h.n}`;
  assert.ok(tab2.session('alice').recent?.[sk], 'the shared session copy carries the recent key');
  // Within ten minutes the other tab reads the same line once (the feature).
  tab2.context.__env = m.env;
  assert.equal(await tab2.run(`_ratchetDecryptInner(${K(key('alice'))}, __env)`), 'pay 500 to carol');
  await assert.rejects(tab2.run(`_ratchetDecryptInner(${K(key('alice'))}, __env)`), 'once per tab');
  // An hour later (a third tab that never saw it): the replay is refused.
  const tab3 = await party('bob', { idb: bob.idb, master: bob.master, ls: bob.ls });
  const late = structuredClone(bob.session('alice'));
  late.recent[sk].t = Date.now() - 3600 * 1000;
  tab3.context.__s = late; tab3.context.__keys = bob.context.__keys; tab3.context.__env = m.env;
  tab3.run(`E2E.identityKeys = __keys; E2E.dmSessions[${K(key('alice'))}] = __s; E2E._pageStart = Date.now() - 3 * 3600 * 1000;`);
  await assert.rejects(tab3.run(`_ratchetDecryptInner(${K(key('alice'))}, __env)`), 'the hour-old key no longer opens the line');
});

test('FBL-2-6: the list of opened lines is per chat: 1024 receives elsewhere do not forget a line', async () => {
  const bob = await party('bob');
  const mine = `${key('alice')}/DH/7`;
  bob.context.__k = mine;
  bob.run('_e2eMarkConsumed(__k)');
  for (let i = 0; i < 1100; i++) { bob.context.__k = `${key('carol')}/DH/${i}`; bob.run('_e2eMarkConsumed(__k)'); }
  bob.context.__k = mine;
  assert.equal(bob.run('E2E._consumed.has(__k)'), true, 'alice\'s line is still known as opened');
  // The same chat's own list stays bounded.
  for (let i = 0; i < 1100; i++) { bob.context.__k = `${key('alice')}/DH2/${i}`; bob.run('_e2eMarkConsumed(__k)'); }
  bob.context.__k = `${key('alice')}/DH2/1099`;
  assert.equal(bob.run('E2E._consumed.has(__k)'), true);
  assert.ok(bob.run(`E2E._consumed.chats.get(${K(key('alice'))}).size`) <= 1024);
});

// ═══ FBL-2-4 / FBL-11-6 ═════════════════════════════════════════════════════════════════
const fakeWire = n => '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(rand(65)), p: 0, n }, c: b64(rand(60)) }));
function historyApi(p, target = 'alice') {
  const remember = (wire, text, row = null, deviceCopy = false) => {
    p.context.__a = [NET, target, target, wire, text, deviceCopy, row];
    return p.run('e2eRememberDmHistory(...__a)');
  };
  // → for each line: its text, 'copy' (refused as a copy) or undefined (nothing readable).
  const read = async (lines, opts = {}) => {
    p.context.__l = lines; p.context.__copies = new Set(); p.context.__opts = opts;
    const m = await p.run(`e2eReadDmHistory(${K(NET)}, ${K(target)}, __l, { copies: __copies, ...__opts })`);
    return lines.map(l => p.context.__copies.has(l) ? 'copy' : m.get(l));
  };
  const line = (wire, id, ts, extra = {}) => ({ id, ts, from: target, text: wire, kind: 'privmsg', ...extra });
  return { remember, read, line };
}

test('FBL-2-4: a remembered Signal text opens in the log row it arrived in, and in no other', async () => {
  const bob = await party('bob');
  const { remember, read, line } = historyApi(bob);
  const W = fakeWire(3), T = now() - 86400;
  await remember(W, 'yes, go ahead', { id: 10, ts: T });       // opened live in log row 10
  assert.deepEqual(await read([line(W, 10, T)]), ['yes, go ahead'], 'its own row opens');
  // The same ciphertext sent or logged again: a new log id, a new time.
  assert.deepEqual(await read([line(W, 99, T + 500)]), ['copy'], 'a copy in another row gets no text');
  assert.deepEqual(await read([line(W, 99, T + 500), line(W, 10, T)]), ['copy', 'yes, go ahead']);
  // After a reload (same browser storage) nothing changes: history stays readable.
  const again = await reload(bob);
  const api2 = historyApi(again);
  assert.deepEqual(await api2.read([api2.line(W, 10, T)]), ['yes, go ahead'], 'the original row opens after every reload');
  assert.deepEqual(await api2.read([api2.line(W, 99, T + 500)]), ['copy']);
  // The live path asks the same record: admitted for its own row, refused for another.
  assert.equal(await api2.remember(W, 'yes, go ahead', { id: 10, ts: T }), true);
  assert.equal(await api2.remember(W, 'yes, go ahead', { id: 99, ts: T + 500 }), false);
});

test('FBL-2-4: a text remembered before this version belongs to the first row that presents it', async () => {
  const bob = await party('bob');
  const { remember, read, line } = historyApi(bob);
  const W = fakeWire(4), T = now() - 7 * 86400;
  await remember(W, 'from 0.5.49');                               // stored without a row, as 0.5.49 did
  // The original and a later copy arrive in one history page: the earliest row has it.
  assert.deepEqual(await read([line(W, 77, T + 900), line(W, 20, T)]), ['copy', 'from 0.5.49']);
  assert.deepEqual(await read([line(W, 77, T + 900)]), ['copy'], 'and the copy stays a copy');
  assert.deepEqual(await read([line(W, 20, T)]), ['from 0.5.49']);
});

test('FBL-2-4: a row without a log id binds its logged time; the id\'d row of that time takes over', async () => {
  const bob = await party('bob');
  const { remember, read, line } = historyApi(bob);
  const W = fakeWire(5), T = now() - 3600;
  await remember(W, 'logged while the vault was locked', { id: 0, ts: T });   // live line, log id not known yet
  assert.deepEqual(await read([line(W, 0, T + 60)]), ['copy'], 'another time: a copy');
  assert.deepEqual(await read([line(W, 31, T)]), ['logged while the vault was locked'], 'the flushed log row (same time) is it');
  assert.deepEqual(await read([line(W, 32, T)]), ['copy'], 'and from then on only that row');
  // A history row with no logged time at all never opens a remembered text.
  const X = fakeWire(6);
  await remember(X, 'x');
  assert.deepEqual(await read([{ from: 'alice', text: X }]), ['copy']);
});

test('FBL-2-4: another device of the account still gets the text, with the row it belongs to', async () => {
  const bob = await party('bob');
  const { remember, line } = historyApi(bob);
  const W = fakeWire(7), T = now() - 60;
  await remember(W, 'for the phone', { id: 41, ts: T });
  bob.context.__l = [{ from: 'alice', text: W }]; bob.context.__bounds = new Map();
  const m = await bob.run(`e2eReadDmHistory(${K(NET)}, 'alice', __l, { cachedOnly: true, bounds: __bounds })`);
  assert.equal(m.get(bob.context.__l[0]), 'for the phone');
  assert.deepEqual([...(bob.context.__bounds.get(bob.context.__l[0]) || [])], [41, T]);
});

// The functions of app.js that build history rows, in a page context of their own.
function appFunctions(p, names) {
  const body = name => {
    const at = APP.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.ok(at >= 0, `app.js has ${name}`);
    return APP.slice(at, APP.indexOf('\n}', at) + 2);
  };
  const constant = name => (new RegExp(`^const ${name} ?= ?[^\\n]*;$`, 'm').exec(APP) || [''])[0];
  p.run(`var _isDMTarget = t => !/^[#&+!]/.test(t), _isPskHistoryWire = () => false, _e2eCapturePskIngress = () => null,
    _e2eCapturePskAttempt = () => null, restoreSignalReactionReference = async () => {}, _pskStripServerFields = r => r,
    _pskLockRow = () => {}, _pskCheckPublication = () => {};`);
  p.run(['DM_HISTORY_LOCKED', 'DM_HISTORY_UNAVAILABLE', 'DM_HISTORY_COPY'].map(constant).join('\n').replace(/^const /gm, 'var '));
  for (const name of names) p.run(body(name));
}

test('FBL-11-6: a server row with an old ciphertext, a new id and a made-up _dmHistoryWire is not shown as a message', async () => {
  const bob = await party('bob');
  appFunctions(bob, ['_decryptLogLines', 'dmHistoryRow', '_historyRowKey']);
  bob.context._markPlainLogRows ??= () => {};   // (group E's not-encrypted marks have their own tests)
  const { remember } = historyApi(bob);
  const W = fakeWire(8), T = now() - 7 * 86400;
  await remember(W, 'yes, go ahead', { id: 10, ts: T });          // read last week, in log row 10
  // The server pushes sync_lines: the old ciphertext as a fresh row at the end of the chat,
  // with client-owned fields set so the duplicate check compares something else.
  bob.context.__rows = [{ id: 555, ts: now(), from: 'alice', text: W, kind: 'privmsg', _dmHistoryWire: '[e2edm2]anything', reactionRef: 'forged', encrypted: false }];
  const [row] = await bob.run(`_decryptLogLines('alice', __rows, ${K(NET)})`);
  assert.notEqual(row.text, 'yes, go ahead', 'the old message is not shown again as the newest row');
  assert.equal(row._dmHistoryState, 'copy');
  assert.match(row.text, /Copy of an encrypted message you already received/);
  assert.equal(row._dmHistoryWire, W, 'the row\'s wire is the line\'s own text, whatever the server sent along');
  assert.equal(row.reactionRef, null);
  // The row it was logged in still opens (a reload shows the same history).
  bob.context.__rows = [{ id: 10, ts: T, from: 'alice', text: W, kind: 'privmsg' }];
  const [orig] = await bob.run(`_decryptLogLines('alice', __rows, ${K(NET)})`);
  assert.equal(orig.text, 'yes, go ahead');
  assert.equal(orig._dmHistoryState, 'ready');
  // The duplicate check: a copy never stands in for (or hides) the original.
  bob.context.__a = orig; bob.context.__b = row;
  assert.notEqual(bob.run('_historyRowKey(__a)'), bob.run('_historyRowKey(__b)'));
});

test('FBL-11-6: a server-supplied _dmHistoryWire cannot hide the "part i of n" of a v3 piece', async () => {
  const { alice, bob } = await established();
  appFunctions(bob, ['_decryptLogLines', 'dmHistoryRow']);
  bob.context._markPlainLogRows ??= () => {};   // (group E's not-encrypted marks have their own tests)
  const piece = await send(alice, 'bob', 'do NOT pay ', ['abcdef' + 'cIRCf1', 0, 2]);
  const row = { id: ++logId, ts: now() };
  assert.equal((await receive(bob, 'alice', piece.wire, { row })).plaintext, 'do NOT pay ');
  await historyApi(bob).remember(piece.wire, 'do NOT pay ', row);
  bob.context.__rows = [{ ...row, from: 'alice', text: piece.wire, kind: 'privmsg', _dmHistoryWire: fakeWire(1) }];
  const [shown] = await bob.run(`_decryptLogLines('alice', __rows, ${K(NET)})`);
  assert.equal(shown.text, 'do NOT pay ');
  const tag = bob.run('e2ePieceOf')(shown._dmHistoryWire);
  assert.ok(tag && tag.n === 2 && tag.i === 0, 'the row is still known as part 1 of 2');
});

test('FBL-2-4: a line that opens a second time in another log row comes back as a copy (the last check before display)', async () => {
  const { alice, bob } = await established();
  const m = await send(alice, 'bob', 'send the 500 to carol now');
  const row = { id: ++logId, ts: now() - 30 };
  assert.equal((await receive(bob, 'alice', m.wire, { row })).plaintext, 'send the 500 to carol now');
  await historyApi(bob).remember(m.wire, 'send the 500 to carol now', row);   // what app.js does for a shown line
  // Another tab of this browser (same storage) that missed the line: the recent key would
  // open it once. The same log row: fine. A re-sent copy (a new row): refused.
  const tab = async () => { const t = await reload(bob);
    t.context.__s = structuredClone(bob.session('alice'));
    t.run(`E2E.dmSessions[${K(key('alice'))}] = __s; E2E._pageStart = Date.now() - 3600 * 1000;`); return t; };
  const same = await receive(await tab(), 'alice', m.wire, { row });
  assert.equal(same.plaintext, 'send the 500 to carol now', 'the same live line in a second tab still opens');
  const copy = await receive(await tab(), 'alice', m.wire, { row: { id: ++logId, ts: now() } });
  assert.notEqual(copy.plaintext, 'send the 500 to carol now');
  assert.equal(copy.dmCopy, true);
  assert.match(copy.plaintext, /^🔐 Copy of an encrypted message you already received/);
  assert.equal(bob.run('e2eClassifyProblem')(copy.plaintext), null, 'no "how to fix" pop-up for it');
  // Logged twice at one time (a bouncer playing it back): dropped quietly.
  const twice = await receive(await tab(), 'alice', m.wire, { row: { id: ++logId, ts: row.ts } });
  assert.equal(twice.duplicate, true);
});

// The chat buffer functions of app.js (rows on screen), with the page around them stubbed.
function appBuffers(p) {
  p.context._markPlainLogRows ??= () => {};   // (group E's not-encrypted marks have their own tests)
  appFunctions(p, ['_decryptLogLines', 'dmHistoryRow', '_historyRowKey', '_historyRowAlias', '_historyRowKeys', '_isUnreadSignalRow',
    'applyHeldDmHistory', 'isUnreadSignalHistory', 'signalHistoryRowOf', 'markSignalRowCopy', 'restoreCachedDmHistory', 'lockCachedDmHistory']);
  p.run(`var _livePendingSignalRows = new WeakSet(), _dmShownRows = new WeakSet(), conversationHistory = new Map(),
    bk = (c, t) => c + '/' + String(t).toLowerCase(), _splitParse = k => [k.slice(0, k.indexOf('/')), k.slice(k.indexOf('/') + 1)],
    isActive = () => false, renderChat = () => {}, renderSplitChat = () => {}, _splitActive = false, _splitTarget = null,
    refreshReactionRows = () => {}, _sealRestoreAll = async () => {}, e2eCanRecoverSignalHistory = () => false,
    isMessagesActive = () => false, renderMessagesView = () => {}, ENCRYPTED_LOCKED_INCOMPLETE = 'hidden';
    getBuf = (c, t) => (buffers[bk(c, t)] ||= []);`);
  return p.run(`getBuf(${K(NET)}, 'alice')`);
}

test('FBL-2-4: on screen, a text another device sends fills one row; a refused copy stays refused after lock and unlock', async () => {
  const bob = await party('bob');
  const buf = appBuffers(bob);
  const { remember } = historyApi(bob);
  const W = fakeWire(11), T = now() - 5000;
  const row = (id, ts, state) => ({ id, ts, from: 'alice', text: '…', kind: 'privmsg', encrypted: true, _dmHistoryWire: W, _dmHistoryState: state });
  // Two unreadable rows with one ciphertext (the original and a re-sent copy): a text from
  // another device of the account goes to the earlier one only.
  buf.push(row(50, T, 'unavailable'), row(90, T + 700, 'unavailable'));
  assert.deepEqual([...bob.run(`signalHistoryRowOf(${K(NET)}, 'alice', 'alice', ${K(W)}, true)`)], [50, T]);
  assert.equal(bob.run(`applyHeldDmHistory(${K(NET)}, 'alice', 'alice', ${K(W)}, 'synced text', true)`), true);
  assert.deepEqual(Array.from(buf, r => r._dmHistoryState), ['ready', 'copy']);
  assert.equal(buf[0].text, 'synced text');
  assert.match(buf[1].text, /^🔐 Copy of an encrypted message/);
  await remember(W, 'synced text', [50, T], true);
  // Nothing fills the copy afterwards.
  bob.run(`applyHeldDmHistory(${K(NET)}, 'alice', 'alice', ${K(W)}, 'synced text')`);
  assert.equal(buf[1]._dmHistoryState, 'copy');
  assert.match(buf[1].text, /^🔐 Copy of an encrypted message/);
  assert.equal(!!bob.run(`isUnreadSignalHistory(${K(NET)}, 'alice', 'alice', ${K(W)})`), false, 'no unread row is left for that ciphertext');
  // Lock, then unlock: the shown row reopens, the copy is judged again and stays a copy.
  bob.run('lockCachedDmHistory()');
  assert.deepEqual(Array.from(buf, r => r._dmHistoryState), ['locked', 'locked']);
  await bob.run(`restoreCachedDmHistory(${K(NET)}, 'alice')`);
  assert.deepEqual(Array.from(buf, r => r._dmHistoryState), ['ready', 'copy']);
  assert.equal(buf[0].text, 'synced text');
  // An own row drawn with this device's clock (not the logged time) reopens too: it was shown.
  const X = fakeWire(12);
  await remember(X, 'my own line', [70, T + 3]);
  buf.push({ id: 70, ts: T + 1, from: 'alice', text: 'my own line', kind: 'privmsg', encrypted: true, _dmHistoryWire: X, _dmHistoryState: 'ready' });
  bob.run('lockCachedDmHistory()');
  await bob.run(`restoreCachedDmHistory(${K(NET)}, 'alice')`);
  assert.equal(buf[2].text, 'my own line');
  // The row keys: the copy never hides the original; a copy logged at the original's own
  // time (a line logged twice) is dropped beside it.
  const keys = bob.run(`_historyRowKeys(getBuf(${K(NET)}, 'alice'))`);
  bob.context.__r = row(91, T, 'copy');
  assert.equal(keys.has(bob.run('_historyRowKey(__r)')), true, 'a same-time copy of the shown original is a duplicate');
  bob.context.__r = row(92, T + 999, 'copy');
  assert.equal(keys.has(bob.run('_historyRowKey(__r)')), false, 'a copy at another time is its own (marked) row');
});

// ═══ FBL-11-1 ═══════════════════════════════════════════════════════════════════════════
// bob read three messages from alice. The account server kept every sealed session revision
// it was sent, and now hands one back (e2e_live_receive) together with an old line.
async function threeRead() {
  const { alice, bob } = await established();
  const sent = [];
  for (const text of ['one', 'send the 500 to carol now', 'three']) {
    const m = await send(alice, 'bob', text);
    const row = { id: ++logId, ts: now() - 600 };
    assert.equal((await receive(bob, 'alice', m.wire, { row })).plaintext, text);
    await historyApi(bob).remember(m.wire, text, row);           // app.js records each shown line
    sent.push({ ...m, text, row });
  }
  // The revision the account server replaced when bob opened message 2 (it has them all).
  const target = sent[1];
  const before = bob.revisions.filter(r => r.nick === key('alice') && r.Nr <= target.env.h.n).at(-1);
  assert.ok(before, 'the server holds the revision from before that message');
  return { alice, bob, sent, target, before };
}
const liveReceive = (p, previous) => { p.context.__ev = { type: 'e2e_live_receive', partner: key('alice'), previous }; return p.run('e2eHandleEvent(__ev)'); };

test('FBL-11-1: after a reload, an older sealed session revision does not replay a read message as new', async () => {
  const { bob, target, before } = await threeRead();
  const page = await reload(bob);
  await liveReceive(page, before.blob);
  const r = await receive(page, 'alice', target.wire, { row: { id: ++logId, ts: now() } });
  assert.notEqual(r.plaintext, target.text, 'the read message is not shown again');
  assert.ok(!r.siblingReceive);
});

test('FBL-11-1: the floor alone stops it (no remembered texts on this browser)', async () => {
  const { bob, target, before } = await threeRead();
  const page = await reload(bob, { idb: fakeIdb() });             // history cache gone, epoch marks kept
  assert.ok(page.run(`_e2eDev().ep[${K(key('alice'))}]`) > before.epoch, 'this browser knows newer revisions');
  await liveReceive(page, before.blob);
  const r = await receive(page, 'alice', target.wire, { row: { id: ++logId, ts: now() } });
  assert.notEqual(r.plaintext, target.text);
  assert.match(r.plaintext, /could not be authenticated/);
});

test('FBL-11-1: the shown-message record alone stops it (no epoch marks on this browser)', async () => {
  const { bob, target, before } = await threeRead();
  const page = await reload(bob, { ls: new Map() });              // localStorage cleared, history cache kept
  await liveReceive(page, before.blob);
  const r = await receive(page, 'alice', target.wire, { row: { id: ++logId, ts: now() } });
  assert.notEqual(r.plaintext, target.text);
  assert.equal(r.dmCopy, true);
});

test('FBL-11-1: a sibling device that loads the session after another one opened a live line still reads it once', async () => {
  const { alice, bob } = await established();
  const m = await send(alice, 'bob', 'for both devices');
  const row = { id: ++logId, ts: now() };
  const beforeEpoch = bob.session('alice').epoch;
  assert.equal((await receive(bob, 'alice', m.wire, { row })).plaintext, 'for both devices');
  const previous = bob.revisions.filter(r => r.nick === key('alice') && r.epoch === beforeEpoch).at(-1);
  // bob's phone: another browser (its own storage; it last knew the session as it was before
  // that line), which loaded the current session a moment ago.
  const marks = new Map([['cryptirc_e2e_dev_bob', JSON.stringify({ seq: 0, ep: { [key('alice')]: previous.epoch }, gen: {}, st: '' })]]);
  const phone = await reload(bob, { idb: fakeIdb(), ls: marks });
  assert.ok(phone.session('alice').Nr > m.env.h.n, 'the phone only has the session past that line');
  await liveReceive(phone, previous.blob);
  const r = await receive(phone, 'alice', m.wire, { row });
  assert.equal(r.plaintext, 'for both devices');
  assert.equal(r.siblingReceive, true);
  // Once: the same line again (a new log row) is refused.
  await historyApi(phone).remember(m.wire, 'for both devices', row);
  await liveReceive(phone, previous.blob);
  assert.notEqual((await receive(phone, 'alice', m.wire, { row: { id: ++logId, ts: now() + 5 } })).plaintext, 'for both devices');
});

// ═══ FBL-11-2 ═══════════════════════════════════════════════════════════════════════════
// Both sides started at once. The winner keeps its own session and reads the other side's
// messages in flight with a side session built from their key exchange.
async function simultaneous() {
  let { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle({ otpk: false }));
  await keyAnswer(bob, 'alice', alice.bundle({ otpk: false }));
  const cmp = Buffer.compare(Buffer.from(alice.dhPub, 'base64'), Buffer.from(bob.dhPub, 'base64'));
  const [winner, loser] = cmp < 0 ? [alice, bob] : [bob, alice];
  const offer = offerOf(loser, winner.me);
  assert.equal(offer.used_otpk_id, null, 'the losing key exchange used no one-time prekey (the replayable case)');
  const m0 = await send(loser, winner.me, 'in flight 0'), m1 = await send(loser, winner.me, 'in flight 1');
  await receive(winner, loser.me, offerWire(offer));
  const row0 = { id: ++logId, ts: now() - 20 };
  const r0 = await receive(winner, loser.me, m0.wire, { row: row0 });
  assert.equal(r0.plaintext, 'in flight 0', 'the winner reads the loser\'s first message with the side session');
  const inline = m => '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: offer }));
  return { winner, loser, offer, m0, m1, inline, row0 };
}

test('FBL-11-2: a delivered side-session message is not opened again from its key exchange', async () => {
  const { winner, loser, m0, m1, inline } = await simultaneous();
  for (let i = 0; i < 3; i++) {
    const r = await receive(winner, loser.me, inline(m0));
    assert.notEqual(r.plaintext, 'in flight 0', `replay ${i + 1} is not shown`);
    assert.match(r.plaintext, /ignored: an old Signal key exchange|could not be authenticated/);
  }
  // The rest of the flight still opens (once).
  assert.equal((await receive(winner, loser.me, m1.wire)).plaintext, 'in flight 1');
  assert.notEqual((await receive(winner, loser.me, inline(m1))).plaintext, 'in flight 1');
});

test('FBL-11-2: after a reload the side session is rebuilt only for messages not yet delivered', async () => {
  const { winner, loser, m0, m1, inline } = await simultaneous();
  const page = await reload(winner);
  assert.ok(page.session(loser.me).glareEphs?.length, 'the installed session records the simultaneous start');
  const replay = await receive(page, loser.me, inline(m0));
  assert.notEqual(replay.plaintext, 'in flight 0', 'the message shown before the reload is not shown again');
  // A message still in flight (never delivered) opens after the reload, as before.
  assert.equal((await receive(page, loser.me, inline(m1))).plaintext, 'in flight 1');
  assert.notEqual((await receive(page, loser.me, inline(m0))).plaintext, 'in flight 0', 'not through the rebuilt side session either');
});

test('FBL-11-2: another device of the account that gets the same live line still opens it', async () => {
  const { winner, loser, m0, inline, row0 } = await simultaneous();
  // The other device holds the same installed session (with the first device's record of
  // the delivered message) and receives the very same line: same log row.
  const other = await reload(winner, { idb: fakeIdb(), ls: new Map() });
  assert.equal((await receive(other, loser.me, inline(m0), { row: row0 })).plaintext, 'in flight 0');
  // The line sent again (another log row) is refused there too.
  const third = await reload(winner, { idb: fakeIdb(), ls: new Map() });
  assert.notEqual((await receive(third, loser.me, inline(m0), { row: { id: ++logId, ts: now() } })).plaintext, 'in flight 0');
});

// ═══ FBL-1-2 ════════════════════════════════════════════════════════════════════════════
test('FBL-1-2: a key exchange with its signed date removed is refused, also on first contact', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  assert.ok(Number.isSafeInteger(offer.ts) && offer.ts_sig, 'a current CryptIRC dates its key exchange');
  const first = await send(alice, 'bob', 'the door code is 4711');
  // Someone on the way kept the lines and delivers them later with both date fields removed
  // (the key-exchange signature does not cover them).
  const { ts, ts_sig, ...stripped } = offer;
  await receive(bob, 'alice', offerWire(stripped));
  const r = await receive(bob, 'alice', first.wire);
  assert.notEqual(r.plaintext, 'the door code is 4711', 'the recording does not set up a chat');
  assert.equal(bob.session('alice'), undefined);
  assert.equal(bob.pin('alice'), undefined, 'and pins nothing');
  // Inline with the message: said in the chat.
  const inline = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: stripped })));
  assert.match(inline.plaintext, /^🔐 \[ignored: an old Signal key exchange from alice arrived without its signed date/);
  // The genuine, dated key exchange still works: the message that waited for it opens.
  await receive(bob, 'alice', offerWire(offer));
  assert.ok(bob.showed('the door code is 4711'), 'the held first message is shown once the real key exchange arrives');
  const next = await send(alice, 'bob', 'and a second one');
  assert.equal((await receive(bob, 'alice', next.wire)).plaintext, 'and a second one');
});

test('FBL-1-2: a contact this account only ever called itself gets no exemption either', async () => {
  const { alice, bob } = await established();          // bob pinned alice from her dated offer …
  const { alice: a2, bob: b2 } = await pair();
  // … here bob was always the one who started: his pin for alice has no `to` mark.
  await keyAnswer(b2, 'alice', a2.bundle());
  assert.notEqual(b2.sealedPin('alice')?.to, 1);
  await b2.run(`_e2eDropSession(${K(key('alice'))})`).catch(() => {});
  b2.run(`delete E2E.dmSessions[${K(key('alice'))}]`);
  await keyAnswer(a2, 'bob', b2.bundle());
  const { ts, ts_sig, ...stripped } = offerOf(a2, 'bob');
  const first = await send(a2, 'bob', 'old news');
  await receive(b2, 'alice', offerWire(stripped));
  assert.notEqual((await receive(b2, 'alice', first.wire)).plaintext, 'old news');
  void alice; void bob;
});

// ═══ FBL-1-7 ════════════════════════════════════════════════════════════════════════════
// A relay replaces the signing key in a key exchange with its own and signs again (every
// signed field is public). The session can never work (the real keys are bound into it).
async function resigned(p, offer) {
  const mallory = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const forged = { ...offer, sender_sign_ik: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', mallory.publicKey))) };
  const sig = async data => b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, mallory.privateKey, data)));
  p.context.__h = forged;
  forged.sender_sign_sig = await sig(await p.run('_x3dhHeaderSigData(__h)'));
  forged.ts_sig = await sig(await p.run('_e2eOfferTimeSigData(__h)'));
  return forged;
}

test('FBL-1-7: a key exchange re-signed by someone on the way leaves no pin; the real contact is not a "key change"', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  const forged = await resigned(bob, offer);
  const first = await send(alice, 'bob', 'hi bob, alice here');
  // The forged key exchange arrives first, on its own line; then alice's real first message.
  await receive(bob, 'alice', offerWire(forged));
  assert.equal(bob.sealedPin('alice'), undefined, 'nothing is written to the account\'s pins before a message authenticates');
  assert.ok(!bob.said(/now end-to-end encrypted/), 'and no "now encrypted" line is shown yet');
  const r = await receive(bob, 'alice', first.wire);
  assert.notEqual(r.plaintext, 'hi bob, alice here', '(the forged setup cannot open alice\'s message)');
  assert.equal(bob.sealedPin('alice'), undefined);
  // alice's real key exchange arrives (her CryptIRC sends it again until bob answers): the
  // message that waited opens, and the next one too.
  bob.notices.length = 0;
  await receive(bob, 'alice', offerWire(offer));
  assert.ok(bob.showed('hi bob, alice here'), 'the held first message is shown');
  const again = await send(alice, 'bob', 'second try');
  const ok = await receive(bob, 'alice', again.wire);
  assert.equal(ok.plaintext, 'second try', 'the real contact sets the chat up');
  assert.ok(!bob.said(/KEY CHANGE|DIFFERENT identity key/i), 'without a key-change alarm');
  assert.equal(bob.sealedPin('alice')?.fp, alice.fp, 'and is the pinned identity');
  assert.equal(bob.notices.filter(n => /now end-to-end encrypted/.test(n.text)).length, 1, 'the first-contact line is shown once, for the real identity');
});

test('FBL-1-7: a key exchange made for someone else leaves nothing behind', async () => {
  const { alice, bob } = await pair();
  const carol = await party('carol');
  await carol.publish();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');                      // signed by alice, meant for bob
  const first = await send(alice, 'bob', 'for bob only');
  const r = await receive(carol, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: offer })));
  assert.notEqual(r.plaintext, 'for bob only');
  assert.equal(carol.pin('alice'), undefined, 'no pin');
  assert.equal(carol.sealedPin('alice'), undefined);
  assert.equal(carol.session('alice'), undefined, 'no session');
  assert.ok(!carol.said(/now end-to-end encrypted/));
});

test('FBL-1-7: first contact still pins automatically once the first message opens (and survives a reload in between)', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));
  assert.ok(bob.session('alice'), 'the key exchange is taken (waiting for the first message)');
  const page = await reload(bob);                          // the provisional pin lived in the page only
  assert.equal(page.pin('alice'), undefined);
  const first = await send(alice, 'bob', 'hello');
  assert.equal((await receive(page, 'alice', first.wire)).plaintext, 'hello');
  assert.equal(page.sealedPin('alice')?.fp, alice.fp, 'the identity that authenticated is pinned');
  assert.equal(page.sealedPin('alice')?.pq, 1);
  // FBL-1-1: the phrase is a slow hash now; on this path its line follows the pin a moment later.
  for (let i = 0; i < 200 && !page.said(/Messages with alice are now end-to-end encrypted\. Safety phrase:/); i++) await new Promise(r => setTimeout(r, 10));
  assert.ok(page.said(/Messages with alice are now end-to-end encrypted\. Safety phrase:/));
});

// ═══ FBL-1-8 ════════════════════════════════════════════════════════════════════════════
test('FBL-1-8: a key exchange that set up a chat is refused under another nick and on another connection', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle({ otpk: false }));     // no one-time prekey: re-derivable for ever
  const offer = offerOf(alice, 'bob');
  await receive(bob, 'alice', offerWire(offer));
  const first = await send(alice, 'bob', 'hello bob');
  assert.equal((await receive(bob, 'alice', first.wire)).plaintext, 'hello bob');
  // The recorded lines again, from the nick "erin".
  await receive(bob, 'erin', offerWire(offer));
  const r = await receive(bob, 'erin', first.wire);
  assert.notEqual(r.plaintext, 'hello bob', 'alice\'s recorded message does not open under erin');
  assert.equal(bob.pin('erin'), undefined, 'alice\'s identity is not pinned under erin');
  assert.equal(bob.session('erin'), undefined);
  const inline = await receive(bob, 'erin', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: offer })));
  assert.match(inline.plaintext, /ignored: an old Signal key exchange from erin was sent again/);
  // … and on bob's other connection.
  bob.context.__h = offer;
  const other = await bob.run(`e2eEstablishResponderSession('alice', __h, { connId: ${K(NET2)} })`);
  assert.equal(other.ok, false);
  assert.equal(other.why, 'replayed');
  assert.equal(bob.session('alice', NET2), undefined);
  // After the chat was closed, too.
  bob.context._e2eDevSessPut = async () => undefined;
  await bob.run(`_e2eDropSession(${K(key('alice'))})`);
  bob.run(`_e2eStateSetDm(${K(key('alice'))}, false, true)`);
  await receive(bob, 'erin', offerWire(offer));
  assert.equal(bob.session('erin'), undefined);
  assert.equal(bob.pin('erin'), undefined);
});

test('FBL-1-8: the same person under a new nick with a NEW key exchange still gets a chat', async () => {
  const { alice, bob } = await established();
  // alice (now "alice2") starts again: a fresh key exchange of the same identity.
  const fresh = await party('alice', { keys: alice.context.__keys });
  await fresh.publish();
  await keyAnswer(fresh, 'bob', bob.bundle());
  await receive(bob, 'alice2', offerWire(offerOf(fresh, 'bob')));
  const m = await send(fresh, 'bob', 'new nick, same me');
  assert.equal((await receive(bob, 'alice2', m.wire)).plaintext, 'new nick, same me');
});

// ═══ FBL-1-3 ════════════════════════════════════════════════════════════════════════════
const pqNotice = /without post-quantum protection/;
const lacksPq = (p, nick) => p.run(`e2eDmSessionLacksPq(${K(nick)}, ${K(NET)})`);

test('FBL-1-3: a stripped key answer from a contact whose CryptIRC has post-quantum setup: nothing is set up, the user is asked', async () => {
  const { alice, bob } = await pair();
  // alice pinned bob long ago (before post-quantum setup existed: no pq mark on the pin).
  alice.run(`E2E.trustStore[${K(key('bob'))}] = { fingerprint: ${K(bob.fp)}, verified: false, keyChanged: false, pendingFingerprint: null };
    E2E.state.trust[${K(key('bob'))}] = { fp: ${K(bob.fp)}, ver: false, t: 1, n: 1 }; E2E.state.dm[${K(key('bob'))}] = { on: 1, n: 1 };`);
  // Someone on the way removes the post-quantum prekey from bob's key answer (the answer
  // still says bob's CryptIRC is 0.5.49 or newer).
  const outcome = [];
  const s = await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { readsF1: true, done: r => outcome.push(r) });
  assert.equal(s, undefined, 'no classic session is set up behind the user\'s back');
  assert.deepEqual(outcome, ['pq-missing'], 'the typed message is held with that reason');
  assert.ok(alice.said(/bob's keys arrived without post-quantum protection, although bob's CryptIRC supports it/), 'the chat says what happened');
  const ask = alice.notices.find(n => n.extras?.e2eFixCode === 'pq-missing');
  assert.ok(ask, 'a "How to fix" question is offered');
  const guide = alice.run(`_e2eFixGuide('pq-missing', ${K(NET)}, 'bob')`);
  assert.deepEqual(Array.from(guide.you, step => step.cmd), ['/encrypt on bob', '/encrypt classic bob']);
  assert.ok(guide.you[1].confirm, 'setting up without it is confirmed first');
  assert.match(alice.run(`_e2eBundleFailure('bob', 'pq-missing')`), /not sent.*\/encrypt classic bob/);
  // The user chooses "set up without it": the choice asks for the keys again (J2: and goes
  // with that one key request, not with the nick).
  alice.frames.length = 0;
  await alice.run(`handleEncryptCommand(['classic', 'bob'], ${K(NET)}, 'bob', 'bob')`);
  await settle();
  assert.ok(alice.frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === 'bob'), 'the keys are asked for again');
  const asked = alice.run(`E2E._pendingOn[${K(key('bob'))}]`);
  assert.equal(asked?.classicOk, true, 'the choice goes with that request');
  // … and the stripped answer to it is accepted, said in the chat, and marked on the chat.
  alice.notices.length = 0;
  const classic = await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { readsF1: true, request: asked });
  assert.ok(classic && classic.pqxdh !== 1, 'a classic session, by the user\'s choice');
  assert.ok(alice.said(/set up without post-quantum protection, as you chose/));
  assert.equal(lacksPq(alice, 'bob'), true, 'the lasting marker is on');
  // The choice was for that one setup.
  const again = [];
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { readsF1: true, restart: true, done: r => again.push(r) });
  assert.deepEqual(again, ['pq-missing']);
  assert.equal(alice.session('bob').startEph, classic.startEph, 'the existing session stays as it is');
});

test('FBL-1-3: a contact that had post-quantum protection before is never set up without it silently', async () => {
  const { alice, bob } = await established();
  assert.equal(alice.sealedPin('bob').pq, 1);
  const before = alice.session('bob').startEph, outcome = [];
  alice.notices.length = 0;
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { restart: true, done: r => outcome.push(r) });
  assert.equal(alice.session('bob').startEph, before, 'the post-quantum session is not replaced by a classic one');
  assert.deepEqual(outcome, ['pq-missing']);
  assert.ok(alice.said(/although bob had it before/));
  assert.equal(lacksPq(alice, 'bob'), false);
});

test('FBL-1-3: a signed post-quantum prekey is remembered for the pinned identity even when that setup does not finish', async () => {
  const { alice, bob } = await pair();
  alice.context._e2eRequestSession = async () => null;            // the setup stops after the pin (connection lost)
  await keyAnswer(alice, 'bob', bob.bundle());
  assert.equal(alice.session('bob'), undefined);
  assert.equal(alice.sealedPin('bob')?.pq, 1, 'the pin knows bob has post-quantum setup');
  alice.context._e2eRequestSession = async partner => ({ blob: partner === '__state__' ? 'state' : '', floor_blob: '' });
  const outcome = [];
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { done: r => outcome.push(r) });   // the retry, stripped
  assert.deepEqual(outcome, ['pq-missing'], 'the retry is not a silent classic setup');
});

test('FBL-1-3: classic setup with a contact whose CryptIRC has no post-quantum key yet still works, and says so every time', async () => {
  const alice = await party('alice'), bob = await party('bob', { mlkem: false });   // bob never published one
  await alice.publish(); await bob.publish();
  assert.equal(bob.published.pq_prekey, undefined);
  const first = await keyAnswer(alice, 'bob', bob.bundle());
  assert.ok(first && first.pqxdh !== 1, 'classic setup works');
  assert.equal(alice.notices.filter(n => pqNotice.test(n.text)).length, 1, 'said on first contact');
  // /encrypt restart, as the notice suggests: the second classic setup is said again.
  alice.notices.length = 0;
  const second = await keyAnswer(alice, 'bob', bob.bundle(), { restart: true });
  assert.notEqual(second.startEph, first.startEph);
  assert.equal(alice.notices.filter(n => pqNotice.test(n.text)).length, 1, 'said again on the second setup (it used to be silent)');
  assert.equal(lacksPq(alice, 'bob'), true, 'and the chat keeps its marker');
  // bob's side: his page cannot do it, and says so.
  await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));
  const m = await send(alice, 'bob', 'classic but encrypted');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'classic but encrypted');
  assert.ok(bob.said(/without post-quantum protection: this device could not load it/));
  assert.equal(lacksPq(bob, 'alice'), true);
});

test('FBL-1-3: a key exchange sent to us without the post-quantum part is held until the user chooses', async () => {
  const { alice, bob } = await pair();
  // bob's key answer reached alice without its post-quantum prekey (alice is told on her
  // side); her key exchange is classic although bob has a post-quantum key published.
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }));
  const offer = offerOf(alice, 'bob');
  assert.equal(offer.pq_ct, undefined);
  const first = await send(alice, 'bob', 'hi bob');
  await receive(bob, 'alice', offerWire(offer));
  assert.equal(bob.session('alice'), undefined, 'not accepted');
  const r = await receive(bob, 'alice', first.wire);
  assert.notEqual(r.plaintext, 'hi bob');
  assert.equal(bob.session('alice'), undefined);
  assert.ok(bob.said(/alice set up encryption with you without post-quantum protection, although both of you support it/));
  assert.ok(bob.notices.some(n => n.extras?.e2eFixCode === 'pq-missing-in'), 'with a "How to fix" question');
  const guide = bob.run(`_e2eFixGuide('pq-missing-in', ${K(NET)}, 'alice')`);
  assert.deepEqual(Array.from(guide.you, step => step.cmd), ['/encrypt restart alice', '/encrypt classic alice']);
  // The user accepts: the held key exchange is taken, the held message is shown, the chat is marked.
  bob.notices.length = 0;
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle();
  assert.ok(bob.session('alice'), 'the session is set up now');
  assert.ok(bob.showed('hi bob'), 'the held message is shown');
  assert.ok(bob.said(/set up without post-quantum protection, as you chose/));
  assert.equal(lacksPq(bob, 'alice'), true);
  const next = await send(alice, 'bob', 'and on');
  assert.equal((await receive(bob, 'alice', next.wire)).plaintext, 'and on');
});

test('FBL-1-3: the same message inline with a classic key exchange is held too, and nothing is asked without a setup waiting', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }));
  const first = await send(alice, 'bob', 'inline');
  const r = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: offerOf(alice, 'bob') })));
  assert.match(r.plaintext, /^🔐 \[held: alice set up encryption without post-quantum protection/);
  assert.equal(r.historyPending, true);
  const carol = await party('carol');
  await carol.run(`handleEncryptCommand(['classic', 'erin'], ${K(NET)}, 'erin', 'erin')`);
  assert.ok(carol.said(/Nothing is waiting for this choice with erin/));
});

test('FBL-1-3: the chat\'s marker is in the lock, the Encryption panel and /encrypt verify', () => {
  assert.match(ENGINE, /const noPq = st\.mode === 'dm' && e2eDmSessionLacksPq\(t, active\.conn_id\) === true;/);
  assert.match(ENGINE, /noPq \? ' — without post-quantum protection \(restart the Signal session to add it\)' : ''/);
  assert.match(APP, /data-e2e-nopq>⚠️ Missing the newest protection \(post-quantum\)\. Restart the Signal session to add it\./);
});

// ═══ Wire compatibility with CryptIRC 0.5.47 – 0.5.49 ═══════════════════════════════════
const older = { skip: OLD ? false : 'set CRYPTIRC_E2E_OLD to the e2e.js of 0.5.47 – 0.5.49' };
// The f1 lines of a key exchange as `who` sends them to a CryptIRC that reads f1.
const offerF1 = (who, nick) => { who.context.__h = offerOf(who, nick); return who.run(`_e2eHeaderLines(__h, ${K(nick)}, ${K(NET)}, 'f1')`)[0]; };
// A long message as `who` sends it: f1 fragments (one group text), or v3 pieces.
async function sendLong(who, nick, text, mode) {
  who.context.__t = text;
  if (mode === 'f1') {
    const plan = who.run(`_e2ePlan(__t, 'dm', 300)`);
    assert.equal(plan.mode, 'f1');
    who.context.__f = { f: [plan.id, plan.n] };
    who.context.__env = await who.run(`_e2eEncryptAndCommit(${K(key(nick))}, __t, false, null, __f)`);
    return [who.run(`_e2eFragJoin('dm', _e2eFragEncodeEnv('dm', __env), __f.f[0], __f.f[1])`)];
  }
  const id = who.run('_e2eNewPieceId()'), half = Math.ceil(text.length / 2);
  const parts = [text.slice(0, half), text.slice(half)], wires = [];
  for (const [i, part] of parts.entries()) wires.push((await send(who, nick, part, [id, i, parts.length])).wire);
  return wires;
}

for (const [label, aliceEngine, bobEngine] of [['an older alice starts a chat with this bob', OLD, ENGINE], ['this alice starts a chat with an older bob', ENGINE, OLD]]) {
  test(`works with 0.5.47 – 0.5.49: ${label} (PQXDH, compact and one-line key exchange, long messages)`, older, async () => {
    const alice = await party('alice', { engine: aliceEngine }), bob = await party('bob', { engine: bobEngine });
    await alice.publish(); await bob.publish();
    // 0.5.47 and 0.5.48 have no f1: the key exchange goes as one line, long messages as pieces.
    const f1 = [alice, bob].every(p => p.run(`typeof _e2eFragJoin === 'function' && typeof _e2eOfferPack === 'function'`));
    const s = await keyAnswer(alice, 'bob', bob.bundle(), { readsF1: f1 });
    assert.ok(s?.x3dhPending?.pq_ct, 'PQXDH');
    assert.ok(Number.isSafeInteger(s.x3dhPending.ts) && s.x3dhPending.ts_sig, 'a dated key exchange');
    const offerText = f1 ? offerF1(alice, 'bob') : offerWire(offerOf(alice, 'bob'));
    assert.equal(offerText.includes('~f1.'), f1, 'the compact f1 form between two that read it');
    await receive(bob, 'alice', offerText);
    assert.ok(bob.session('alice'), 'the key exchange is read');
    const m1 = await send(alice, 'bob', 'first');
    assert.equal((await receive(bob, 'alice', m1.wire)).plaintext, 'first');
    assert.equal(bob.session('alice').pqxdh, 1);
    const reply = await send(bob, 'alice', 'reply');
    assert.equal((await receive(alice, 'bob', reply.wire)).plaintext, 'reply');
    // Long messages, both formats, both directions.
    const text = 'The quick brown fox jumps over the lazy dog. '.repeat(12);
    for (const [from, to] of [[alice, bob], [bob, alice]]) {
      if (f1) {
        const [group] = await sendLong(from, to.me, text, 'f1');
        assert.equal((await receive(to, from.me, group)).plaintext, text, 'an f1 message opens whole');
      }
      const pieces = await sendLong(from, to.me, text, 'v3');
      const got = [];
      for (const w of pieces) { got.push((await receive(to, from.me, w)).plaintext); assert.equal(to.run('e2ePieceOf')(w).n, 2); }
      assert.equal(got.join(''), text, 'v3 pieces open, each marked as a piece');
    }
    // A restart (a new, signed key exchange) from either side.
    const s2 = await keyAnswer(bob, 'alice', alice.bundle(), { restart: true });
    assert.ok(s2?.x3dhPending?.restart_sig || s2?.x3dhPending, 'a restart key exchange');
    await receive(alice, 'bob', offerWire(offerOf(bob, 'alice')));
    const m2 = await send(bob, 'alice', 'after the restart');
    assert.equal((await receive(alice, 'bob', m2.wire)).plaintext, 'after the restart');
  });
}

test('works with 0.5.49: remembered texts written by 0.5.49 open here, and texts bound here still open in a 0.5.49 tab', older, async () => {
  const oldTab = await party('bob', { engine: OLD });
  const { remember: rememberOld, line } = historyApi(oldTab);
  const W1 = fakeWire(1), W2 = fakeWire(2), T = now() - 86400;
  await rememberOld(W1, 'written by 0.5.49');
  const page = await reload(oldTab);                              // the same browser after the update
  const api = historyApi(page);
  assert.deepEqual(await api.read([line(W1, 5, T)]), ['written by 0.5.49'], 'the old text opens (and is bound to its row)');
  assert.deepEqual(await api.read([line(W1, 6, T + 9)]), ['copy']);
  await api.remember(W2, 'written here', { id: 7, ts: T });
  // A tab still on 0.5.49 shares the storage: it reads both (its own way, without rows).
  const stale = await reload(page, { engine: OLD });
  const staleApi = historyApi(stale);
  assert.deepEqual((await staleApi.read([line(W1, 5, T), line(W2, 7, T)])), ['written by 0.5.49', 'written here']);
});

test('works with 0.5.49: a session saved here (with this version\'s extra fields) loads in 0.5.49', older, async () => {
  const { winner, loser } = await simultaneous();
  const saved = winner.session(loser.me);
  assert.ok(Array.isArray(saved.glareSeen) && saved.glareSeen.length, 'this version records delivered side-session messages');
  const stale = await reload(winner, { engine: OLD });
  assert.equal(stale.session(loser.me).startEph, saved.startEph);
  const m = await send(stale, loser.me, 'sent by the 0.5.49 tab');
  // (the loser still holds its own session; the winner's first message resolves the start)
  await receive(loser, winner.me, offerWire(offerOf(stale, loser.me)));
  assert.equal((await receive(loser, winner.me, m.wire)).plaintext, 'sent by the 0.5.49 tab');
});

test('FBL-1-3: accepting before any message arrived takes the held key exchange; the next message opens', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }));
  await receive(bob, 'alice', offerWire(offerOf(alice, 'bob')));          // the key exchange alone
  assert.equal(bob.session('alice'), undefined);
  assert.equal(bob.pin('alice'), undefined, 'nothing is pinned while it is held');
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle();
  assert.ok(bob.session('alice'), 'the held key exchange is taken');
  const m = await send(alice, 'bob', 'now it opens');
  assert.equal((await receive(bob, 'alice', m.wire)).plaintext, 'now it opens');
  assert.equal(bob.sealedPin('alice')?.fp, alice.fp);
  assert.equal(lacksPq(bob, 'alice'), true);
});

// Merge of groups A and C: FBL-11-3's per-browser record of used key exchanges is written when
// a message proves the session, so a key exchange that arrived alone (possibly a re-signed
// copy, FBL-1-7) is not recorded as used before that.
test('FBL-11-3 with FBL-1-7: a key exchange that arrived alone counts as used on this browser once its first message opens', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  const first = await send(alice, 'bob', 'hello bob');
  bob.context.__h = offer;
  const tag = await bob.run('_e2eOfferTag(__h.ephemeral_pub)');
  const recorded = () => bob.run('JSON.stringify(_e2eLsGet(_e2eDevSpentKey()) || {})');
  assert.ok(tag, 'the key exchange has a tag');
  await receive(bob, 'alice', offerWire(offer));
  assert.ok(!(await recorded()).includes(tag), 'not recorded while no message has authenticated');
  const r = await receive(bob, 'alice', first.wire);
  assert.equal(r.plaintext, 'hello bob');
  assert.ok((await recorded()).includes(tag), 'recorded with the first message');
});
