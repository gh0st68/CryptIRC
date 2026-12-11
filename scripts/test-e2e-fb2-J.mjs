// Second Fable E2E audit (round 2), fixer J: session setup and the ratchet's message formats.
//   FB2-1-1  the responder-side hold for a setup without post-quantum protection no longer fails
//            open (a late or missing answer is not "this account has no post-quantum key")
//   FB2-1-2  /encrypt classic counts for the one setup that was waiting, not for 10 minutes
//   FB2-1-3  prekey lookups that wait behind the page's send queue are not "missing"
//   FB2-1-4  64 nicks with one stray legacy offer fragment each no longer block everyone else
//   FB2-1-5  a signed prekey whose slot did not answer is not dropped from sessions at once
//   FB2-1-6  made-up key exchanges no longer use up the limit of new contacts; a refusal is said
//   FB2-2-1  a replayed Signal line in another JSON spelling is a copy, not a new message
//   FB2-2-3  a v3 piece shown as a notice keeps its "part i of n"
//   FB2-2-4  an f1 message longer than 4096 characters opens from history
//   FB2-2-5  the budget for forged large gaps is charged when the line fails before its tag
//   FB2-2-6  a line that does not authenticate does not produce restart advice at once
// (FB2-2-2 and the one-time key budget of D-3 are Rust tests: src/e2e_frag.rs, src/e2e.rs.)
// Offline: the shipped static/e2e.js (and pq-mlkem.js, parts of app.js) run in node vm
// contexts, one per person, with real WebCrypto keys, real key bundles, key exchanges and
// ratchets, an in-memory IndexedDB and a stand-in for the account server. No servers, browser,
// network or user data.
// Usage: node scripts/test-e2e-fb2-J.mjs [path/to/e2e.js] [path/to/app.js]
// (with the files of the release candidate every test named after a finding fails.)
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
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

// ═══ FB2-1-1 ════════════════════════════════════════════════════════════════════════════
test('FB2-1-1: a browser that published its post-quantum key holds a classic setup even when the server hides the key', async () => {
  const { bob, offer, first } = await classicFromAlice();
  // The account server hides the key's slot (or answers it empty).
  bob.slots.delete('__pqspk__');
  bob.run(`delete E2E._sessionCache['__pqspk__']`);
  await receive(bob, 'alice', offerWire(offer));
  const r = await receive(bob, 'alice', first.wire);
  assert.equal(bob.session('alice'), undefined, 'the classic setup is not accepted');
  assert.notEqual(r.plaintext, 'hi bob');
  assert.ok(bob.said(heldNoPq), 'the user is asked');
  assert.ok(!bob.said(ownLine), 'and not told that the account has no post-quantum key');
});

test('FB2-1-1: while this page publishes the account\'s first post-quantum key, a setup without it is held, not taken', async () => {
  const { bob, offer, first } = await classicFromAlice();
  bob.forgetOwnPq();
  // The server said at unlock that there is none (and answers the slot empty): the page publishes one.
  bob.slots.delete('__pqspk__');
  bob.run(`delete E2E._sessionCache['__pqspk__']; _e2ePqPublishing.add(E2E.identityKeys)`);
  serveLookups(bob);
  await receive(bob, 'alice', offerWire(offer));
  await wait(60); await settle();
  await receive(bob, 'alice', first.wire);
  await wait(60); await settle();
  assert.equal(bob.session('alice'), undefined, 'not accepted');
  assert.ok(bob.said(heldNoPq));
  assert.ok(!bob.said(ownLine));
});

test('FB2-1-1: the keyring\'s word that the bundle has a post-quantum prekey is recorded at unlock, before held setups are released', async () => {
  const bob = await party('bob');
  assert.equal(bob.run(`_e2eLsGet(_e2eOwnPqKey())`), null);
  bob.run(`_e2eStartPqPublication({ has_identity: true, pq_prekey: true }, E2E._lockGen)`);
  assert.equal(bob.run(`_e2eLsGet(_e2eOwnPqKey())`), true);
});

test('FB2-1-1: the lookup of the account\'s key waits for the answer, not for a timer that ran while the request was queued', async () => {
  const { bob, offer, first } = await classicFromAlice();
  bob.forgetOwnPq();
  bob.run(`delete E2E._sessionCache['__pqspk__']`);
  // A busy page: the lookup leaves the paced queue only after its 3 s (20 ms here) would be over.
  serveLookups(bob, { queued: partner => partner === '__pqspk__' ? 150 : 0 });
  await receive(bob, 'alice', offerWire(offer));
  await wait(400); await settle();
  const r = await receive(bob, 'alice', first.wire);
  await wait(400); await settle();
  assert.equal(bob.session('alice'), undefined, 'the classic setup is not accepted');
  assert.notEqual(r.plaintext, 'hi bob');
  assert.ok(bob.said(heldNoPq));
  assert.ok(!bob.said(ownLine));
});

test('FB2-1-1: no answer at all is not "no post-quantum key": the setup and its message are held and tried again', async () => {
  const { bob, offer, first } = await classicFromAlice();
  bob.forgetOwnPq();
  bob.run(`delete E2E._sessionCache['__pqspk__']`);
  let answering = false;
  serveLookups(bob, { answer: partner => answering || partner !== '__pqspk__' });
  await receive(bob, 'alice', offerWire(offer));
  const r = await receive(bob, 'alice', first.wire);
  await wait(100); await settle();
  assert.equal(bob.session('alice'), undefined, 'nothing is set up on a missing answer');
  assert.notEqual(r.plaintext, 'hi bob');
  assert.equal(r.historyPending, true, 'the message is held');
  assert.match(r.plaintext, /did not load in time/);
  assert.equal(bob.run('e2eClassifyProblem')(r.plaintext), null, 'no "how to fix" pop-up for a slow lookup');
  // The server answers again: the held message is tried again and the setup is held for the user.
  answering = true;
  for (let i = 0; i < 40 && !bob.said(heldNoPq); i++) { await bob.run(`_e2eRetryHeldDm(${K(key('alice'))}, ${K(NET)})`); await wait(30); await settle(); }
  assert.ok(bob.said(heldNoPq), 'the retry asks the user');
  assert.equal(bob.session('alice'), undefined);
  assert.ok(!bob.said(ownLine));
});

// ═══ FB2-1-2 ════════════════════════════════════════════════════════════════════════════
test('FB2-1-2: /encrypt classic counts for the setup that was waiting, not for ten minutes', async () => {
  const { alice, bob, offer, first } = await classicFromAlice();
  await receive(bob, 'alice', offerWire(offer));
  await receive(bob, 'alice', first.wire);
  assert.ok(bob.said(heldNoPq));
  await bob.run(`handleEncryptCommand(['classic', 'alice'], ${K(NET)}, 'alice', 'alice')`);
  await settle();
  assert.ok(bob.session('alice'), 'the held setup is accepted, as the user chose');
  assert.ok(bob.showed('hi bob'));
  assert.equal(bob.run(`_e2eClassicAllowed(${K(key('alice'))})`), false, 'the choice is used up');
  // A second classic key exchange from alice minutes later (stripped again): held and asked again.
  bob.notices.length = 0;
  bob.run(`_e2eClassicAsked.clear()`);
  await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { restart: true });
  const again = offerOf(alice, 'bob');
  const m = await send(alice, 'bob', 'second setup');
  const before = bob.session('alice').startEph;
  const r = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...m.env, x3dh_header: again })));
  assert.notEqual(r.plaintext, 'second setup', 'not accepted on the earlier choice');
  assert.equal(bob.session('alice').startEph, before, 'the session is not replaced by a second classic one');
  assert.ok(!bob.said(/as you chose/), 'no "as you chose" for a setup the user did not choose');
});

// ═══ FB2-1-3 ════════════════════════════════════════════════════════════════════════════
test('FB2-1-3: a one-time prekey lookup that waits in the send queue is not "missing"', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  assert.ok(offer.used_otpk_id != null && offer.pq_ct, 'a PQXDH key exchange with a one-time prekey');
  const first = await send(alice, 'bob', 'first words');
  serveLookups(bob, { queued: partner => partner.startsWith('__otpk__') ? 150 : 0 });
  await receive(bob, 'alice', offerWire(offer));
  await wait(400); await settle();
  const r = await receive(bob, 'alice', first.wire);
  assert.equal(r.plaintext, 'first words', 'the key exchange is answered');
  assert.ok(!bob.said(/X3DH setup failed/));
});

test('FB2-1-3: a one-time prekey lookup that gets no answer holds the message, does not refuse the key exchange, and opens later', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const offer = offerOf(alice, 'bob');
  const first = await send(alice, 'bob', 'first words');
  let answering = false;
  serveLookups(bob, { answer: partner => answering || !partner.startsWith('__otpk__') });
  const r = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: offer })));
  await wait(60); await settle();
  assert.notEqual(r.plaintext, 'first words');
  assert.doesNotMatch(r.plaintext, /no longer has/, 'not "a key this account no longer has"');
  assert.equal(r.historyPending, true, 'held');
  assert.equal(bob.run(`_e2eDeadOffers.size`), 0, 'the key exchange is not recorded as dead');
  answering = true;
  const again = await receive(bob, 'alice', '[e2edm2]' + btoa(JSON.stringify({ ...first.env, x3dh_header: offer })));
  await wait(60); await settle();
  assert.ok(again.plaintext === 'first words' || bob.showed('first words'), 'it opens once the key loads');
});

// ═══ FB2-1-4 ════════════════════════════════════════════════════════════════════════════
// A key exchange in the legacy fragment form ([e2ex3dh]~id~i~n~data), as the page sends it to a
// contact not known to read f1.
function legacyLines(who, header) { who.context.__h = header; return who.run(`_e2eHeaderLines(__h, 'bob', ${K(NET)}, 'legacy')`); }
test('FB2-1-4: 64 nicks with one stray legacy fragment each no longer stop another contact\'s key exchange', async () => {
  const { alice, bob } = await pair();
  await keyAnswer(alice, 'bob', bob.bundle());
  const lines = legacyLines(alice, offerOf(alice, 'bob'));
  assert.ok(lines.length > 1);
  const frag = bob.run('_e2eHdrFragment');
  // 64 nicks, one well-formed but never finished fragment each (refreshed every two minutes).
  for (let i = 0; i < 64; i++) assert.equal(frag(`stray${i}`, `[e2ex3dh]~zz${String(i).padStart(4, '0')}~1~2~QUJD`, NET), null);
  // They sent a minute ago.
  bob.run(`for (const s of Object.keys(E2E._hdrFrags)) for (const e of Object.values(E2E._hdrFrags[s])) { e.t -= 60000; e.last = e.t; }`);
  let got = null;
  for (const line of lines) got = frag('alice', line, NET) || got;
  assert.ok(got && got.ephemeral_pub === offerOf(alice, 'bob').ephemeral_pub, 'alice\'s key exchange is put together');
  // A stranger whose key exchange is still arriving keeps its place against older strays.
  const erin = await party('erin');
  await erin.publish();
  await keyAnswer(erin, 'bob', bob.bundle());
  const erinLines = legacyLines(erin, offerOf(erin, 'bob'));
  assert.equal(frag('erin', erinLines[0], NET), null);
  for (let i = 0; i < 40; i++) frag(`newstray${i}`, `[e2ex3dh]~yy${String(i).padStart(4, '0')}~1~2~QUJD`, NET);
  let erinGot = null;
  for (const line of erinLines.slice(1)) erinGot = frag('erin', line, NET) || erinGot;
  assert.ok(erinGot, 'erin\'s key exchange is put together');
  assert.ok(bob.run('Object.keys(E2E._hdrFrags).length') <= 64, 'the table stays bounded');
});

// ═══ FB2-1-6 ════════════════════════════════════════════════════════════════════════════
test('FB2-1-6: made-up key exchanges that are not for this account no longer use up the limit of new contacts', async () => {
  const bob = await party('bob'), carol = await party('carol');
  await bob.publish(); await carol.publish();
  // Four nicks, four self-made identities, key exchanges made for someone else's keys
  // (the signed prekey's id is not signed: any id will do).
  for (let i = 0; i < 4; i++) {
    const m = await party(`mallory${i}`);
    await m.publish();
    const fake = carol.bundle({ otpk: false });
    fake.signed_prekey = { ...fake.signed_prekey, key_id: 7700 + i };
    await keyAnswer(m, 'bob', fake);
    await receive(bob, `mallory${i}`, offerWire(offerOf(m, 'bob')));
    assert.equal(bob.session(`mallory${i}`), undefined);
  }
  // A real new contact now.
  const erin = await party('erin');
  await erin.publish();
  await keyAnswer(erin, 'bob', bob.bundle());
  await receive(bob, 'erin', offerWire(offerOf(erin, 'bob')));
  const m = await send(erin, 'bob', 'hi from erin');
  assert.equal((await receive(bob, 'erin', m.wire)).plaintext, 'hi from erin', 'erin\'s key exchange is accepted');
});

test('FB2-1-6: past the limit a new contact is refused with a line that says why; the user\'s own requests do not count', async () => {
  const bob = await party('bob');
  await bob.publish();
  // Four valid new contacts (made with bob's published keys) within the window.
  for (let i = 0; i < 4; i++) {
    const p = await party(`new${i}`);
    await p.publish();
    await keyAnswer(p, 'bob', bob.bundle());
    await receive(bob, `new${i}`, offerWire(offerOf(p, 'bob')));
    assert.ok(bob.session(`new${i}`), `new${i} is accepted`);
  }
  const erin = await party('erin');
  await erin.publish();
  await keyAnswer(erin, 'bob', bob.bundle());
  await receive(bob, 'erin', offerWire(offerOf(erin, 'bob')));
  assert.equal(bob.session('erin'), undefined, 'the fifth within ten minutes is refused (the limit stays)');
  assert.ok(bob.said(/More people than usual started encrypted chats with you.*\/encrypt on erin/), 'and the user is told');
  // bob writes to someone new himself (a typed message starts the key request): not refused.
  const zed = await party('zed');
  await zed.publish();
  const s = await keyAnswer(bob, 'zed', zed.bundle(), { done: () => {} });
  assert.ok(s?.x3dhPending, 'bob\'s own request to a new contact is set up');
});

// ═══ FB2-2-1 ════════════════════════════════════════════════════════════════════════════
function historyApi(p, target = 'alice') {
  const remember = (wire, text, row = null) => { p.context.__a = [NET, target, target, wire, text, false, row]; return p.run('e2eRememberDmHistory(...__a)'); };
  const read = async lines => {
    p.context.__l = lines; p.context.__copies = new Set();
    const m = await p.run(`e2eReadDmHistory(${K(NET)}, ${K(target)}, __l, { copies: __copies })`);
    return lines.map(l => p.context.__copies.has(l) ? 'copy' : m.get(l));
  };
  const line = (wire, id, ts) => ({ id, ts, from: target, text: wire, kind: 'privmsg' });
  return { remember, read, line };
}
// The same envelope in other spellings: key order, white space, an unknown key, the older form.
function respell(env) {
  const { h, c, ...rest } = env;
  return [
    '[e2edm2]' + btoa(JSON.stringify({ c, ...rest, h: { n: h.n, d: h.d, p: h.p } }).replace(/^\{"c":"[^"]*"/, m => m)),
    '[e2edm2]' + btoa(JSON.stringify({ h, ...rest, c }, null, 1)),
    '[e2edm2]' + btoa(JSON.stringify({ h, ...rest, c, z: 1 })),
    ...(rest.s === undefined ? ['[e2edm2]' + btoa(JSON.stringify({ ciphertext: c, header: { dh: h.d, pn: h.p, n: h.n } }))] : []),
    '[e2edm2]' + btoa(JSON.stringify({ h, ...rest, c })).replace(/=+$/, ''),
  ];
}
test('FB2-2-1: a replayed Signal line in another JSON spelling is a copy, in the history record and in the history catch-up', async () => {
  const { alice, bob } = await established();
  const m = await send(alice, 'bob', 'transfer the 500 now');
  const row = { id: ++logId, ts: now() - 30 };
  assert.equal((await receive(bob, 'alice', m.wire, { row })).plaintext, 'transfer the 500 now');
  const { remember, read, line } = historyApi(bob);
  await remember(m.wire, 'transfer the 500 now', row);              // what app.js does for a shown line
  for (const copy of respell(m.env)) {
    assert.notEqual(copy, m.wire);
    assert.deepEqual(await read([line(copy, ++logId, now())]), ['copy'], 'a re-spelled copy in a new row is a copy');
  }
  assert.deepEqual(await read([line(m.wire, row.id, row.ts)]), ['transfer the 500 now'], 'the original row still opens');
  // The history catch-up (a reload or reconnect within ten minutes): the "recent" message key
  // would open the copy again. It must not be shown.
  const applied = [];
  bob.context.__applied = applied;
  bob.run(`isUnreadSignalHistory = () => true; applyHeldDmHistory = (...a) => { __applied.push(a); return true; };`);
  const copy = respell(m.env)[0];
  bob.context.__lines = [{ from: 'alice', text: copy, id: ++logId, ts: now() }];
  await bob.run(`_e2eCatchUpSignalHistory(${K(key('alice'))}, ${K(NET)}, 'alice', __lines, E2E.trustStore[${K(key('alice'))}].fingerprint, () => true, () => true)`);
  assert.deepEqual(applied.map(a => a[4]), [], 'the copy is not filled in as a message');
  // An up-to-date sender's line is its own canonical form (what 0.5.47 – 0.5.50 send).
  assert.equal(bob.run('_e2eDmCanonWire')(m.wire), m.wire);
  const piece = await send(alice, 'bob', 'a piece ', [bob.run('_e2eNewPieceId()'), 0, 2]);
  assert.equal(bob.run('_e2eDmCanonWire')(piece.wire), piece.wire);
});

// ═══ FB2-2-3 ════════════════════════════════════════════════════════════════════════════
function appFunctions(p, names) {
  const body = name => {
    const at = APP.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.ok(at >= 0, `app.js has ${name}`);
    return APP.slice(at, APP.indexOf('\n}', at) + 2);
  };
  const constant = name => (new RegExp(`^const ${name} ?= ?[^\\n]*;$`, 'm').exec(APP) || [''])[0];
  p.run(['_contPieces', '_contLivePieces', '_CONT_MARK'].map(constant).join('\n').replace(/^const /gm, 'var '));
  p.run('var _pskSendParts = new WeakSet(), _pskContext = () => null;');
  for (const name of names) p.run(body(name));
}
test('FB2-2-3: a v3 piece shown as a notice keeps its "part i of n" (the verb is not authenticated)', async () => {
  const { alice, bob } = await established();
  appFunctions(bob, ['_contPiece', '_contJoinable']);
  const id = bob.run('_e2eNewPieceId()');
  const one = await send(alice, 'bob', 'do NOT pay ', [id, 0, 2]);
  assert.equal((await receive(bob, 'alice', one.wire, { kind: 'Notice' })).plaintext, 'do NOT pay ');
  const row = kind => ({ id: 5, ts: now(), from: 'alice', text: 'do NOT pay ', kind, encrypted: true, _dmHistoryWire: one.wire, _dmHistoryState: 'ready' });
  bob.context.__r = row('privmsg');
  assert.equal(bob.run('_contPiece(__r)')?.n, 2, 'as a private message: part 1 of 2');
  bob.context.__r = row('notice');
  const tag = bob.run('_contPiece(__r)');
  assert.ok(tag && tag.n === 2 && tag.i === 0, 'as a notice: part 1 of 2 as well');
  // Shown live in another window (a private notice in the active chat): no row wire there.
  assert.match(APP, /_contLivePieces\.set\(liveMessage,_livePiece\)/, 'the live path keeps the piece of a rerouted line');
  bob.context.__r = { id: 6, ts: now(), from: 'alice', text: 'do NOT pay ', kind: 'notice', encrypted: true };
  bob.context.__piece = bob.run('e2ePieceOf')(one.wire);
  bob.run('_contLivePieces.set(__r, __piece)');
  assert.equal(bob.run('_contPiece(__r)')?.n, 2);
});

// ═══ FB2-2-4 ════════════════════════════════════════════════════════════════════════════
test('FB2-2-4: an f1 message longer than 4096 characters that arrived while no page was open opens from history', async () => {
  const { alice, bob } = await established();
  const text = 'Long encrypted message, read later from history. '.repeat(70);
  alice.context.__t = text;
  const plan = alice.run(`_e2ePlan(__t, 'dm', 300)`);
  assert.equal(plan.mode, 'f1');
  alice.context.__f = { f: [plan.id, plan.n] };
  alice.context.__env = await alice.run(`_e2eEncryptAndCommit(${K(key('bob'))}, __t, false, null, __f)`);
  const group = alice.run(`_e2eFragJoin('dm', _e2eFragEncodeEnv('dm', __env), __f.f[0], __f.f[1])`);
  assert.ok(group.length > 4096, `the wire is ${group.length} characters`);
  // bob's page was closed: the row comes from the log, nothing remembered on this browser.
  const applied = [];
  bob.context.__applied = applied;
  bob.run(`isUnreadSignalHistory = () => true; applyHeldDmHistory = (...a) => { __applied.push(a); return true; };
    _e2eEnqueue = (c, t, fn) => fn();`);
  bob.context.__lines = [{ from: 'alice', text: group, id: ++logId, ts: now() - 60, kind: 'privmsg' }];
  bob.run(`e2eStageSignalHistory(${K(NET)}, 'alice', __lines, new Set())`);
  for (let i = 0; i < 50 && !applied.length; i++) { await wait(10); await settle(); }
  assert.equal(applied.length, 1, 'the row is opened');
  assert.equal(applied[0][4], text);
});

// ═══ FB2-2-5 ════════════════════════════════════════════════════════════════════════════
test('FB2-2-5: forged "large gap" lines whose ratchet key is no valid point are charged to the budget', async () => {
  const { bob } = await established();
  const k = key('alice');
  const forged = () => ({ h: { d: 'A'.repeat(88), p: 1500, n: 0 }, c: b64(rand(40)) });
  const tryOne = async () => { bob.context.__env = forged();
    try { await bob.run(`_withRatchetLock(${K(k)}, () => _ratchetDecryptInner(${K(k)}, __env))`); return 'opened'; }
    catch (e) { return String(e && e.message); } };
  await tryOne();
  assert.ok(bob.run(`_e2eFailedSkips.get(${K(k)})?.steps`) >= 1499, 'the walk of the first line is charged');
  await tryOne(); await tryOne();
  assert.match(await tryOne(), /claimed a large gap/, 'past the budget the line is refused without the walk');
  // The session is untouched.
  assert.equal(bob.session('alice').Nr, 1);
});

// ═══ FB2-2-6 ════════════════════════════════════════════════════════════════════════════
test('FB2-2-6: lines that do not authenticate do not produce restart advice at once', async () => {
  const { alice, bob } = await established();
  const real = bob.session('alice');
  const tooFar = n => '[e2edm2]' + btoa(JSON.stringify({ h: { d: real.DHr, p: 0, n }, c: b64(rand(40)) }));
  const forgedLine = () => '[e2edm2]' + btoa(JSON.stringify({ h: { d: real.DHr, p: 0, n: real.Nr }, c: b64(rand(40)) }));
  const classify = t => bob.run('e2eClassifyProblem')(t);
  // "More than 2000 lost": unauthenticated, so it says what is known, and the session stays.
  const a = await receive(bob, 'alice', tooFar(9000));
  assert.doesNotMatch(a.plaintext, /\/encrypt restart|Restart Signal Session/, a.plaintext);
  assert.match(a.plaintext, /may not be from alice/);
  assert.equal(classify(a.plaintext), null, 'no "how to fix" pop-up');
  // An ordinary forged line, not held (no IRC connection to hold it for).
  const b = await receive(bob, 'alice', forgedLine(), { conn_id: NET, live: false, prefix: undefined, row: null });
  assert.doesNotMatch(b.plaintext, /\/encrypt restart|Restart Signal Session|restart the Signal session/i, b.plaintext);
  assert.equal(classify(b.plaintext), null);
  // A genuine message in between: the count starts again.
  const ok = await send(alice, 'bob', 'still me');
  assert.equal((await receive(bob, 'alice', ok.wire)).plaintext, 'still me');
  const c1 = await receive(bob, 'alice', tooFar(9001));
  assert.doesNotMatch(c1.plaintext, /\/encrypt restart/);
  // Lines that keep failing with nothing from alice opening: now the advice comes.
  await receive(bob, 'alice', tooFar(9002));
  const c3 = await receive(bob, 'alice', tooFar(9003));
  assert.match(c3.plaintext, /\/encrypt restart alice/, 'the third failure in a row gives the advice');
  assert.equal(classify(c3.plaintext), 'session');
});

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

test('FB2-1-5: a signed prekey whose slot got no answer is not taken from the sessions that still hold it', async () => {
  const { clock, alice, a, older } = await accountWithOlderPrekey();
  // The first pass after the update; the lookup of slot #1 gets no answer (a busy queue, a shed command).
  alice.server.dropReply = msg => msg.type === 'e2e_load_session' && msg.partner === '__spk__1';
  await a.pass();
  assert.ok(holdsPrekey(a, 'carol'), 'carol\'s session still holds #1 (it was not dropped at once)');
  // The next pass, with answers: #1 is taken into the record WITH its public key, and kept.
  alice.server.dropReply = null;
  await a.pass();
  const record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  const entry = record.pk.prev.find(e => e.s === 1);
  assert.ok(entry && entry.p === older.pub.slice(0, 24), 'the record knows #1 by its public key');
  assert.ok(holdsPrekey(a, 'carol'));
  // Its period over, the session lets go of it as designed.
  clock.t += 40 * DAY;
  await a.pass(); await a.pass();
  assert.equal(a.session('carol').prekeyGone, 1, 'after the period the session lets go');
});

test('FB2-1-5: an entry taken in without its public key (by the release candidate) is filled in, and its sessions keep the key meanwhile', async () => {
  const until = Date.UTC(2026, 11, 1) + 33 * DAY;
  const { alice, a, older } = await accountWithOlderPrekey([{ s: 1, q: null, p: null, u: until }]);
  alice.server.dropReply = msg => msg.type === 'e2e_load_session' && msg.partner === '__spk__1';
  await a.pass();
  assert.ok(holdsPrekey(a, 'carol'), 'not scrubbed while the kept entry has no public key');
  alice.server.dropReply = null;
  await a.pass();
  const record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.equal(record.pk.prev.find(e => e.s === 1)?.p, older.pub.slice(0, 24), 'the missing public key is filled in');
  assert.ok(holdsPrekey(a, 'carol'));
});

// ═══ D-4 ════════════════════════════════════════════════════════════════════════════════
// "A new encryption identity deletes the old one's prekeys at once." e2ePublishBundle lists
// them as due (scripts/test-e2e-fbl-D.mjs: "a new identity retires every earlier prekey at
// once"), and the upkeep pass deletes them; the pass used to come only hourly or at the next
// unlock. Source check: /encrypt reset-identity starts it right away.
test('D-4: /encrypt reset-identity starts the prekey upkeep at once', () => {
  const at = ENGINE.indexOf("case 'reset-identity': {");
  assert.ok(at > 0);
  const body = ENGINE.slice(at, ENGINE.indexOf("case 'status': {", at));
  assert.match(body, /await e2eGenerateAndPublishIdentity\(\{ replace: true \}\)[\s\S]*_e2eSchedulePrekeyPass\(1500, commandGen\)/);
});
