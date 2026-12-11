// Second Fable E2E audit, area 5 (key requests between CryptIRC servers), browser side:
//   FB2-5-3  a key answer without the post-quantum part, for a nick that is new but carries an
//            identity this account already knows to have it (saved under another nick or on
//            another network): nothing is set up, the user is asked (it was set up without it).
//   FB2-5-4  the unauthenticated f1 flag of a key answer never overrides what a contact's own
//            messages showed: to a contact known to run an older CryptIRC the key exchange goes
//            in the legacy form every version reads (it went in the compact form).
// Offline: the shipped static/e2e.js (and pq-mlkem.js) in node vm contexts with real WebCrypto
// keys, real key bundles and key exchanges, an in-memory IndexedDB and page stubs. No servers,
// browser, network or user data.
// Usage: node scripts/test-e2e-fb2-M.mjs [path/to/e2e.js]
// (with the e2e.js of the release candidate before the fix, the tests named after a finding fail.)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const MLKEM = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const key = (nick, net = NET) => `@${net}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const tick = () => new Promise(resolve => setImmediate(resolve));
async function settle(n = 40) { for (let i = 0; i < n; i++) await tick(); await new Promise(r => setTimeout(r, 30)); }
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };
const LONG = 'The quick brown fox jumps over the lazy dog; ünïcödé ✓ 🔐. ';

// ── An in-memory IndexedDB object store (key order: number < string < array; ranges) ──
function cmp(a, b) {
  const rank = v => typeof v === 'number' ? 1 : typeof v === 'string' ? 3 : 5;
  if (rank(a) !== rank(b)) return rank(a) - rank(b);
  if (Array.isArray(a)) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) { const c = cmp(a[i], b[i]); if (c) return c; }
    return a.length - b.length;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}
function fakeIdb() {
  let data = [];
  const inRange = (k, r) => {
    if (!r || typeof r !== 'object' || Array.isArray(r) || !('lower' in r)) return cmp(k, r) === 0;
    const lo = cmp(k, r.lower), hi = cmp(k, r.upper);
    return (r.lowerOpen ? lo > 0 : lo >= 0) && (r.upperOpen ? hi < 0 : hi <= 0);
  };
  const op = (mode, fn) => new Promise((resolve, reject) => {
    const snapshot = data.map(e => [...e]);
    let pending = 0, aborted = false, done = false, first = null;
    const finish = () => { if (!pending && !done && !aborted) { done = true; resolve(first ? first.result : undefined); } };
    const request = compute => {
      const req = { result: undefined, onsuccess: null };
      pending++;
      setTimeout(() => {
        if (aborted) return;
        try { req.result = compute(); } catch (e) { aborted = true; data = snapshot; reject(e); return; }
        req.onsuccess?.();
        pending--;
        setTimeout(finish, 0);
      }, 0);
      return req;
    };
    const find = k => data.findIndex(([x]) => cmp(x, k) === 0);
    const put = (v, k) => { const i = find(k); if (i >= 0) data[i][1] = structuredClone(v); else { data.push([k, structuredClone(v)]); data.sort((x, y) => cmp(x[0], y[0])); } return k; };
    const store = {
      transaction: { abort() { aborted = true; data = snapshot; reject(Object.assign(new Error('aborted'), { intentional: true })); }, commit() {} },
      get: k => request(() => { const i = find(k); return i < 0 ? undefined : structuredClone(data[i][1]); }),
      getKey: k => request(() => find(k) < 0 ? undefined : k),
      getAll: r => request(() => data.filter(([k]) => inRange(k, r)).map(([, v]) => structuredClone(v))),
      put: (v, k) => request(() => put(v, k)),
      add: (v, k) => request(() => { if (find(k) >= 0) throw new Error('ConstraintError'); return put(v, k); }),
      delete: r => request(() => { data = data.filter(([k]) => !inRange(k, r)); }),
      count: r => request(() => data.filter(([k]) => inRange(k, r)).length),
      openCursor: r => {
        let at = null;
        const req = request(() => next());
        const next = () => {
          const e = data.find(([k]) => inRange(k, r) && (at === null || cmp(k, at) > 0));
          if (!e) return null;
          at = e[0];
          return { key: e[0], value: e[1], delete: () => { data = data.filter(([k]) => cmp(k, e[0]) !== 0); },
            continue: () => { pending++; setTimeout(() => { if (aborted) return; req.result = next(); req.onsuccess?.(); pending--; setTimeout(finish, 0); }, 0); } };
        };
        return req;
      },
    };
    first = fn(store);
    if (!first) setTimeout(finish, 0);
  });
  return { op };
}

// ── One person's page, with real identity keys and a published bundle (FB2-5-3) ──
async function party(me, { mlkem = true } = {}) {
  const notices = [], frames = [], slots = new Map();
  const ls = new Map();
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console: { log() {}, info() {}, warn() {}, error() {} }, structuredClone, performance,
    localStorage: { getItem: k => ls.has(k) ? ls.get(k) : null, setItem: (k, v) => ls.set(k, String(v)), removeItem: k => ls.delete(k) },
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me,
    networks: [{ config: { id: NET }, connected: true }, { config: { id: NET2 }, connected: true }], buffers: {}, active: null,
    wsend: frame => { frames.push(frame); return true; },
    sysMsg: (cid, target, text) => notices.push({ cid, target, text }),
    addMessage: () => {}, _isServiceNick: () => false, _dmTarget: n => n, showToast: () => {},
    isIgnored: () => false, _e2eRealTarget: n => n, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    document: { getElementById: () => null, querySelectorAll: () => [] },
    IDBKeyRange: { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) },
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  if (mlkem) run(MLKEM);
  run(ENGINE);
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  context.__keys = { dhKeyPair: dh, signKeyPair: sign };
  context.__master = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  context.__idb = fakeIdb().op; context.__slots = slots; context.__frames = frames;
  run(`E2E.identityKeys = __keys; E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true;
    E2E._bootPhase = 'ready'; E2E._krReceived = true; E2E._dmPolicyPending = null;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };
    _e2eIdbOp = (mode, fn) => __idb(mode, fn);`);
  context.__ev = { enabled: true, asked: true, explicit: [], plain: [] };
  run('e2eOnDmPolicy(__ev)');
  run(`saveSession = async (nick, session) => {
      session.epoch = Math.max(session.epoch || 0, E2E.dmSessions[nick]?.epoch || 0, E2E._sessionEpoch[nick] || 0) + 1;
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
  const self = { me, run, context, notices, frames };
  self.publish = async () => {
    frames.length = 0;
    await run('e2ePublishBundle()');
    const published = frames.find(f => f.type === 'e2e_publish_bundle')?.bundle;
    assert.ok(published, 'a bundle was published');
    run(`E2E._spkBlob = __slots.get('__spk__')`);
    self.published = published;
    self.otpks = [...(published.one_time_prekeys || [])];
  };
  self.bundle = ({ pq = true } = {}) => {
    const p = self.published;
    const out = { identity_dh_key: p.identity_dh_key, identity_sign_key: p.identity_sign_key, signed_prekey: p.signed_prekey };
    if (self.otpks.length) out.one_time_prekey = self.otpks.shift();
    if (pq && p.pq_prekey) out.pq_prekey = p.pq_prekey;
    return structuredClone(out);
  };
  self.session = (nick, net = NET) => run(`E2E.dmSessions[${K(key(nick, net))}]`);
  self.sealedPin = (nick, net = NET) => run(`E2E.state.trust[${K(key(nick, net))}]`);
  self.said = (re, net) => notices.some(n => re.test(n.text) && (!net || n.cid === net));
  return self;
}
let reqSeq = 0;
// `who` ran /encrypt on <nick> (on `net`) and the key answer `bundle` arrives over IRC.
async function keyAnswer(who, nick, bundle, { readsF1 = false, net = NET } = {}) {
  const k = key(nick, net), req = 'req' + (++reqSeq);
  who.context.__pend = { t: Date.now(), sentAt: Date.now(), target: nick, nick, cid: net, restart: false, req, settingsChecked: true,
    restartFrom: who.run(`_e2eRestartFrom(E2E.dmSessions[${K(k)}])`) };
  who.run(`(E2E._pendingOn ||= Object.create(null))[${K(k)}] = __pend`);
  who.context.__ev = { type: 'e2e_bundle', conn_id: net, req, username: nick, bundle, bridge: true, reads_f1: readsF1 };
  await who.run('e2eHandleEvent(__ev)');
  await settle();
  return who.session(nick, net);
}

test('harness: a key answer with the post-quantum part sets up a PQXDH session and marks the contact', async () => {
  const alice = await party('alice'), bob = await party('bob');
  await alice.publish(); await bob.publish();
  const s = await keyAnswer(alice, 'bob', bob.bundle());
  assert.ok(s?.x3dhPending?.pq_ct, 'post-quantum key exchange');
  assert.equal(alice.sealedPin('bob')?.pq, 1);
});

test('FB2-5-3: a "first contact" whose identity is saved under another nick with post-quantum keys is held without them', async () => {
  const alice = await party('alice'), bob = await party('bob');
  await alice.publish(); await bob.publish();
  await keyAnswer(alice, 'bob', bob.bundle());
  assert.equal(alice.sealedPin('bob')?.pq, 1, 'bob (on the first network) had post-quantum protection');
  // The same person on another network: the key answer comes without the post-quantum
  // prekey, and without the f1 flag (whoever removes the one removes the other).
  alice.notices.length = 0;
  const s = await keyAnswer(alice, 'bob', bob.bundle({ pq: false }), { net: NET2 });
  assert.ok(!s?.RK, 'nothing is set up');
  assert.ok(alice.said(/arrived without post-quantum protection, although bob had it before/, NET2), JSON.stringify(alice.notices));
  assert.ok(!alice.said(/was set up without post-quantum protection/), 'no classic session');
});

test('first contact with someone whose CryptIRC never published a post-quantum key still works and says so', async () => {
  const alice = await party('alice'), carol = await party('carol', { mlkem: false });
  await alice.publish(); await carol.publish();
  assert.equal(carol.published.pq_prekey, undefined);
  const s = await keyAnswer(alice, 'carol', carol.bundle());
  assert.ok(s?.RK && s.x3dhPending && !s.x3dhPending.pq_ct, 'a classic session');
  assert.ok(alice.said(/was set up without post-quantum protection: carol's keys came without it/));
});

// ── The send path around the format decision (FB2-5-4) ──
function engine(nick) {
  const notices = [], sends = [];
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, structuredClone, currentUser: nick,
    console: { log: () => {}, info: () => {}, warn: () => {}, error: () => {} },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    setTimeout, clearTimeout, getNick: () => nick, wsend: m => { sends.push(m); return true; }, rateLimitedSend: m => sends.push(m),
    sysMsg: (cid, target, text) => notices.push({ target, text }), _isServiceNick: () => false, _dmTarget: n => n,
    updateE2EIndicator: () => {}, networks: [{ config: { id: NET }, network_name: 'testnet' }],
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  context.__idb = fakeIdb().op;
  context.IDBKeyRange = { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) };
  run(`_e2eIdbOp = (mode, fn) => __idb(mode, fn);
    E2E.keyReady = true; E2E.identityReady = true; E2E.identityKeys = {}; E2E._bootPhase = 'ready';
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };
    _e2eSessFp = async () => 'fp'; _e2eSessPinMismatch = () => false; e2eRememberDmHistory = async () => {};
    _e2eWs = async () => true; _e2eRefreshOfferTime = async () => {}; updateE2EIndicator = () => {};
    _e2eTargetGated = () => false; _e2eReadyToSendInner = async () => true; _e2eLegacyPendingStart = () => false;
    e2eTargetState = () => ({ mode: 'dm' });`);
  context.saveSession = async (n, session) => { context.E2E.dmSessions[n] = session; };
  return { run, context, notices, sends, nick };
}
// A Signal session from `a` to `b` with a key exchange of `a` still waiting for an answer.
async function pendingSession(a, b) {
  const pub = async () => { const p = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    return b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', p.publicKey))); };
  const session = { nick: key(b), RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: await pub(), priv: '{}' }, DHr: await pub(), identityAD: b64(rand(64)), skipped: {}, isInitiator: true };
  const offer = { ephemeral_pub: await pub(), sender_ik: await pub(), spk_id: 1, used_otpk_id: 2, offer_time: 1765000000 };
  session.x3dhPending = offer;
  a.context.E2E.dmSessions[key(b)] = session;
  a.run(`E2E.state.dm[${K(key(b))}] = { on: 1, n: 1 }; E2E.trustStore[${K(key(b))}] = { fingerprint: 'a'.repeat(64) }; delete E2E._hdrSent;`);
  return offer;
}
async function typed(d, target, text) {
  d.context.__text = text; d.context.__tails = [];
  const first = await d.run(`e2eEncryptOutgoing(${K(target)}, __text, ${K(NET)}, { defer: __tails })`);
  await settle();
  return typeof first === 'string' ? [first, ...d.context.__tails.map(t => t.raw.slice(t.raw.indexOf(' :') + 2))] : null;
}
const offerLines = (d, nick) => d.sends.filter(m => new RegExp(`PRIVMSG ${nick} :\\[e2ex3dh\\]`).test(m.raw || ''));

test('FB2-5-4: a key answer\'s f1 flag does not override a contact\'s own messages showing an older CryptIRC', async () => {
  const alice = engine('alice');
  // bob's own (authenticated) messages showed CryptIRC 0.5.48 or older.
  alice.run(`_e2eFmtNote('dm', ${K(NET)}, ${K(key('bob'))}, null, 'old')`); await settle();
  assert.equal(await alice.run(`_e2eFmtOf('dm', ${K(NET)}, ${K(key('bob'))})`), 'old');
  // A restart: the key answer carries the f1 flag (someone on the path added it).
  for (const text of ['hello bob', LONG.repeat(10)]) {
    const offer = await pendingSession(alice, 'bob');
    alice.run(`_e2eNoteOfferF1(${K(key('bob'))}, ${K(offer.ephemeral_pub)}, true)`);
    alice.sends.length = 0;
    const wires = await typed(alice, 'bob', text);
    assert.ok(wires, 'sent');
    const lines = offerLines(alice, 'bob');
    assert.ok(lines.length > 1 && lines.every(m => !m.raw.includes('~f1.')), `the key exchange goes in the legacy form bob reads (${text.length} chars)`);
    assert.ok(wires.every(w => !w.includes('~f1.')), 'and the message in a form bob reads');
  }
});

test('to a contact of unknown version the f1 flag still chooses the compact key exchange (0.5.49)', async () => {
  const alice = engine('alice');
  const offer = await pendingSession(alice, 'bob');
  alice.run(`_e2eNoteOfferF1(${K(key('bob'))}, ${K(offer.ephemeral_pub)}, true)`);
  alice.sends.length = 0;
  await typed(alice, 'bob', 'hello bob');
  const lines = offerLines(alice, 'bob');
  assert.equal(lines.length, 1);
  assert.match(lines[0].raw, /\[e2ex3dh\]~f1\./);
  // And without the flag: the legacy form.
  const again = await pendingSession(alice, 'bob');
  alice.run(`_e2eNoteOfferF1(${K(key('bob'))}, ${K(again.ephemeral_pub)}, false)`);
  alice.sends.length = 0;
  await typed(alice, 'bob', 'hello again');
  assert.ok(offerLines(alice, 'bob').length > 1 && offerLines(alice, 'bob').every(m => !m.raw.includes('~f1.')));
});
