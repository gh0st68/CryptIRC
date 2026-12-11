// Fable E2E audit, fixer D: key hygiene and devices.
//   FBL-1-4   the signed prekey and the post-quantum prekey are rotated, and the private
//             halves of replaced ones are deleted everywhere once no offer can use them
//   FBL-3-5   sign-out takes this browser off the account's remembered-browser list
//   FBL-3-7   a minimum for new vault passphrases (the browser side; server: src/crypto.rs)
//   FBL-3-8   the remembered-browser registry is synced to disk (source check; the
//             behaviour test is in src/e2e_devices.rs)
//   FBL-11-4  "recent" message keys expire by time
//   FBL-11-5  skipped message keys survive a lock
// Offline: the shipped static/e2e.js (whole file) runs in node vm contexts with disposable
// WebCrypto keys, a fake clock, and an in-memory stand-in for the account's server storage
// that follows src/e2e.rs (no server, browser, network or user data).
// Usage: node scripts/test-e2e-fbl-D.mjs [path/to/e2e.js] [path/to/app.js] [path/to/e2e_devices.rs]
// (the paths let the same checks run against the tree before the fix, to show what they catch).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const REGISTRY = readFileSync(process.argv[4] || new URL('../src/e2e_devices.rs', import.meta.url), 'utf8');
const MLKEM = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const chat = nick => `@${NET}:${nick}`;
const DAY = 86400 * 1000;
const J = v => JSON.stringify(v);
const b64 = bytes => Buffer.from(bytes).toString('base64');
const sha = text => createHash('sha256').update(text).digest('hex');
const plain = v => JSON.parse(JSON.stringify(v ?? null));
const settle = async (n = 20) => { for (let i = 0; i < n; i++) await new Promise(resolve => setImmediate(resolve)); };
// Work the page started on its own (a timer, a server event) and nobody awaits: wait until
// its effect shows (false after 1.5 s: the caller's assertion then says what is missing).
const until = async predicate => {
  for (const end = Date.now() + 1500; Date.now() < end;) {
    if (await predicate()) return true;
    await new Promise(resolve => setTimeout(resolve, 2));
  }
  return false;
};

// ─── The account's server storage (follows src/e2e.rs and the handlers in src/main.rs) ───
class Server {
  constructor(clock) {
    this.clock = clock; this.skew = 0;        // skew: this server's clock minus the real time
    this.sessions = new Map();                // slot name → sealed blob
    this.bundle = null; this.idHash = '';
    this.devices = new Set(); this.online = true;
    this.listed = new Set(); this.revoked = []; // remembered browsers
    this.updates = 0; this.dropReply = null;  // dropReply(msg) → true: the answer is lost
    this.afterBundle = null;                  // crash point inside a rotation (test hook)
  }
  fetchBundle() { return plain(this.bundle); }
  receive(device, message) {
    if (!this.online) return false;
    const msg = plain(message);
    queueMicrotask(() => { try { this.handle(device, msg); } catch (error) { console.error('server stand-in:', error); } });
    return true;
  }
  reply(device, event, msg) { if (!(this.dropReply && this.dropReply(msg))) device.deliver(event); }
  broadcast(event) { for (const device of this.devices) device.deliver(event); }
  ids(prefix) {
    return [...this.sessions.keys()].map(name => name.startsWith(prefix) && /^\d+$/.test(name.slice(prefix.length)) ? Number(name.slice(prefix.length)) : null)
      .filter(id => id !== null && String(id) === String(Number(id))).sort((a, b) => a - b);
  }
  handle(device, m) {
    switch (m.type) {
      case 'e2e_load_session':
        return this.reply(device, { type: 'e2e_session', partner: m.partner, blob: this.sessions.get(m.partner) || '', req: m.req,
          ...(m.with_floor ? { floor_blob: '' } : {}) }, m);
      case 'e2e_store_session':
        this.sessions.set(m.partner, m.blob);
        if (m.req) this.reply(device, { type: 'e2e_session_committed', partner: m.partner, req: m.req, ok: true, storage_retry: false, identity_changed: false }, m);
        return;
      case 'e2e_delete_session':
        this.sessions.delete(m.partner);
        if (m.req) this.reply(device, { type: 'e2e_key_deleted', req: m.req, ok: true }, m);
        return;
      case 'e2e_commit_session': {
        const current = this.sessions.get(m.partner) || '';
        const ok = current ? sha(current) === m.expect : m.expect === '';
        if (ok) this.sessions.set(m.partner, m.blob);
        return this.reply(device, { type: 'e2e_session_committed', partner: m.partner, req: m.req, ok, storage_retry: false, identity_changed: false,
          ...(ok ? {} : { conflict: current }) }, m);
      }
      case 'e2e_prekey_status':
        return this.reply(device, { type: 'e2e_prekey_status', req: m.req, ok: true, alias: this.sessions.get('__spk__') || '',
          spk_id: this.bundle ? this.bundle.signed_prekey.key_id : null, ...(this.bundle ? { spk_pub: this.bundle.signed_prekey.public_key } : {}),
          pq_id: this.bundle?.pq_prekey ? this.bundle.pq_prekey.key_id : null,
          spk_slots: this.ids('__spk__'), pq_slots: this.ids('__pqspk__'),
          legacy: [...this.sessions.keys()].filter(name => name.startsWith('__legacy__')), now: this.clock.t + this.skew }, m);
      case 'e2e_prekeys_update': {
        const refuse = () => this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: false }, m);
        const current = this.sessions.get('__spk__') || '';
        if (m.id_hash !== this.idHash || !this.bundle || !String(m.alias).startsWith('e2e3.')) return refuse();
        if (current !== m.alias && !(current ? sha(current) === m.expect : m.expect === ''))
          return this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: false, conflict: true }, m);
        if (m.keep && !this.sessions.has(`__spk__${m.keep.id}`)) this.sessions.set(`__spk__${m.keep.id}`, m.keep.blob);
        if (m.rotate) {
          const r = m.rotate, spk = `__spk__${r.signed_prekey.key_id}`, pq = r.pq_prekey ? `__pqspk__${r.pq_prekey.key_id}` : null;
          if (!r.pq_prekey && this.bundle.pq_prekey) return refuse();
          if ((this.sessions.has(spk) && this.sessions.get(spk) !== r.spk_blob) || (pq && this.sessions.has(pq) && this.sessions.get(pq) !== r.pq_blob)) return refuse();
          this.sessions.set(spk, r.spk_blob);
          if (pq) { this.sessions.set(pq, r.pq_blob); this.sessions.set('__pqspk__', r.pq_alias); this.bundle.pq_prekey = r.pq_prekey; }
          this.bundle.signed_prekey = r.signed_prekey;
          if (this.afterBundle && this.afterBundle(m)) return;
        }
        for (const id of m.retire?.spk || []) if (id !== this.bundle.signed_prekey.key_id) this.sessions.delete(`__spk__${id}`);
        for (const id of m.retire?.pq || []) if (id !== this.bundle.pq_prekey?.key_id) this.sessions.delete(`__pqspk__${id}`);
        this.sessions.set('__spk__', m.alias);
        this.updates++;
        this.reply(device, { type: 'e2e_prekeys_updated', req: m.req, ok: true }, m);
        if (m.rotate || m.retire?.spk?.length || m.retire?.pq?.length) this.broadcast({ type: 'e2e_prekeys_changed' });
        return;
      }
      case 'e2e_publish_bundle': {
        if (m.id_hash && m.id_hash !== this.idHash) return;
        if (m.repair_spk) { this.sessions.set(`__spk__${m.bundle.signed_prekey.key_id}`, m.repair_spk[0]); this.sessions.set('__spk__', m.repair_spk[1]); }
        const { one_time_prekeys, ...bundle } = m.bundle;
        if (bundle.pq_prekey && !this.sessions.has(`__pqspk__${bundle.pq_prekey.key_id}`)) delete bundle.pq_prekey;
        this.bundle = bundle;
        return;
      }
      case 'e2e_publish_pq_prekey':
        if (m.id_hash === this.idHash && this.bundle && this.sessions.has(`__pqspk__${m.prekey.key_id}`)) this.bundle.pq_prekey = m.prekey;
        return;
      case 'e2e_device_revoke': {
        const had = this.listed.delete(m.id);
        if (!this.revoked.includes(m.id)) this.revoked.push(m.id);
        return this.broadcast({ type: 'e2e_device_revoked', id: m.id, count: had ? 1 : 0 });
      }
      default: return;
    }
  }
}

// ─── One browser of an account: the shipped engine with a fake clock and fake IndexedDB ───
function fakeClock(start = Date.UTC(2026, 11, 1)) { return { t: start }; }
function fakeIdb() {
  const data = new Map();
  const keyOf = key => Array.isArray(key) ? JSON.stringify(key) : String(key);
  const op = async (mode, fn) => {
    const pending = [];
    const request = compute => { const r = { result: undefined, onsuccess: null }; pending.push(() => { r.result = compute(); if (r.onsuccess) r.onsuccess({ target: r }); }); return r; };
    const store = {
      get: key => request(() => { const v = data.get(keyOf(key)); return v === undefined ? undefined : v; }),
      put: (value, key) => request(() => { data.set(keyOf(key), value); }),
      delete: key => request(() => { data.delete(keyOf(key)); }),
    };
    const first = fn(store);
    while (pending.length) pending.shift()();
    return first ? first.result : undefined;
  };
  return { data, op };
}
function device(account, { engine = ENGINE, clock = account.clock, idb = fakeIdb(), local = new Map(), kem = true } = {}) {
  const timers = [];
  const notices = [];
  const self = { account, server: account.server, clock, idb, local, timers, notices };
  const sandboxDate = class extends Date {
    constructor(...args) { if (args.length) super(...args); else super(clock.t); }
    static now() { return clock.t; }
  };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, structuredClone, Date: sandboxDate,
    console: { log() {}, warn() {}, error: (...a) => self.errors.push(a.map(String).join(' ')) },
    localStorage: { getItem: k => local.has(k) ? local.get(k) : null, setItem: (k, v) => local.set(k, String(v)), removeItem: k => local.delete(k) },
    currentUser: account.name, getNick: () => account.name, _isServiceNick: () => false, _dmTarget: n => n,
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout: id => { if (timers[id - 1]) timers[id - 1].fn = null; },
    wsend: msg => account.server.receive(self, msg), _wsReady: () => account.server.online,
    sysMsg: (...args) => notices.push(args), updateE2EIndicator: () => {}, showToast: text => notices.push(['toast', text]),
    networks: [{ config: { id: NET }, connected: true }], active: { conn_id: NET, target: 'status' },
  });
  context.window = context;
  self.errors = [];
  self.context = context;
  self.run = code => vm.runInContext(code, context);
  if (kem) self.run(MLKEM);
  self.run(engine);
  // The paced sender waits on real time; here every message leaves at once.
  context._e2eWs = (msg, stillPending = null) => Promise.resolve(stillPending && !stillPending() ? false : context.wsend(msg) !== false);
  context._e2eIdbOp = idb.op;
  context.e2eSaveState = async () => {};
  context.updateE2EIndicator = () => {};   // the page's lock icon
  context.__keys = account.identity; context.__master = account.master; context.__idHash = account.idHash;
  self.run(`E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true; E2E._bootPhase = 'ready';
    E2E.e2eEncKey = __master; E2E.identityKeys = __keys; _e2eIdentityRevisions.set(__keys, __idHash);
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  self.deliver = event => { Promise.resolve().then(() => context.e2eHandleEvent(plain(event))).catch(error => self.errors.push(String(error))); };
  self.has = name => self.run(`typeof ${name} === 'function'`);
  // A pass of prekey upkeep ('absent' on a tree that has none).
  self.pass = async () => { const r = self.has('_e2ePrekeyPass') ? await self.run('_e2ePrekeyPass()') : 'absent'; await settle(); return r; };
  // Timers do not run by themselves here. A request that gets no answer ends by its
  // time-out: run the waiting time-outs (3 to 8 s) until `promise` settles. The wait is
  // bounded by real time, not by a number of turns: the page may still be busy with slow
  // work of its own (key generation, the safety phrase's slow hash) when the first rounds
  // are over, and its time-out only exists once it has sent its request. If it never
  // settles, this fails instead of waiting for ever.
  self.untilTimedOut = async promise => {
    let done = false;
    const result = Promise.resolve(promise).finally(() => { done = true; });
    for (const end = Date.now() + 20000; !done && Date.now() < end;) {
      await settle();
      for (const timer of timers.splice(0)) { if (timer.fn && timer.ms >= 3000 && timer.ms <= 8000) timer.fn(); else timers.push(timer); }
      if (!done) await new Promise(resolve => setTimeout(resolve, 1));
    }
    assert.ok(done, 'still waiting after 20 s (timers left: ' + timers.filter(timer => timer.fn).map(timer => timer.ms).join(', ') + ')');
    return result;
  };
  self.seal = async (value, slot) => context.aesEncryptBlob(new TextEncoder().encode(JSON.stringify(value)), context._e2eCtxSession(slot));
  self.open = async (blob, slot) => JSON.parse(new TextDecoder().decode(await context.aesDecryptBlob(blob, context._e2eCtxSession(slot))));
  self.session = nick => context.E2E.dmSessions[chat(nick)];
  account.server.devices.add(self);
  return self;
}
async function newAccount(name, clock = fakeClock()) {
  const curve = (algorithm, uses) => subtle.generateKey({ name: algorithm, namedCurve: 'P-256' }, true, uses);
  const account = { name, clock, server: new Server(clock), idHash: sha('identity of ' + name),
    master: await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    identity: { dhKeyPair: await curve('ECDH', ['deriveKey', 'deriveBits']), signKeyPair: await curve('ECDSA', ['sign', 'verify']) } };
  account.server.idHash = account.idHash;
  account.pub = { dh: b64(new Uint8Array(await subtle.exportKey('raw', account.identity.dhKeyPair.publicKey))),
    sign: b64(new Uint8Array(await subtle.exportKey('raw', account.identity.signKeyPair.publicKey))) };
  return account;
}
// The published keys of an account as CryptIRC 0.5.49 left them: one signed prekey and one
// post-quantum prekey, never rotated, no dates. Returns the secret values a test looks for.
async function publishLegacy(dev, spkId = 1, pqId = 0x40000007) {
  const { account, context } = dev;
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const pub = b64(new Uint8Array(await subtle.exportKey('raw', pair.publicKey)));
  const priv = await subtle.exportKey('jwk', pair.privateKey);
  const signature = b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, account.identity.signKeyPair.privateKey, Buffer.from(pub, 'base64'))));
  const record = { spk_priv: priv, spk_pub: pub, spk_id: spkId };
  account.server.sessions.set('__spk__', await dev.seal(record, '__spk__'));
  account.server.sessions.set(`__spk__${spkId}`, await dev.seal(record, `__spk__${spkId}`));
  const pq = await context._e2eMakePqPrekey(pqId);
  account.server.sessions.set(`__pqspk__${pqId}`, pq.byId);
  account.server.sessions.set('__pqspk__', pq.current);
  account.server.bundle = { identity_dh_key: account.pub.dh, identity_sign_key: account.pub.sign,
    signed_prekey: { key_id: spkId, public_key: pub, signature }, pq_prekey: plain(pq.prekey) };
  context.E2E._spkBlob = account.server.sessions.get('__spk__');
  const pqSecret = (await dev.open(pq.byId, `__pqspk__${pqId}`)).pq_sk;
  return { spkId, pqId, spkPub: pub, spkSecret: priv.d, pqSecret };
}
// The contact starts a chat: X3DH / PQXDH against the fetched bundle (no one-time prekey:
// the audit's case), a dated and signed offer, and first-flight messages.
async function startChat(from, bundle, toNick, texts) {
  const { context } = from, key = chat(toNick);
  const x = await context.x3dhInitiate(bundle);
  const header = { sender_ik: from.account.pub.dh, sender_sign_ik: from.account.pub.sign, ephemeral_pub: x.ephemeralPub, used_otpk_id: x.usedOTPKId,
    spk_id: bundle.signed_prekey.key_id, ...(x.pq ? { pq_key_id: x.pq.key_id, pq_ct: x.pq.ct } : {}) };
  header.sender_sign_sig = b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, from.account.identity.signKeyPair.privateKey,
    await context._x3dhHeaderSigData(header))));
  await context._e2eStampOffer(header);
  context.__x = { secret: x.sharedSecret, bundle, ad: x.identityAD, header };
  await from.run(`_withRatchetLock(${J(key)}, () => ratchetInitSend(${J(key)}, __x.secret, __x.bundle.signed_prekey.public_key, __x.bundle.identity_dh_key, __x.ad,
    { x3dhHeader: __x.header, connId: ${J(NET)}, theirSignPub: __x.bundle.identity_sign_key }))`);
  const envelopes = [];
  for (const text of texts) envelopes.push(await send(from, toNick, text));
  return { header: plain(header), envelopes };
}
async function send(dev, toNick, text) {
  dev.context.__text = text;
  return plain(await dev.run(`_withRatchetLock(${J(chat(toNick))}, () => _e2eEncryptAndCommit(${J(chat(toNick))}, __text, false, null, null))`));
}
// The receiver answers an offer: the same steps _e2eEstablishInner takes after its checks.
async function acceptOffer(dev, fromNick, header) {
  const { context } = dev, key = chat(fromNick);
  const r = await context.x3dhRespond(header);
  context.__s = await context.ratchetInitRecv(key, r.sharedSecret, header.sender_ik, r.identityAD, header.ephemeral_pub, r.selectedSpk,
    { connId: NET, theirSignPub: header.sender_sign_ik });
  await dev.run(`_withRatchetLock(${J(key)}, () => saveSession(${J(key)}, __s, { create: true }))`);
}
async function read(dev, fromNick, envelope) {
  dev.context.__env = envelope;
  return dev.run(`_withRatchetLock(${J(chat(fromNick))}, () => _ratchetDecryptInner(${J(chat(fromNick))}, __env))`);
}
// Every place a private key half could be stored for this account and browser, opened with
// the account's key: server slots, this page's caches and sessions, this browser's copies.
async function everythingStored(dev) {
  const { context, server, idb } = dev;
  const out = [];
  const openAny = async (blob, contexts) => {
    for (const ctx of contexts) { try { return new TextDecoder().decode(await context.aesDecryptBlob(blob, ctx)); } catch (_) {} }
    return null;
  };
  for (const [name, blob] of server.sessions) out.push(['server ' + name, await openAny(blob, [context._e2eCtxSession(name)])]);
  for (const [name, blob] of Object.entries(context.E2E._sessionCache)) out.push(['cache ' + name, await openAny(blob, [context._e2eCtxSession(name)])]);
  if (context.E2E._spkBlob) out.push(['page __spk__', await openAny(context.E2E._spkBlob, [context._e2eCtxSession('__spk__')])]);
  out.push(['page sessions', JSON.stringify(context.E2E.dmSessions)]);
  for (const [key, rec] of idb.data) {
    if (rec && typeof rec.blob === 'string') {
      const nick = key.split(':').slice(2).join(':');
      out.push(['browser ' + key, await openAny(rec.blob, [context._e2eDevSlot(nick), 'devskipped\n' + nick])]);
    }
  }
  return out;
}
async function placesHolding(dev, secret) {
  return (await everythingStored(dev)).filter(([, text]) => typeof text === 'string' && text.includes(secret)).map(([where]) => where);
}
// What someone can do who later obtains the account's encryption key and everything the
// server stores, and has a recording of the traffic: answer the recorded offer, read the
// recorded first-flight messages. Returns the texts, or the error that stopped it.
async function recomputeFromStorage(account, recorded) {
  const intruder = device(account);
  // Reads only: nothing it derives is written back to the account.
  intruder.context.saveSession = async (nick, session) => { intruder.context.E2E.dmSessions[nick] = session; };
  intruder.context._e2eWriteDeviceSession = async () => {};
  try {
    await acceptOffer(intruder, recorded.from, recorded.header);
    const texts = [];
    for (const envelope of recorded.envelopes) texts.push(await read(intruder, recorded.from, envelope));
    return { texts };
  } catch (error) { return { error: String(error && error.message || error) }; }
  finally { account.server.devices.delete(intruder); }
}

// ─── FBL-1-4 ─────────────────────────────────────────────────────────────────────────────
test('FBL-1-4: a session set up without a one-time prekey can no longer be recomputed from stored keys once its prekeys are retired', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const a = device(alice), b = device(bob);
  const old = await publishLegacy(a);
  // Bob starts a chat with the published bundle (no one-time prekey) and writes; someone records it.
  const recorded = { from: 'bob', ...await startChat(b, alice.server.fetchBundle(), 'alice', ['the first message', 'and a second one before any reply']) };
  assert.equal(recorded.header.spk_id, old.spkId);
  assert.equal(recorded.header.pq_key_id, old.pqId, 'post-quantum setup was used');
  // Alice's browser is open and reads it (the chat works).
  await acceptOffer(a, 'bob', recorded.header);
  assert.equal(await read(a, 'bob', recorded.envelopes[0]), 'the first message');
  assert.equal(await read(a, 'bob', recorded.envelopes[1]), 'and a second one before any reply');
  // Time passes with Alice's browser in use: a week, then well past the offer lifetime.
  await a.pass();
  for (let day = 1; day <= 60; day++) { clock.t += DAY; await a.pass(); }
  // Later the account's encryption key leaks, together with everything the server stores.
  const leak = await recomputeFromStorage(alice, recorded);
  assert.equal(leak.texts, undefined, 'the recorded first-flight messages were read from stored keys 60 days later: ' + J(leak.texts));
  assert.match(leak.error, /E2E_SPK_MISSING|E2E_PQ_MISSING/);
  assert.deepEqual(await placesHolding(a, old.spkSecret), [], 'no copy of the old signed prekey private key is left');
  assert.deepEqual(await placesHolding(a, old.pqSecret), [], 'no copy of the old post-quantum private key is left');
  assert.deepEqual(a.errors, []);
});

// CryptIRC 0.5.49's engine, for the checks that an older tab of the same account and an
// older contact keep working. Taken from this repository's history; skipped without it.
function releasedEngine() {
  if (process.env.FBL_D_BASE_E2E) return readFileSync(process.env.FBL_D_BASE_E2E, 'utf8');
  try {
    return execFileSync('git', ['show', '210cb05:static/e2e.js'], { cwd: fileURLToPath(new URL('..', import.meta.url)), encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  } catch (_) { return null; }
}

test('FBL-1-4: a fresh pair is published every week; an offer made against the previous pair still opens for 30 days, also on a 0.5.49 tab of the account', async t => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock), carol = await newAccount('carol', clock);
  const a = device(alice), b = device(bob), c = device(carol);
  const old = await publishLegacy(a);
  const before = alice.server.fetchBundle();
  // Bob fetched Alice's keys just before her browser rotates them, and his offer waits.
  const waiting = await startChat(b, before, 'alice', ['sent against the previous prekeys']);
  assert.equal(await a.pass(), 'rotated', 'an account that never rotated does so at the first pass');
  const now = alice.server.fetchBundle();
  assert.notEqual(now.signed_prekey.key_id, old.spkId);
  assert.notEqual(now.signed_prekey.public_key, before.signed_prekey.public_key);
  assert.notEqual(now.pq_prekey.public_key, before.pq_prekey.public_key, 'the post-quantum prekey is new as well');
  assert.deepEqual([now.identity_dh_key, now.identity_sign_key], [before.identity_dh_key, before.identity_sign_key], 'the identity is not touched');
  assert.equal(await a.pass(), 'ok', 'nothing to do until a week has passed');
  clock.t += 6 * DAY;
  assert.equal(await a.pass(), 'ok');
  clock.t += 1 * DAY + 1000;
  assert.equal(await a.pass(), 'rotated', 'a week later');
  assert.notEqual(alice.server.fetchBundle().signed_prekey.key_id, now.signed_prekey.key_id);
  // The new bundle verifies for a contact (signatures by the same identity), also on 0.5.49.
  const fresh = await startChat(c, alice.server.fetchBundle(), 'alice', ['against the newest prekeys']);
  assert.equal(fresh.header.spk_id, alice.server.fetchBundle().signed_prekey.key_id);
  await acceptOffer(a, 'carol', fresh.header);
  assert.equal(await read(a, 'carol', fresh.envelopes[0]), 'against the newest prekeys');
  // 20 days after it was made, Bob's waiting offer (previous pair) arrives and opens.
  clock.t += 13 * DAY;
  await a.pass();
  assert.equal(await a.run(`_e2eOfferTimeCheck(${J(waiting.header)}, null)`), '', 'the offer is still inside its 30 days');
  await acceptOffer(a, 'bob', waiting.header);
  assert.equal(await read(a, 'bob', waiting.envelopes[0]), 'sent against the previous prekeys');
  // Alice answers, Bob reads it and writes back: the chat is in step on both sides.
  assert.equal(await read(b, 'alice', await send(a, 'bob', 'got it')), 'got it');
  assert.equal(await read(a, 'bob', await send(b, 'alice', 'good')), 'good');
  // The same two offers on a tab of this account that still runs 0.5.49.
  const released = releasedEngine();
  if (!released) { t.diagnostic('0.5.49 engine not available (no git history): older-tab check skipped'); return; }
  const stale = device(alice, { engine: released });
  stale.context.saveSession = async (nick, session) => { stale.context.E2E.dmSessions[nick] = session; };
  stale.context._e2eWriteDeviceSession = async () => {};
  for (const [from, offer, text] of [['bob', waiting, 'sent against the previous prekeys'], ['carol', fresh, 'against the newest prekeys']]) {
    await acceptOffer(stale, from, offer.header);
    assert.equal(await read(stale, from, offer.envelopes[0]), text, `a 0.5.49 tab opens ${from}'s offer`);
  }
  // And a contact on 0.5.49 can start a chat against rotated keys.
  const dave = await newAccount('dave', clock), d = device(dave, { engine: released });
  d.context.saveSession = async (nick, session) => { d.context.E2E.dmSessions[nick] = session; };
  d.context._e2eWriteDeviceSession = async () => {};
  const legacyPeer = await startChat(d, alice.server.fetchBundle(), 'alice', ['from a 0.5.49 contact']);
  await acceptOffer(a, 'dave', legacyPeer.header);
  assert.equal(await read(a, 'dave', legacyPeer.envelopes[0]), 'from a 0.5.49 contact');
  assert.deepEqual(a.errors, []);
});

for (const withId of [true, false]) {
  test(`FBL-1-4: an account whose signed prekey is stored only in the __spk__ record (${withId ? 'with' : 'without'} an id) keeps it through the rotation`, async () => {
    const clock = fakeClock();
    const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
    const a = device(alice), b = device(bob);
    const old = await publishLegacy(a);
    // As accounts from before prekeys were stored by id are: no `__spk__<id>` slot, and
    // (older still) no id inside the record. 0.5.49 answers their offers from the record.
    alice.server.sessions.delete(`__spk__${old.spkId}`);
    if (!withId) {
      const { spk_id, ...record } = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
      alice.server.sessions.set('__spk__', await a.seal(record, '__spk__'));
      a.context.E2E._spkBlob = alice.server.sessions.get('__spk__');
    }
    const waiting = await startChat(b, alice.server.fetchBundle(), 'alice', ['made against the only prekey this account ever had']);
    assert.equal(await a.pass(), 'rotated');
    assert.notEqual(alice.server.fetchBundle().signed_prekey.key_id, old.spkId);
    assert.ok(alice.server.sessions.has(`__spk__${old.spkId}`), 'the replaced private half was stored under its id before the record was replaced');
    clock.t += 20 * DAY;
    await a.pass();
    await acceptOffer(a, 'bob', waiting.header);
    assert.equal(await read(a, 'bob', waiting.envelopes[0]), 'made against the only prekey this account ever had');
    // And it is deleted like any other once its period is over.
    clock.t += a_period(a);
    await a.pass();
    assert.deepEqual(await placesHolding(a, old.spkSecret), []);
  });
}

test('FBL-1-4: a retired pair is kept exactly as long as an offer against it can be valid', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const a = device(alice), b = device(bob);
  const old = await publishLegacy(a);
  const waiting = await startChat(b, alice.server.fetchBundle(), 'alice', ['waiting']);
  await a.pass();                                   // rotates: the old pair is retired now
  const keep = a.run('E2E_PREKEY_KEEP_MS'), maxAge = a.run('E2E_OFFER_MAX_AGE_S') * 1000, ahead = a.run('E2E_OFFER_MAX_AHEAD_S') * 1000;
  assert.ok(keep >= maxAge + ahead + DAY, 'kept longer than any offer can be valid, with margin');
  assert.ok(a.run('E2E_PREKEY_ROTATE_MS') <= 7 * DAY);
  // The browser stays in use (a pass a day). One day before the end of the period
  // everything is still there.
  for (let day = 1; day < keep / DAY; day++) { clock.t += DAY; await a.pass(); }
  assert.ok(alice.server.sessions.has(`__spk__${old.spkId}`) && alice.server.sessions.has(`__pqspk__${old.pqId}`), 'still kept inside the period');
  // By then the offer itself is refused for its age (30 days), so nothing that could still
  // be answered depends on the old pair.
  assert.equal(await a.run(`_e2eOfferTimeCheck(${J(waiting.header)}, null)`), 'stale');
  clock.t += DAY + 60 * 1000;
  await a.pass();
  assert.ok(!alice.server.sessions.has(`__spk__${old.spkId}`), 'the signed prekey private half is deleted on the server');
  assert.ok(!alice.server.sessions.has(`__pqspk__${old.pqId}`), 'the post-quantum private half is deleted on the server');
  assert.deepEqual(await placesHolding(a, old.spkSecret), []);
  assert.deepEqual(await placesHolding(a, old.pqSecret), []);
  // The current pair and the ones retired later are untouched.
  const record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  const bundle = alice.server.fetchBundle();
  assert.equal(record.spk_id, bundle.signed_prekey.key_id);
  assert.equal(record.pk.pq, bundle.pq_prekey.key_id);
  for (const e of record.pk.prev) assert.ok(alice.server.sessions.has(`__spk__${e.s}`) && alice.server.sessions.has(`__pqspk__${e.q}`), 'every listed pair is stored');
  assert.ok(record.pk.prev.length >= 4 && record.pk.prev.length <= 6, 'about five weekly pairs are inside the period: ' + record.pk.prev.length);
  // An offer for the deleted pair is refused with the text that tells the user what to do.
  await assert.rejects(acceptOffer(a, 'bob', waiting.header), /E2E_SPK_MISSING|E2E_PQ_MISSING/);
  assert.match(ENGINE, /started Signal encryption with a key this account no longer has\. Ask them to restart the Signal session\./);
});

test('FBL-1-4: two devices of one account: one rotates, both keep answering, and both drop the retired halves', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const phone = device(alice), laptop = device(alice);
  const old = await publishLegacy(phone);
  laptop.context.E2E._spkBlob = alice.server.sessions.get('__spk__');
  const waiting = await startChat(device(bob), alice.server.fetchBundle(), 'alice', ['hello both']);
  // Both hold the old private half in memory, as after answering an offer.
  for (const dev of [phone, laptop]) await dev.run(`loadSessionBlobFromCache('__spk__${old.spkId}')`);
  await settle();
  assert.ok(laptop.context.E2E._sessionCache[`__spk__${old.spkId}`], 'cached on the second device');
  // Both decide to rotate at the same moment.
  const results = await Promise.all([phone.pass(), laptop.pass()]);
  assert.deepEqual([...results].sort(), ['conflict', 'rotated'], 'exactly one of them rotates: ' + J(results));
  const bundle = alice.server.fetchBundle();
  const published = [...alice.server.sessions.keys()].filter(name => /^__spk__\d+$/.test(name));
  assert.deepEqual(published.sort(), [`__spk__${old.spkId}`, `__spk__${bundle.signed_prekey.key_id}`].sort(), 'nothing of the loser was stored');
  // The loser looks again and follows; nothing more is published.
  const loser = results[0] === 'conflict' ? phone : laptop;
  assert.equal(await loser.pass(), 'ok');
  assert.equal(loser.context.E2E._spkBlob, alice.server.sessions.get('__spk__'));
  assert.equal(alice.server.fetchBundle().signed_prekey.key_id, bundle.signed_prekey.key_id);
  // Either device answers the waiting offer (previous pair) during the overlap.
  await acceptOffer(laptop, 'bob', waiting.header);
  assert.equal(await read(laptop, 'bob', waiting.envelopes[0]), 'hello both');
  // Past the period one device deletes on the server; the other one, told by the server,
  // drops its cached copy too.
  clock.t += a_period(phone);
  await phone.pass();
  assert.ok(!alice.server.sessions.has(`__spk__${old.spkId}`));
  await laptop.pass();
  for (const dev of [phone, laptop]) {
    assert.deepEqual(await placesHolding(dev, old.spkSecret), [], 'no copy on either device');
    assert.deepEqual(await placesHolding(dev, old.pqSecret), []);
  }
  assert.ok(laptop.timers.some(timer => timer.fn && timer.ms <= 10000), 'the other device was told to look (e2e_prekeys_changed)');
});
function a_period(dev) { return dev.run('E2E_PREKEY_KEEP_MS') + 7 * DAY + 60 * 1000; }

test('FBL-1-4: a session that still carried the retired signed prekey lets go of it, and the chat goes on', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock), carol = await newAccount('carol', clock);
  const a = device(alice), b = device(bob), c = device(carol);
  const old = await publishLegacy(a);
  // Bob wrote and Alice read, but never answered: her session keeps the signed prekey's
  // private half as its ratchet key until her first reply.
  const fromBob = await startChat(b, alice.server.fetchBundle(), 'alice', ['one', 'two']);
  await acceptOffer(a, 'bob', fromBob.header);
  assert.equal(await read(a, 'bob', fromBob.envelopes[0]), 'one');
  // Carol's offer was accepted (relayed alone), but no message of hers has arrived yet.
  const fromCarol = await startChat(c, alice.server.fetchBundle(), 'alice', ['late hello']);
  await acceptOffer(a, 'carol', fromCarol.header);
  assert.deepEqual((await placesHolding(a, old.spkSecret)).filter(where => /@/.test(where) || where === 'page sessions').length > 0, true,
    'before: the sessions hold a copy of the private half');
  await a.pass();
  clock.t += a_period(a);
  await a.pass();
  assert.deepEqual(await placesHolding(a, old.spkSecret), [], 'after the period no session, stored or in memory, holds it');
  // Bob's chat: nothing changed for either side. His second message opens, Alice's first
  // reply opens on his side, and the next round trip works.
  assert.equal(await read(a, 'bob', fromBob.envelopes[1]), 'two');
  assert.equal(await read(b, 'alice', await send(a, 'bob', 'reply after all')), 'reply after all');
  assert.equal(await read(a, 'bob', await send(b, 'alice', 'still here')), 'still here');
  assert.equal(await read(b, 'alice', await send(a, 'bob', 'yes')), 'yes');
  // Carol's chat: what she sends still opens; answering needs a new session, and says so.
  assert.equal(await read(a, 'carol', fromCarol.envelopes[0]), 'late hello');
  assert.equal(a.session('carol').prekeyGone, 1);
  await assert.rejects(send(a, 'carol', 'cannot answer in this session'), /Restart this Signal session before sending\./);
  assert.match(ENGINE, /s\.prekeyGone === 1\) return \{ mode:'blocked', reason:`The encrypted session with \$\{t\} was set up too long ago to answer in\./,
    'the send decision holds the message and tells the user to restart the session');
  assert.deepEqual(a.errors, []);
});

test('FBL-1-4: an archived pre-upgrade session that holds the retired private half is rewritten', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const a = device(alice), b = device(bob);
  const old = await publishLegacy(a);
  const fromBob = await startChat(b, alice.server.fetchBundle(), 'alice', ['archived chat']);
  // The archive of a chat from before the upgrade: a responder session that never answered.
  const r = await a.context.x3dhRespond(fromBob.header);
  const archived = plain(await a.context.ratchetInitRecv(chat('bob'), r.sharedSecret, fromBob.header.sender_ik, r.identityAD, fromBob.header.ephemeral_pub, r.selectedSpk,
    { connId: NET, theirSignPub: fromBob.header.sender_sign_ik }));
  const slot = '__legacy__' + chat('bob');
  alice.server.sessions.set(slot, await a.seal(archived, slot));
  assert.ok((await placesHolding(a, old.spkSecret)).includes('server ' + slot), 'before: the archive holds a copy of the private half');
  await a.pass();
  clock.t += a_period(a);
  await a.pass();
  assert.deepEqual(await placesHolding(a, old.spkSecret), []);
  const kept = await a.open(alice.server.sessions.get(slot), slot);
  assert.equal(kept.CKr, archived.CKr, 'the archive can still read what the contact sends');
  assert.equal(kept.prekeyGone, 1);
});

test('FBL-1-4: upkeep survives a lost answer, a server crash between its steps, and a wrong clock', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const a = device(alice), b = device(bob);
  const old = await publishLegacy(a);
  const waiting = await startChat(b, alice.server.fetchBundle(), 'alice', ['made against the first pair']);
  // 1. The server stores the new private halves and publishes the new bundle, then stops
  //    (power loss) before the record is replaced. Nothing is answered.
  alice.server.afterBundle = () => true;
  assert.equal(await a.untilTimedOut(a.pass()), 'retry');
  alice.server.afterBundle = null;
  const interrupted = alice.server.fetchBundle().signed_prekey.key_id;
  assert.notEqual(interrupted, old.spkId, 'the new bundle is already out');
  assert.equal((await a.open(alice.server.sessions.get('__spk__'), '__spk__')).spk_id, old.spkId, 'the record still names the old one');
  // A contact fetches that bundle and starts a chat.
  const onInterrupted = await startChat(device(await newAccount('carol', clock)), alice.server.fetchBundle(), 'alice', ['made against the interrupted pair']);
  // The next pass follows the bundle: its pair becomes the record's current one, and the
  // pair the record named is kept for the full period. Nothing is deleted.
  assert.notEqual(await a.pass(), 'retry');
  let record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.equal(record.spk_id, alice.server.fetchBundle().signed_prekey.key_id);
  for (const id of [old.spkId, interrupted]) assert.ok(alice.server.sessions.has(`__spk__${id}`), `private half ${id} is still stored`);
  await acceptOffer(a, 'bob', waiting.header);
  assert.equal(await read(a, 'bob', waiting.envelopes[0]), 'made against the first pair');
  await acceptOffer(a, 'carol', onInterrupted.header);
  assert.equal(await read(a, 'carol', onInterrupted.envelopes[0]), 'made against the interrupted pair');
  // 2. A deletion whose answer is lost: the browser does not assume anything, asks again,
  //    and ends in the same state.
  clock.t += a_period(a);
  let dropped = 0;
  alice.server.dropReply = msg => msg.type === 'e2e_prekeys_update' && dropped++ < 2;
  assert.equal(await a.untilTimedOut(a.pass()), 'retry', 'no answer: not taken as done');
  alice.server.dropReply = null;
  assert.notEqual(await a.pass(), 'retry');
  assert.ok(!alice.server.sessions.has(`__spk__${old.spkId}`));
  record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.ok(!record.pk.prev.some(e => e.s === old.spkId), 'the deleted pair left the record');
  assert.equal(record.spk_id, alice.server.fetchBundle().signed_prekey.key_id, 'record and bundle agree');
  assert.ok(alice.server.sessions.has(`__spk__${record.spk_id}`) && alice.server.sessions.has(`__pqspk__${record.pk.pq}`));
  // 3. A second device whose clock is 90 days ahead: it neither deletes the pairs that are
  //    still inside their period nor makes the devices rotate in turns.
  const keptBefore = record.pk.prev.map(e => e.s).sort();
  const publishedBefore = record.spk_id;
  const ahead = device(alice, { clock: { get t() { return clock.t + 90 * DAY; } } });
  await ahead.pass();
  record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.deepEqual(record.pk.prev.map(e => e.s).sort(), keptBefore, 'a clock that runs ahead deletes nothing early');
  assert.equal(record.spk_id, publishedBefore, 'and does not rotate early');
  for (const e of record.pk.prev) assert.ok(alice.server.sessions.has(`__spk__${e.s}`));
  // ... and a clock that is behind does not stop the others.
  const behind = device(alice, { clock: { get t() { return clock.t - 400 * DAY; } } });
  await behind.pass();
  clock.t += 8 * DAY;
  await behind.pass();
  assert.equal((await a.open(alice.server.sessions.get('__spk__'), '__spk__')).spk_id, publishedBefore, 'the device with the slow clock leaves rotation to the others');
  assert.equal(await a.pass(), 'rotated');
  // A deadline written by the device with the fast clock would be far in the future; one
  // written by the slow one is taken from the server's clock, not from its own.
  record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  for (const e of record.pk.prev) assert.ok(e.u > clock.t && e.u <= clock.t + a.run('E2E_PREKEY_KEEP_MS'), 'deadlines are inside one period from now');
});

test('FBL-1-4: a new identity retires every earlier prekey at once; a record written by 0.5.49 in between is taken over', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock);
  const a = device(alice);
  const old = await publishLegacy(a);
  await a.pass();
  const rotated = (await a.open(alice.server.sessions.get('__spk__'), '__spk__')).spk_id;
  // /encrypt reset-identity publishes a bundle for the new identity (same account key).
  await a.run(`e2ePublishBundle(${J(alice.idHash)}, false, true)`);
  await settle();
  const record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.equal(record.spk_id, alice.server.fetchBundle().signed_prekey.key_id);
  assert.ok(record.pk.prev.length >= 2 && record.pk.prev.every(e => e.u === 0), 'nothing made for the old identity can be answered: no waiting period');
  await a.pass();
  for (const id of [old.spkId, rotated]) assert.ok(!alice.server.sessions.has(`__spk__${id}`), `private half ${id} deleted`);
  assert.ok(!alice.server.sessions.has(`__pqspk__${old.pqId}`) && !alice.server.sessions.has(`__pqspk__${rotated}`));
  assert.deepEqual(await placesHolding(a, old.spkSecret), []);
  // A tab on 0.5.49 publishes (it knows nothing of the record's list): the next pass on a
  // current browser finds the private halves that record no longer names and keeps them
  // for a full period before deleting them. Nothing is orphaned for good.
  const released = releasedEngine();
  if (!released) return;
  const stale = device(alice, { engine: released });
  stale.context.E2E._spkBlob = alice.server.sessions.get('__spk__');
  const before = alice.server.fetchBundle().signed_prekey.key_id;
  await stale.run(`e2ePublishBundle(${J(alice.idHash)})`);
  await settle();
  const byOld = alice.server.fetchBundle().signed_prekey.key_id;
  assert.equal(byOld, before + 1, '0.5.49 numbers its prekeys upward');
  assert.equal((await a.open(alice.server.sessions.get('__spk__'), '__spk__')).pk, undefined, 'its record has no list');
  assert.equal(await a.pass(), 'rotated', 'a record without a date is replaced at once');
  const after = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  const listed = after.pk.prev.map(e => e.s);
  assert.ok(listed.includes(before) && listed.includes(byOld), 'both earlier private halves are listed again: ' + J(listed));
  assert.ok(after.pk.prev.every(e => e.u > clock.t + 30 * DAY), 'for a full period');
  clock.t += a_period(a);
  await a.pass();
  for (const id of [before, byOld]) assert.ok(!alice.server.sessions.has(`__spk__${id}`));
});

test('FBL-1-4: the bookkeeping is robust against odd records and never drops the pair in use', async () => {
  const alice = await newAccount('alice');
  const a = device(alice);
  const meta = record => plain(a.context._e2ePrekeyMeta(record));
  assert.deepEqual(meta(null), { t: 0, pq: null, prev: [] });
  assert.deepEqual(meta({ spk_id: 1 }), { t: 0, pq: null, prev: [] }, 'a 0.5.49 record: no date, so it is rotated at once');
  assert.deepEqual(meta({ pk: { t: 'soon', pq: -1, prev: [null, 7, { s: 'x', q: 1.5 }, { s: 5, q: 6, p: 'short', u: 'never' }, { s: 9, u: 12 }] } }),
    { t: 0, pq: null, prev: [{ s: 5, q: 6, p: null, u: null }, { s: 9, q: null, p: null, u: 12 }] });
  // No ML-KEM in the page: a bundle that offers post-quantum setup is not replaced by one without.
  const old = await publishLegacy(a);
  const plainPage = device(alice, { kem: false });
  assert.equal(await plainPage.pass(), 'ok');
  assert.equal(alice.server.fetchBundle().pq_prekey.key_id, old.pqId, 'the post-quantum prekey stays published');
  assert.equal(alice.server.fetchBundle().signed_prekey.key_id, old.spkId);
  // A locked page does nothing.
  const locked = device(alice);
  locked.context.E2E.keyReady = false;
  assert.equal(await locked.pass(), 'skip');
  assert.equal(alice.server.updates, 1, 'only the bookkeeping of the first page was written');
});

test('FBL-1-4: upkeep starts by itself after an unlock or reconnect, runs hourly, and is bounded', async () => {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock);
  const a = device(alice);
  const old = await publishLegacy(a);
  // Leftovers of earlier releases: private halves under ids nothing refers to any more.
  for (let id = 100; id < 130; id++) {
    alice.server.sessions.set(`__spk__${id}`, await a.seal({ spk_priv: { d: 'left' + id }, spk_pub: 'B' + String(id).padStart(30, 'x'), spk_id: id }, `__spk__${id}`));
    alice.server.sessions.set(`__pqspk__${id}`, 'e2e3.unreadable-leftover');
  }
  // What boot and the re-sync after a reconnect call once the identity is ready.
  a.run('_e2eStartPqPublication({ has_identity: true, pq_prekey: true }, E2E._lockGen)');
  await settle();
  const first = a.timers.find(timer => timer.fn && timer.ms === 1500);
  assert.ok(first, 'a first pass is scheduled right after the unlock');
  a.timers.splice(0);
  first.fn();
  assert.ok(await until(() => alice.server.fetchBundle().signed_prekey.key_id !== old.spkId), 'the account that never rotated gets a fresh pair, leftovers or not');
  assert.ok(await until(() => a.timers.some(timer => timer.fn && timer.ms === a.run('E2E_PREKEY_CHECK_MS'))), 'and the next pass is set for an hour later');
  let record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  assert.ok(record.pk.prev.length <= a.run('E2E_PREKEY_KEPT_MAX'));
  assert.ok(record.pk.prev.some(e => e.s === old.spkId && e.q === old.pqId), 'the replaced pair is kept');
  assert.ok(record.pk.prev.filter(e => e.s >= 100 && e.s < 130).length >= 15, 'the leftovers are taken into the record');
  // A server event from another device asks for a look soon; a flood of them does not
  // turn into a flood of requests.
  a.timers.splice(0);
  a.run('E2E._prekeyNudges = []');
  for (let i = 0; i < 40; i++) a.deliver({ type: 'e2e_prekeys_changed' });
  await settle();
  const nudges = a.timers.filter(timer => timer.ms >= 2000 && timer.ms <= 10000);
  assert.ok(nudges.length >= 1 && nudges.length <= 6, 'looks scheduled for 40 events: ' + nudges.length);
  assert.equal(nudges.filter(timer => timer.fn).length, 1, 'one pending look at a time');
  // A clock that jumps around cannot make the account publish pair after pair: at most
  // three within one rotation period.
  const published = new Set([alice.server.fetchBundle().signed_prekey.key_id]);
  for (let i = 0; i < 10; i++) {
    alice.server.skew = i % 2 ? 0 : 9 * DAY;                    // the server clock jumps ahead and back
    await a.pass();
    published.add(alice.server.fetchBundle().signed_prekey.key_id);
  }
  alice.server.skew = 0;
  assert.ok(published.size <= 4, 'rotations within one period: ' + (published.size - 1));
  // After the period everything that was replaced or left over is deleted, in steps.
  clock.t += a_period(a) + 40 * DAY;
  let passes = 0, result;
  do { result = await a.pass(); passes++; } while (result === 'more' && passes < 10);
  assert.ok(passes >= 2, 'many deletions take more than one step');
  for (let round = 0; round < 6; round++) { clock.t += 1000; await a.pass(); }   // what did not fit the record is taken in and waits its period
  clock.t += a_period(a);
  for (let round = 0; round < 6; round++) await a.pass();
  record = await a.open(alice.server.sessions.get('__spk__'), '__spk__');
  const stored = [...alice.server.sessions.keys()].filter(name => /^__(pq)?spk__\d+$/.test(name)).sort();
  const expected = [record.spk_id, ...record.pk.prev.map(e => e.s)].filter(id => id !== null).map(id => `__spk__${id}`)
    .concat([record.pk.pq, ...record.pk.prev.map(e => e.q)].filter(id => id !== null).map(id => `__pqspk__${id}`)).sort();
  assert.deepEqual(stored, expected, 'the server stores exactly the private halves the record lists');
  assert.ok(!stored.some(name => /__(pq)?spk__1[0-2]\d$/.test(name)) && !stored.includes(`__spk__${old.spkId}`), 'no leftover survives');
  assert.deepEqual(a.errors, []);
});

// ─── FBL-11-4 / FBL-11-5 ─────────────────────────────────────────────────────────────────
// An established chat: Bob writes to Alice (Alice reads message 0), on one browser of Alice.
async function establishedChat() {
  const clock = fakeClock();
  const alice = await newAccount('alice', clock), bob = await newAccount('bob', clock);
  const a = device(alice), b = device(bob);
  await publishLegacy(a);
  const first = await startChat(b, alice.server.fetchBundle(), 'alice', ['message 0']);
  await acceptOffer(a, 'bob', first.header);
  assert.equal(await read(a, 'bob', first.envelopes[0]), 'message 0');
  return { clock, alice, bob, a, b };
}
// This browser's sealed copy of the session with Bob, as stored.
async function browserCopy(dev, nick = 'bob') {
  const rec = dev.idb.data.get(`s:${dev.account.name}:${chat(nick)}`);
  if (!rec || !rec.blob) return null;
  return JSON.parse(new TextDecoder().decode(await dev.context.aesDecryptBlob(rec.blob, dev.context._e2eDevSlot(chat(nick)))));
}
const recentCount = session => Object.keys(session?.recent || {}).length;

test('FBL-11-4: message keys kept for other tabs are gone ten minutes later without another message', async () => {
  const { clock, a, b } = await establishedChat();
  assert.equal(await read(a, 'bob', await send(b, 'alice', 'last line for a long while')), 'last line for a long while');
  assert.ok(recentCount(a.session('bob')) >= 1, 'the key of the line just read is kept for other tabs');
  assert.ok(recentCount(await browserCopy(a)) >= 1, 'also in this browser\'s stored copy');
  // Nothing else arrives. Eleven minutes pass; the browser's timers run.
  clock.t += 11 * 60 * 1000;
  for (const timer of a.timers.splice(0)) if (timer.fn && timer.ms >= 9 * 60 * 1000 && timer.ms <= 11 * 60 * 1000) timer.fn();
  assert.ok(await until(() => recentCount(a.session('bob')) === 0), 'kept message keys are still in memory eleven minutes later');
  assert.ok(await until(async () => recentCount(await browserCopy(a)) === 0), 'kept message keys are still in the stored copy eleven minutes later');
});

test('FBL-11-4: keys left in the stored copy are dropped at the first use after a page load, and when the history is cleared', async () => {
  const { clock, alice, a, b } = await establishedChat();
  assert.equal(await read(a, 'bob', await send(b, 'alice', 'read just before the tab was closed')), 'read just before the tab was closed');
  assert.ok(recentCount(await browserCopy(a)) >= 1);
  // The tab is closed (no timer runs) and opened again the next day: same browser storage.
  clock.t += DAY;
  const reopened = device(alice, { idb: a.idb, local: a.local });
  await reopened.run(`_withRatchetLock(${J(chat('bob'))}, async () => {})`);   // what every restore does first
  await settle();
  assert.ok(reopened.session('bob'), 'the stored copy was adopted');
  assert.equal(recentCount(reopened.session('bob')), 0);
  assert.equal(recentCount(await browserCopy(reopened)), 0, 'the stored copy still holds day-old message keys after the page load');
  // Clearing a chat's history drops the keys of its last lines at once.
  assert.equal(await read(reopened, 'bob', await send(b, 'alice', 'to be cleared')), 'to be cleared');
  assert.ok(recentCount(await browserCopy(reopened)) >= 1);
  await reopened.run(`e2eClearDmHistory(${J(NET)}, 'bob')`);
  await settle();
  assert.equal(recentCount(reopened.session('bob')), 0);
  assert.equal(recentCount(await browserCopy(reopened)), 0, 'clearing the history left the message keys in the stored copy');
});

// Lock this browser's encryption and unlock it again (the session comes back from the server).
async function lockAndUnlock(dev, deviceOnly) {
  const { context, account } = dev;
  await dev.run(`e2eOnVaultLocked(${deviceOnly ? '{ deviceOnly: true }' : ''})`);
  await settle();
  assert.equal(Object.keys(context.E2E.dmSessions).length, 0, 'the lock wiped the sessions from memory');
  assert.ok(![...dev.idb.data.keys()].some(key => key.startsWith('s:')), 'and this browser\'s session copies');
  context.__keys = account.identity; context.__master = account.master; context.__idHash = account.idHash;
  dev.run(`E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true; E2E._serverLocked = false; E2E._bootPhase = 'ready';
    E2E.e2eEncKey = __master; E2E.identityKeys = __keys; _e2eIdentityRevisions.set(__keys, __idHash);
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  const key = chat('bob');
  context.__blob = account.server.sessions.get(key);
  assert.ok(await dev.run(`_e2eInstallStoredSession(${J(key)}, __blob)`), 'the session is restored from the server copy');
}

for (const deviceOnly of [true, false]) {
  test(`FBL-11-5: lines that were skipped can still be opened after ${deviceOnly ? 'this browser\'s own lock' : 'a vault lock'}`, async () => {
    const { a, b } = await establishedChat();
    // Bob sends 1, 2, 3; only 3 reaches Alice for now (1 and 2 are delayed on IRC).
    const [one, two, three] = [await send(b, 'alice', 'line 1'), await send(b, 'alice', 'line 2'), await send(b, 'alice', 'line 3')];
    assert.equal(await read(a, 'bob', three), 'line 3');
    assert.equal(Object.keys(a.session('bob').skipped).length, 2, 'the keys of lines 1 and 2 are kept for when they arrive');
    await lockAndUnlock(a, deviceOnly);
    // The delayed lines arrive after the unlock.
    assert.equal(await read(a, 'bob', one).catch(error => 'NOT OPENED: ' + (error.name || error.message)), 'line 1');
    // Each key is used once and leaves the kept record with its line.
    await assert.rejects(read(a, 'bob', one), 'a repeat of line 1 does not open again');
    await lockAndUnlock(a, deviceOnly);
    await assert.rejects(read(a, 'bob', one), 'not after another lock either');
    assert.equal(await read(a, 'bob', two), 'line 2');
    assert.ok(![...a.idb.data.keys()].some(key => key.startsWith('k:')), 'no record is kept once every skipped line has arrived');
    // The chat goes on normally.
    assert.equal(await read(a, 'bob', await send(b, 'alice', 'line 4')), 'line 4');
    assert.equal(await read(b, 'alice', await send(a, 'bob', 'answer')), 'answer');
    assert.deepEqual(a.errors, []);
  });
}

test('FBL-11-5: kept keys rejoin only the session they were made in, are never uploaded, and go when the chat is closed', async () => {
  const { alice, a, b } = await establishedChat();
  const [one, , three] = [await send(b, 'alice', 'line 1'), await send(b, 'alice', 'line 2'), await send(b, 'alice', 'line 3')];
  assert.equal(await read(a, 'bob', three), 'line 3');
  const kept = [...a.idb.data.keys()].filter(key => key.startsWith('k:'));
  assert.deepEqual(kept, [`k:alice:${chat('bob')}`], 'one record for the chat, in this browser only');
  // The server copy of the session still has no message keys (as before).
  const stored = await a.open(alice.server.sessions.get(chat('bob')), chat('bob'));
  assert.deepEqual(stored.skipped, {});
  assert.equal(stored.recent, undefined);
  for (const [name, blob] of alice.server.sessions) assert.ok(!name.startsWith('k:') && typeof blob === 'string');
  // A different session with the same contact (restarted meanwhile) does not take them.
  const other = { ...plain(a.session('bob')), startEph: 'another start', skipped: {}, skippedMeta: {} };
  a.context.__other = other;
  a.run(`_e2eSkipState().rejoin.add(${J(chat('bob'))})`);
  assert.equal(await a.run(`_e2eRejoinSkippedInto(${J(chat('bob'))}, __other)`), false);
  assert.deepEqual(plain(other.skipped), {});
  // Closing the chat's session removes the record.
  await a.run(`_e2eDropSession(${J(chat('bob'))})`);
  await settle();
  assert.ok(![...a.idb.data.keys()].some(key => key.startsWith('k:')), 'the kept keys are removed with the session');
  void one;
});

test('FBL-11-5: a skipped line opened in another tab of the browser is not brought back by the kept record', async () => {
  const { alice, a, b } = await establishedChat();
  const [one, two, three] = [await send(b, 'alice', 'line 1'), await send(b, 'alice', 'line 2'), await send(b, 'alice', 'line 3')];
  assert.equal(await read(a, 'bob', three), 'line 3');
  // A second tab of the same browser (same storage) takes the session over and opens line 1.
  const tab = device(alice, { idb: a.idb, local: a.local });
  await tab.run(`_withRatchetLock(${J(chat('bob'))}, async () => {})`);
  assert.equal(await read(tab, 'bob', one), 'line 1');
  // The browser is locked and unlocked; the first tab restores the session.
  await lockAndUnlock(a, true);
  await assert.rejects(read(a, 'bob', one), 'line 1 was shown already: its key does not come back');
  assert.equal(await read(a, 'bob', two), 'line 2', 'the line nobody opened yet still does');
});

test('FBL-11-5: a line whose key is gone on this device is named as such, not as a failed key exchange', async () => {
  const { alice, a, b } = await establishedChat();
  const [one, , three] = [await send(b, 'alice', 'line 1'), await send(b, 'alice', 'line 2'), await send(b, 'alice', 'line 3')];
  // Another device of Alice that was not there when line 3 skipped ahead: it has the
  // server copy only, which never contains message keys.
  assert.equal(await read(a, 'bob', three), 'line 3');
  const second = device(alice);
  second.context.__blob = alice.server.sessions.get(chat('bob'));
  assert.ok(await second.run(`_e2eInstallStoredSession(${J(chat('bob'))}, __blob)`));
  await assert.rejects(read(second, 'bob', one));
  second.context.__env = one;
  assert.equal(second.run(`_e2eLinePassed(${J(chat('bob'))}, __env)`), true, 'recognised as a line from before the session\'s place');
  second.context.__env = await send(b, 'alice', 'line 4');
  assert.equal(second.run(`_e2eLinePassed(${J(chat('bob'))}, __env)`), false, 'a new line is not');
  const text = second.run('E2E_LINE_PASSED');
  assert.match(text, /could not be authenticated on this device: its message key was already used or is no longer kept here/);
  assert.match(text, /restarting the Signal session will not bring this message back/);
  // No "How to fix" pop-up for it (that one would advise the restart that cannot help);
  // the texts for a real session problem still get theirs.
  assert.equal(second.run(`e2eClassifyProblem(E2E_LINE_PASSED)`), null);
  assert.equal(second.run(`e2eClassifyProblem('🔐 Signal message could not be authenticated. To reconnect, use Restart Signal Session in this chat’s encryption menu.')`), 'session');
  // The receive path shows that text for such a line instead of the two that suggest
  // waiting for a key exchange or restarting the session.
  const failure = ENGINE.slice(ENGINE.indexOf("if (e.name === 'OperationError') {\n        // FBL-11-5"));
  assert.match(failure.slice(0, 1800), /const passed = _e2eLinePassed\(fk, envelope\);[\s\S]*plaintext:passed \? E2E_LINE_PASSED \+[\s\S]*plaintext:passed \? E2E_LINE_PASSED\n/);
});

// ─── FBL-3-5: sign-out ───────────────────────────────────────────────────────────────────
// Functions of static/app.js, run on their own (as scripts/test-e2e-dse-D.mjs does).
function appFn(name) {
  const m = new RegExp(`(?:^|\\n)((?:async )?function ${name}\\s*\\()`).exec(APP);
  if (!m) throw new Error(`function ${name} not found in static/app.js`);
  const start = m.index + m[0].indexOf(m[1]);
  let depth = 0;
  for (let i = APP.indexOf('{', APP.indexOf(')', start)); i < APP.length; i++) {
    if (APP[i] === '{') depth++;
    else if (APP[i] === '}' && --depth === 0) return APP.slice(start, i + 1);
  }
  throw new Error(`could not brace-match ${name}`);
}
function appFns(names, sandbox = {}) {
  const ctx = vm.createContext({ console, Promise, setTimeout, clearTimeout, ...sandbox });
  for (const name of names) vm.runInContext(appFn(name), ctx);
  return ctx;
}
const appLine = pattern => { const m = pattern.exec(APP); if (!m) throw new Error(`not found in static/app.js: ${pattern}`); return m[0]; };
const KEEP_KEYS = () => vm.runInNewContext(appLine(/^const _CRYPTIRC_KEEP_KEYS=.*$/m).replace(/^const _CRYPTIRC_KEEP_KEYS=/, ''));
// A browser of the account that remembers encryption: the saved-key record and its entry
// in the account's list of remembered browsers on the server.
const BROWSER_ID = 'B'.repeat(22), EARLIER_ID = 'Q'.repeat(22);
function rememberingBrowser(dev) {
  dev.idb.data.set(`m:${dev.account.name}`, { v: 4, optIn: true, dev: BROWSER_ID, l: 'local key', w: 'wrapped key' });
  dev.account.server.listed.add(BROWSER_ID);
}
// What app.js doLogout does to this browser's data, in its order (static/app.js):
// the E2E sign-out step (if the tree has one), e2eOnSessionEnd, then the wipe of every
// cryptirc* key outside the keep list and of the IndexedDB database.
async function signOut(dev) {
  let result = null;
  if (dev.has('e2eRevokeOnSignOut')) result = await dev.untilTimedOut(dev.run('e2eRevokeOnSignOut()'));
  dev.run('e2eOnSessionEnd()');
  const keep = KEEP_KEYS();
  for (const key of [...dev.local.keys()]) if (key.startsWith('cryptirc') && !keep.has(key)) dev.local.delete(key);
  dev.idb.data.clear();
  await settle();
  return result;
}

test('FBL-3-5: signing out takes this browser off the account\'s list of remembered browsers', async () => {
  const alice = await newAccount('alice');
  const a = device(alice);
  rememberingBrowser(a);
  // An earlier "forget" of this browser that the server has not confirmed yet.
  a.local.set('cryptirc_e2e_revoke_queue_alice', J([EARLIER_ID]));
  alice.server.listed.add(EARLIER_ID);
  const result = await signOut(a);
  assert.deepEqual([...alice.server.listed], [], 'the server still lists this browser after sign-out (its secret is kept)');
  assert.deepEqual([...alice.server.revoked].sort(), [BROWSER_ID, EARLIER_ID].sort(), 'this browser and the unconfirmed earlier forget were revoked');
  assert.deepEqual(plain(result), { ok: true, pending: 0 });
  assert.ok(!a.local.has('cryptirc_e2e_signout_revokes'), 'nothing is left to retry');
});

test('FBL-3-5: without a connection the sign-out still deletes the saved key, says so, and the server is told at the next sign-in', async () => {
  const alice = await newAccount('alice');
  const a = device(alice);
  rememberingBrowser(a);
  alice.server.online = false;
  // The saved key is deleted before anything is asked of the server.
  const pending = a.has('e2eRevokeOnSignOut') ? a.untilTimedOut(a.run('e2eRevokeOnSignOut()')) : null;
  await settle();
  if (pending) assert.ok(!a.idb.data.has('m:alice'), 'the saved key is gone at once');
  const result = pending ? await pending : null;
  assert.deepEqual(plain(result), { ok: false, pending: 1 }, 'the sign-out reports that the server could not be told');
  a.run('e2eOnSessionEnd()');
  const keep = KEEP_KEYS();
  for (const key of [...a.local.keys()]) if (key.startsWith('cryptirc') && !keep.has(key)) a.local.delete(key);
  a.idb.data.clear();
  assert.deepEqual([...alice.server.listed], [BROWSER_ID], 'offline: the server could not be told yet');
  // What survives the wipe names neither the account nor anything secret.
  const kept = a.local.get('cryptirc_e2e_signout_revokes');
  assert.ok(kept && kept.includes(BROWSER_ID) && !kept.includes('alice'), 'kept for the next sign-in, under a hash of the account name');
  // Another account signs in on this browser: nothing of Alice's is sent for it.
  alice.server.online = true;
  const erin = await newAccount('erin');
  const e = device(erin, { idb: a.idb, local: a.local });
  e.run('e2eOnSocketAuthed()');
  for (const timer of e.timers.splice(0)) if (timer.fn && timer.ms === 0) timer.fn();
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual(erin.server.revoked, []);
  assert.ok(a.local.has('cryptirc_e2e_signout_revokes'));
  // Alice signs in here again: the forget is sent and confirmed, and the note is gone.
  const again = device(alice, { idb: a.idb, local: a.local });
  again.run('e2eOnSocketAuthed()');
  for (const timer of again.timers.splice(0)) if (timer.fn && timer.ms === 0) timer.fn();
  assert.ok(await until(() => alice.server.listed.size === 0), 'told at the next sign-in');
  assert.deepEqual(alice.server.revoked, [BROWSER_ID]);
  assert.ok(!a.local.has('cryptirc_e2e_signout_revokes'));
  assert.ok(await until(() => !a.local.has('cryptirc_e2e_revoke_queue_alice')), 'confirmed: nothing queued any more');
});

test('FBL-3-5: when another account takes over the browser without a sign-out, the previous browser id is kept for its next sign-in', async () => {
  const alice = await newAccount('alice'), erin = await newAccount('erin');
  const a = device(alice);
  rememberingBrowser(a);
  // Alice's session expired; Erin signs in on the same browser. Alice's data is wiped
  // (app.js _switchAccountWipe), her session can no longer ask the server for anything.
  const e = device(erin, { idb: a.idb, local: a.local });
  assert.ok(e.has('e2eNoteRevokesBeforeWipe'), 'nothing notes the previous account\'s browser id before its data is wiped');
  await e.run(`e2eNoteRevokesBeforeWipe('alice')`);
  assert.ok(!a.idb.data.has('m:alice'), 'the previous account\'s saved key is deleted');
  const keep = KEEP_KEYS();
  for (const key of [...a.local.keys()]) if (key.startsWith('cryptirc') && !keep.has(key)) a.local.delete(key);
  a.idb.data.clear();
  assert.deepEqual([...alice.server.listed], [BROWSER_ID]);
  assert.match(appFn('_switchAccountWipe'), /e2eNoteRevokesBeforeWipe\(prev\)[\s\S]*_wipeCryptircData\(/, 'called before the wipe');
  const again = device(alice, { idb: a.idb, local: a.local });
  again.run('e2eOnSocketAuthed()');
  for (const timer of again.timers.splice(0)) if (timer.fn && timer.ms === 0) timer.fn();
  assert.ok(await until(() => alice.server.listed.size === 0), 'forgotten on the server at her next sign-in here');
});

test('FBL-3-5: doLogout asks the server to forget the browser before the session ends, and tells the user when that could not be confirmed', async () => {
  for (const outcome of [{ ok: true, pending: 0 }, { ok: false, pending: 1 }]) {
    const order = [], alerts = [];
    const element = { style: {}, classList: { remove() {}, add() {} } };
    const ctx = appFns(['doLogout'], {
      customConfirm: async () => true, customAlert: async text => { alerts.push(text); order.push('alert'); },
      _clearComposerSendAttempt() {}, clearTranslationData() {}, clearTweetData() {}, resetChatReactions() {},
      e2eRevokeOnSignOut: async () => { order.push('revoke'); return outcome; },
      e2eOnSessionEnd: () => order.push('session end'), unsubscribePush: async () => {},
      fetch: async url => { order.push('logout request'); return {}; },
      navigator: {}, document: { getElementById: () => element }, window: {}, _hidePwaBanner() {},
      _wipeCryptircData: async () => { order.push('wipe'); }, _cryptircHardReload: () => order.push('reload'),
    });
    vm.runInContext('var sessionToken = "token", currentUser = "alice", ws = null;', ctx);
    await ctx.doLogout();
    assert.deepEqual(order.filter(step => step !== 'alert'), ['revoke', 'session end', 'logout request', 'wipe', 'reload'],
      'the browser is revoked while the session is still valid, before anything is wiped');
    if (outcome.ok) assert.deepEqual(alerts, []);
    else {
      assert.equal(alerts.length, 1);
      assert.match(alerts[0], /could not be told to forget this browser/);
      assert.match(alerts[0], /next time you sign in/);
      assert.ok(order.indexOf('alert') < order.indexOf('wipe'), 'said before the page reloads');
    }
  }
  assert.ok(KEEP_KEYS().has('cryptirc_e2e_signout_revokes'), 'the unconfirmed forgets survive the sign-out wipe');
});

// ─── FBL-3-7: vault passphrase minimum (browser side) ────────────────────────────────────
// (On a tree without the rule the other functions still load, so the checks below show
// what that tree does with a weak passphrase.)
function passphraseFns(extra = [], sandbox = {}) {
  const ctx = appFns(extra, sandbox);
  if (/\nfunction vaultPassphraseProblem\(/.test(APP)) {
    vm.runInContext(appFn('vaultPassphraseProblem'), ctx);
    vm.runInContext(appLine(/^const VAULT_PASSPHRASE_MIN=.*$/m) + '\n' + appLine(/^const _VAULT_COMMON_PASSPHRASES=.*$/m), ctx);
  }
  return ctx;
}
test('FBL-3-7: the minimum for new vault passphrases (same rule as the server)', () => {
  const ctx = passphraseFns();
  assert.equal(typeof ctx.vaultPassphraseProblem, 'function', 'the browser has no rule for vault passphrases');
  for (const weak of ['', 'a', 'secret', 'hunter2', '123456789', 'ninechars', 'äöüäöüßäö'])
    assert.match(ctx.vaultPassphraseProblem(weak, 'alice'), /at least 10 characters/, weak);
  for (const weak of ['aaaaaaaaaaaa', 'abababababab', '1234567890', 'Password123', 'qwertyuiop', 'correct horse battery staple', 'AliceInChains'])
    assert.match(ctx.vaultPassphraseProblem(weak, 'aliceinchains'), /too easy to guess/, weak);
  for (const fine of ['correct horse', 'vault pass for alice', 'TestOnly-Vault-92!', 'blau-Tisch-47', 'ünïcödé pässwörd'])
    assert.equal(ctx.vaultPassphraseProblem(fine, 'alice'), '', fine);
  // The server's list and minimum are the same (src/crypto.rs).
  const rust = readFileSync(new URL('../src/crypto.rs', import.meta.url), 'utf8');
  const listed = /const COMMON_VAULT_PASSPHRASES: &\[&str\] = &\[([\s\S]*?)\];/.exec(rust);
  if (listed) {
    const server = [...listed[1].matchAll(/"([^"]*)"/g)].map(m => m[1]).sort();
    assert.deepEqual(server, [...vm.runInContext('[..._VAULT_COMMON_PASSPHRASES]', ctx)].sort());
    assert.match(rust, /pub const VAULT_PASSPHRASE_MIN_CHARS: usize = 10;/);
  }
});
test('FBL-3-7: a weak NEW passphrase is refused before anything is sent; an existing weak one still unlocks and only gets advice', async () => {
  // Change: the weak new passphrase never leaves the browser.
  const sent = [], alerts = [], toasts = [];
  const answers = ['old passphrase', 'short', 'short'];   // current, new, new again
  const change = passphraseFns(['showChangePass'], {
    confirmInsecureTransport: async () => true, customPrompt: async () => answers.shift(),
    customAlert: text => { alerts.push(text); }, showToast: text => toasts.push(text), wsend: m => { sent.push(m); return true; },
    setTimeout: () => 0, clearTimeout() {},   // the two-minute "no answer" timer
  });
  vm.runInContext('var _chpassPending = false, currentUser = "alice", ws = { readyState: 1, addEventListener() {}, removeEventListener() {} };', change);
  await change.showChangePass();
  assert.deepEqual(plain(sent), [], 'a weak new vault passphrase was sent to the server');
  assert.equal(alerts.length, 1);
  assert.match(alerts[0], /NOT changed\. Use at least 10 characters/);
  // A good one goes out as before.
  answers.splice(0, answers.length, 'old passphrase', 'a much better passphrase', 'a much better passphrase');
  await change.showChangePass();
  assert.deepEqual(plain(sent), [{ type: 'change_passphrase', old: 'old passphrase', new: 'a much better passphrase' }]);
  // Unlock: whatever the vault's passphrase is, it is sent (nobody is locked out) ...
  const unlockSent = [], advice = [], store = new Map();
  const field = { value: 'pw', textContent: '', classList: { contains: () => false } };
  const unlock = passphraseFns(['doUnlock', '_adviseWeakVaultPassphrase'], {
    document: { getElementById: () => field }, location: { host: 'chat.example.org' },
    _httpAcked: () => true, insecureTransport: () => false, e2eNotePassphrase() {}, e2eOnVaultError() {},
    wsend: m => { unlockSent.push(m); return true; }, _vaultUnlockForEncryption: false, _deviceLocked: false, _devLockFlag: () => false, window: {},
    customAlert: text => { advice.push(text); }, Date,
    localStorage: { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)) },
  });
  vm.runInContext('var _devUnlockPending = 0, _httpUnlockWarned = false, _vaultWeakTyped = "", currentUser = "alice";', unlock);
  await unlock.doUnlock();
  assert.deepEqual(plain(unlockSent), [{ type: 'unlock_vault', passphrase: 'pw' }]);
  // ... and once it opened the vault, the user is advised to change it (not on every unlock).
  unlock._adviseWeakVaultPassphrase();
  assert.equal(advice.length, 1);
  assert.match(advice[0], /Your vault passphrase is weak/);
  assert.match(advice[0], /It still works and nothing was changed/);
  assert.match(advice[0], /Change vault passphrase/);
  field.value = 'pw';
  await unlock.doUnlock();
  unlock._adviseWeakVaultPassphrase();
  assert.equal(advice.length, 1, 'not again for a month');
  // A strong passphrase: no advice.
  store.clear();
  field.value = 'a much better passphrase';
  await unlock.doUnlock();
  unlock._adviseWeakVaultPassphrase();
  assert.equal(advice.length, 1);
  assert.match(APP, /case 'vault_unlocked': \{[\s\S]{0,1600}_adviseWeakVaultPassphrase\(\);/, 'shown when the vault opened');
  assert.match(APP, /case 'vault_error': _vaultWeakTyped='';/, 'never after a refused unlock');
});

// ─── FBL-3-8 (the behaviour test is src/e2e_devices.rs a_revocation_is_synced_to_disk_before_it_is_reported) ───
test('FBL-3-8: the remembered-browser registry syncs its directory after the rename, and a failed sync fails the save', () => {
  const save = REGISTRY.slice(REGISTRY.indexOf('async fn save('), REGISTRY.indexOf('pub async fn register_secret'));
  assert.match(save, /tokio::fs::rename\(&tmp, &path\)\.await\?;/);
  assert.match(save.slice(save.indexOf('tokio::fs::rename(')), /sync_dir\(&dir\)\.await\?;\s*Ok\(\(\)\)/,
    'the directory entry is not synced after the rename: a power loss can bring back the file with the revoked secret');
  assert.match(REGISTRY, /async fn sync_dir\(dir: &std::path::Path\)[\s\S]{0,200}File::open\(dir\)\.await\?\.sync_all\(\)\.await\?/);
});
