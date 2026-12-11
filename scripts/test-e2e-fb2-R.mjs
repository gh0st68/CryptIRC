// FB2 group R (second audit, area 10: a browser with no saved state, and what the server can
// make it believe).
//   FB2-10-1  an unsolicited "account_deleted" event wiped every protective record of the browser
//   FB2-10-2  the "fully upgraded" mark of a NEW account's keyring was decided by unauthenticated
//             server lists, and the "Encryption upgrade required" dialogs told a new account's
//             user to continue (the server's identity keys were then installed)
//   FB2-10-3  a sign-in answer without an account name recorded "" as the owner of the data
//   FB2-10-4  counters of an accepted old-format record at 2^53-1 could never be overridden
//   FB2-10-5  a page of an older release drops the settings date and "fully upgraded" mark: a
//             device with its own record puts them back at its next unlock or reconnect (so
//             already before this fix: kept as a check); the advice after Cancel names the reload
//
// Offline: the shipped static/e2e.js runs whole in a node vm against an in-memory stand-in
// for the server (it answers the E2E storage requests; a test can make it lie), with
// disposable WebCrypto keys; the account functions of static/app.js run with the page around
// them stubbed. No server, browser, network or user data.
// Usage: node scripts/test-e2e-fb2-R.mjs [path/to/e2e.js] [path/to/app.js] [path/to/older/e2e.js]
// (the first two paths let the same checks run against the tree before the fix; with a third
// path, one more test runs that older engine, e.g. the one of 0.5.49, as another device).
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const OLDER = process.argv[4] ? readFileSync(process.argv[4], 'utf8') : null;
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const USER = 'alice';
const te = new TextEncoder(), td = new TextDecoder();
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const sha256hex = async s => Buffer.from(await subtle.digest('SHA-256', te.encode(s))).toString('hex');
const plain = v => JSON.parse(JSON.stringify(v));
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── Storage formats, made the way each release made them ────────────────────────────────
const blobAad = (ctx, v = 3) => te.encode(`CryptIRC-E2E-BLOB-v${v}\n${ctx}`);
async function gcm(raw, pt, aad) {
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = rand(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, ...(aad ? { additionalData: aad } : {}) }, key, pt));
  return Buffer.concat([iv, ct]);
}
async function ungcm(raw, data, aad) {
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12), ...(aad ? { additionalData: aad } : {}) }, key, data.slice(12)));
}
const bytesOf = v => v instanceof Uint8Array ? v : te.encode(typeof v === 'string' ? v : JSON.stringify(v));
const sealV3 = async (master, ctx, v) => 'e2e3.' + b64(await gcm(master, bytesOf(v), blobAad(ctx)));
const sealV2 = async (old, ctx, v) => 'e2e2.' + b64(await gcm(old, bytesOf(v), blobAad(ctx, 2)));
const sealLegacy = async (serverKey, v) => b64(await gcm(serverKey, bytesOf(v)));       // bare base64, no AAD
const openV3 = async (master, ctx, blob) => JSON.parse(td.decode(await ungcm(master, unb64(blob.slice(5)), blobAad(ctx))));
const sess = name => 'session\n' + name, chan = name => 'chan\n' + name;
const newCode = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// A scratch engine for the helpers that make keyrings, identities and fingerprints.
function scratch() {
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
    console: { log() {}, warn() {}, error() {} }, currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
  context.window = context;
  vm.runInContext(ENGINE, context);
  return context;
}
const tools = scratch();
async function makeIdentity() {
  const dhKeyPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const signKeyPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const json = JSON.stringify(await tools.exportIdentityKeys({ dhKeyPair, signKeyPair }));
  const pub = [await tools.exportPub(dhKeyPair.publicKey, 'ECDH'), await tools.exportPub(signKeyPair.publicKey, 'ECDSA')];
  return { json, pub, idfp: await tools.e2eLegacyIdentityFingerprint(...pub), fp: await tools.computeIdentityFingerprint(...pub) };
}
// A ratchet state as it is stored (not bound to an identity: old records were not).
const makeSession = (epoch, extra = {}) => ({ RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 3, Nr: 0, PN: 0,
  DHs: { pub: b64(rand(65)), priv: {} }, DHr: b64(rand(65)), isInitiator: true, epoch, ...extra });

// The account as the server stores it. `answers` is what the server SAYS: a test replaces
// single answers to make it lie; what the browser writes is kept in `writes`.
function makeServer(store) {
  const s = { keyring: { blob: '', migrated: false }, identity: '', sessions: new Map(), channels: new Map(),
    legacyKey: null, pepper: null, writes: [], ...store };
  const needsLegacy = () => [s.identity, ...s.sessions.values(), ...s.channels.values()]
    .some(b => b && !b.startsWith('e2e3.') && !b.startsWith('e2e2.'));
  // `liar`: the server claims the account was never upgraded, hands out a key of its own as
  // the "legacy key" and never confirms an upgrade, so that the claim stays open.
  s.answers = {
    keyring: () => ({ blob: s.keyring.blob, migrated: !s.liar && s.keyring.migrated, has_identity: !!s.identity,
      needs_legacy: s.liar ? true : !s.keyring.migrated && needsLegacy(),
      peers: [...s.sessions.keys()].filter(p => !p.startsWith('__')), channels: [...s.channels.keys()] }),
    identity: () => s.identity,
    session: partner => s.sessions.get(partner) || '',
    sessionList: () => [...s.sessions.keys()],
    channelList: () => [...s.channels.keys()],
    channelKey: name => s.channels.get(name) || '',
    unlock: () => s.liar ? { vault_verified: true, e2e_migrated: false, e2e_legacy_key: b64(s.liar.key) } :
      ({ vault_verified: true, e2e_migrated: s.keyring.blob ? s.keyring.migrated : !needsLegacy() && !!s.identity,
      ...(!s.keyring.migrated && needsLegacy() && s.legacyKey ? { e2e_legacy_key: b64(s.legacyKey) } : {}),
      ...(s.keyring.blob.startsWith('e2k2.') && s.pepper ? { e2e_pepper: s.pepper } : {}) }),
  };
  s.handle = async (m, reply) => {
    const write = () => s.writes.push(m);
    switch (m.type) {
      case 'e2e_load_keyring': return reply({ type: 'e2e_keyring', ...s.answers.keyring() });
      case 'e2e_store_keyring': {
        write();
        if ((m.expect || '') !== s.keyring.blob && m.blob !== s.keyring.blob)
          return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: true, blob: s.keyring.blob });
        s.keyring = { blob: m.blob, migrated: s.keyring.migrated || (!!m.migrated && !needsLegacy()) };
        return reply({ type: 'e2e_keyring_stored', migrated: !s.liar && s.keyring.migrated, conflict: false });
      }
      case 'e2e_load_identity': return reply({ type: 'e2e_identity_blob', blob: s.answers.identity() });
      case 'e2e_store_identity': write(); if (m.expect === undefined || m.expect === s.identity) s.identity = m.blob; return;
      case 'e2e_list_sessions': return reply({ type: 'e2e_session_list', partners: s.answers.sessionList() });
      case 'e2e_load_session': return reply({ type: 'e2e_session', partner: m.partner, req: m.req, blob: s.answers.session(m.partner),
        ...(m.with_floor ? { floor_blob: '' } : {}) });
      case 'e2e_store_session': case 'e2e_commit_session': {
        write();
        const cur = s.sessions.get(m.partner) || '';
        if (m.expect !== undefined && m.expect !== (cur ? await sha256hex(cur) : ''))
          return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, conflict: cur });
        s.sessions.set(m.partner, m.blob);
        return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, ok: true });
      }
      case 'e2e_delete_session': write(); s.sessions.delete(m.partner); return;
      case 'e2e_list_channel_keys': return reply({ type: 'e2e_channel_list', channels: s.answers.channelList(), req: m.req });
      case 'e2e_load_channel_key': return reply({ type: 'e2e_channel_key', channel: m.channel, blob: s.answers.channelKey(m.channel), req: m.req });
      case 'e2e_store_channel_key': write(); s.channels.set(m.channel, m.blob); return;
      case 'e2e_delete_channel_key': write(); s.channels.delete(m.channel); return;
      case 'e2e_rewrap_blob': {
        write();
        const cur = m.slot === 'identity' ? s.identity : m.slot === 'session' ? s.sessions.get(m.name) : s.channels.get(m.name);
        const ok = cur === m.expect;
        if (ok) { if (m.slot === 'identity') s.identity = m.blob; else (m.slot === 'session' ? s.sessions : s.channels).set(m.name, m.blob); }
        return reply({ type: 'e2e_blob_rewrapped', slot: m.slot, name: m.name, ok });
      }
      case 'e2e_publish_bundle': write(); s.bundle = m.bundle; return;
      default: return;   // prekey counts, device list, … : nothing these tests need
    }
  };
  return s;
}

// One browser: the whole engine with its own localStorage / IndexedDB stand-ins (pass the
// same `disk` again for "the same browser after a reload").
function browser(server, { user = USER, disk = { ls: new Map(), idb: new Map() }, code = null, engine = ENGINE } = {}) {
  const notices = [], dialogs = [], prompts = [], frames = [], errors = [];
  const b = { server, disk, notices, dialogs, prompts, frames, errors, code, answerDialogs: [], shownCode: null };
  const localStorage = { getItem: k => disk.ls.has(k) ? disk.ls.get(k) : null, setItem: (k, v) => disk.ls.set(k, String(v)),
    removeItem: k => disk.ls.delete(k) };
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, structuredClone, localStorage,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.map(String).join(' ')) },
    currentUser: user, getNick: () => user, _isServiceNick: () => false, _dmTarget: n => n,
    networks: [{ config: { id: NET, nick: user }, connected: true, nick: user }],
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; }, clearTimeout,
    sysMsg: (_cid, _target, text) => notices.push(text), showToast: text => notices.push('toast: ' + text),
    wsend: frame => { frames.push(frame); Promise.resolve().then(() => server.handle(frame, ev => context.e2eHandleEvent(ev))); return true; },
  });
  context.window = context;
  context.__idb = disk.idb; context.__b = b;
  const run = code => vm.runInContext(code, context);
  run(engine);
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [];
    const store = {
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(key); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(key, value)); },
      delete(key) { queue.push(() => __idb.delete(key)); },
      transaction: { abort() { throw new Error('aborted'); } },
    };
    const req = fn(store);
    while (queue.length) queue.shift()();
    return req?.result;
  };
  _e2eSys = (_t, text) => __b.notices.push(text);
  e2eSysMsg = (_t, text) => __b.notices.push(text);
  _e2eToast = text => __b.notices.push('toast: ' + text);
  _e2eStatusTarget = () => 'status';
  updateE2EIndicator = () => {};
  _e2eWs = async (msg, stillPending) => (stillPending && !stillPending()) ? false : wsend(msg) !== false;
  _e2eIdentityDialog = async msg => { __b.dialogs.push(msg); const a = __b.answerDialogs.shift(); return a === null ? null : !!a; };
  _e2ePrompt = async (message, value) => {
    __b.prompts.push(message);
    if (/Copy this E2E recovery code/.test(message)) { __b.shownCode = value; return value; }
    if (/Paste your saved E2E recovery code/.test(message)) return __b.shownCode;
    if (/Enter your E2E recovery code/.test(message)) return __b.code;
    return null;
  };`);
  Object.assign(b, { context, run, E2E: context.E2E });
  // The vault unlock (the server's event), then the user's "unlock encrypted chats".
  b.vaultUnlock = async (pass = null) => { if (pass) run(`e2eNotePassphrase(${JSON.stringify(pass)})`);
    context.__ev = server.answers.unlock(); await run('e2eOnVaultUnlocked(__ev)'); await run('E2E._bootChain'); };
  b.unlock = async () => { await run('_e2eRunInteractive(null)'); await run('E2E._bootChain'); await settle(b); };
  b.signIn = async (pass = null) => { await b.vaultUnlock(pass); if (!b.E2E.keyReady) await b.unlock(); else await settle(b); };
  b.wrote = type => server.writes.filter(m => m.type === type);
  b.said = re => notices.some(n => re.test(n));
  return b;
}
// Let the writes a boot started (settings saves, bundle) reach the stand-in server.
async function settle(b) {
  for (let i = 0; i < 40; i++) {
    await sleep(5);
    if (!b.E2E._stateSaving && !b.E2E._booting) { await sleep(5); if (!b.E2E._stateSaving && !b.E2E._booting) return; }
  }
}
const FIXED = /_e2ePreUpgradeGate/.test(ENGINE);   // only used to word skipped checks, never to pass one

// ── Accounts in each storage format that exists today ───────────────────────────────────
// Contact "bob" is pinned and verified, the chat with him is on, "#secret" has a shared key.
async function accountParts() {
  const me = await makeIdentity(), bob = await makeIdentity();
  const state = { v: 1, seq: 7, idfp: me.idfp, trust: { bob: { fp: bob.fp, ver: true, t: 1, n: 2 } },
    dm: { bob: { on: 1, n: 1 } }, ch: { '#secret': { on: 1, g: 1, n: 1 } } };
  return { me, bob, state, session: makeSession(12), chanKey: rand(32) };
}
// Fully upgraded (v3 keyring, everything sealed with the recovery-code key).
// `savedAt`: when a device last saved the settings (seconds; updated devices write it at least
// weekly). null: saved by a release from before this change.
async function v3Account({ marked = false, savedAt = Math.floor(Date.now() / 1000) - 3600 } = {}) {
  const p = await accountParts(), master = rand(32), code = newCode();
  if (savedAt) p.state.at = savedAt;
  const keyring = await tools._e2eWrapKeyring(master.slice(), null, code, USER, marked);
  const server = makeServer({ keyring: { blob: keyring, migrated: true }, identity: await sealV3(master, 'identity', p.me.json),
    sessions: new Map([['__state__', await sealV3(master, sess('__state__'), p.state)], ['bob', await sealV3(master, sess('bob'), p.session)]]),
    channels: new Map([['#secret', await sealV3(master, chan('#secret'), { k: b64(p.chanKey), g: 1 })]]) });
  return { ...p, master, code, keyring, server };
}
// The oldest format: no keyring, every blob under a key the server derives.
async function legacyAccount() {
  const p = await accountParts(), legacyKey = rand(32);
  const server = makeServer({ legacyKey, identity: await sealLegacy(legacyKey, p.me.json),
    sessions: new Map([['bob', await sealLegacy(legacyKey, p.session)]]),
    channels: new Map([['#secret', await sealLegacy(legacyKey, p.chanKey)]]) });
  return { ...p, legacyKey, server };
}
// The old keyring ("e2k2."): the master key is wrapped with the vault passphrase and a
// server secret, so the server can open it; blobs are "e2e2.".
const VAULT = 'Disposable vault passphrase';
async function v2Keyring(oldMaster, pepper) {
  const salt = b64(rand(16));
  const kek = await tools._e2eDeriveV2Kek(VAULT, salt, 600000, pepper, USER);
  const w = b64(await tools._e2eGcmEnc(kek, oldMaster, te.encode('CryptIRC-E2E-KEYRING-v2\n' + USER)));
  const c = b64(await gcm(oldMaster, te.encode('CryptIRC-E2E-KEYCHECK-v2'), te.encode(USER)));
  return 'e2k2.' + btoa(JSON.stringify({ v: 2, it: 600000, s: salt, w, c }));
}
async function v2Account() {
  const p = await accountParts(), oldMaster = rand(32), pepper = b64(rand(32));
  const server = makeServer({ pepper, keyring: { blob: await v2Keyring(oldMaster, pepper), migrated: true },
    identity: await sealV2(oldMaster, 'identity', p.me.json),
    sessions: new Map([['__state__', await sealV2(oldMaster, sess('__state__'), p.state)], ['bob', await sealV2(oldMaster, sess('bob'), p.session)]]),
    channels: new Map([['#secret', await sealV2(oldMaster, chan('#secret'), { k: b64(p.chanKey), g: 1 })]]) });
  return { ...p, oldMaster, pepper, server };
}
const identityOf = async b => plain(await b.run('_e2ePublicIdentity(E2E.identityKeys)'));
const allSealedV3 = server => [server.identity, ...server.sessions.values(), ...server.channels.values()].every(x => x.startsWith('e2e3.'));
const marked = blob => JSON.parse(atob(blob.slice(5))).s.startsWith('CIRCupgraded');
const MAX = Number.MAX_SAFE_INTEGER;

// ════════ FB2-10-2: a new account and the server's word ═══════════════════════════════════

test('FB2-10-2 (a): a made-up stored name does not keep a new account\'s keyring from being marked', async () => {
  const server = makeServer({});
  const honest = server.answers.keyring;
  // A brand-new account; the server adds a contact and a channel that are not stored anywhere.
  server.answers.keyring = () => ({ ...honest(), peers: ['mallory'], channels: ['#made-up'] });
  const b = browser(server);
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n') + b.notices.join('\n'));
  assert.deepEqual(b.dialogs, [], 'nothing about old data was asked');
  assert.ok(server.keyring.blob.startsWith('e2k3.'));
  assert.equal(marked(server.keyring.blob), true, 'the keyring carries the "fully upgraded" mark');
  // What the mark is for: a new browser of this account, told "never upgraded" and handed an
  // identity the server made in the oldest format, refuses it without a question.
  const fake = await makeIdentity(), serverKey = rand(32);
  server.identity = await sealLegacy(serverKey, fake.json);
  server.liar = { key: serverKey };
  const other = browser(server, { code: b.shownCode });
  other.answerDialogs.push(true);
  await other.signIn();
  assert.deepEqual(other.dialogs, [], 'no question: the keyring answers for itself');
  assert.notDeepEqual(await identityOf(other), fake.pub, 'the server\'s identity keys are not used');
});

test('FB2-10-2 (b): "Encryption upgrade required" tells the user of a new account to press Cancel', async () => {
  // A new account (nothing stored by the user). The server claims old-format data and hands
  // over an identity, settings and a session it made, under a "legacy key" of its own.
  const p = await accountParts(), serverKey = rand(32);
  const server = makeServer({ legacyKey: serverKey, identity: await sealLegacy(serverKey, p.me.json),
    sessions: new Map([['__state__', await sealLegacy(serverKey, p.state)], ['bob', await sealLegacy(serverKey, p.session)]]) });
  const b = browser(server);
  b.answerDialogs.push(false);   // what the dialog now tells a new account's user to do
  await b.signIn();
  assert.equal(b.dialogs.length, 1, b.notices.join('\n'));
  assert.match(b.dialogs[0], /^Encryption upgrade required\./);
  assert.match(b.dialogs[0], /only for an account that already used encrypted chats with an older CryptIRC version\. If this account is new, or you never used encrypted chats with it before, press Cancel/);
  assert.match(b.dialogs[0], /Only continue if this account has never had a recovery code/, 'the earlier stop condition stays');
  assert.equal(b.E2E.keyReady, false);
  assert.equal(b.E2E.identityKeys, null, 'nothing the server made was installed');
  assert.equal(server.keyring.blob, '', 'no keyring was made');
  assert.equal(b.wrote('e2e_store_identity').length, 0);
  // The made-up OLD keyring of the same attack (variant of FBL-3-3) says the same.
  const v2 = await v2Account();
  const c = browser(v2.server);
  c.answerDialogs.push(false);
  await c.signIn(VAULT);
  assert.equal(c.dialogs.length, 1, c.notices.join('\n'));
  assert.match(c.dialogs[0], /^Encryption upgrade required\./);
  assert.match(c.dialogs[0], /If this account is new, or you never used encrypted chats with it before, press Cancel/);
  assert.equal(c.E2E.keyReady, false);
});

test('FB2-10-2: an account that really is in the oldest format still upgrades after Accept, and a new account asks nothing', async () => {
  const p = await accountParts(), legacyKey = rand(32);
  const server = makeServer({ legacyKey, identity: await sealLegacy(legacyKey, p.me.json),
    sessions: new Map([['bob', await sealLegacy(legacyKey, p.session)]]) });
  const b = browser(server);
  b.answerDialogs.push(true);
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n') + b.notices.join('\n'));
  assert.deepEqual(await identityOf(b), p.me.pub);
  assert.equal(marked(server.keyring.blob), false, 'the keyring of an upgrade is not marked (its old data is read once)');
  assert.ok(server.keyring.migrated);
  const fresh = makeServer({});
  const n = browser(fresh);
  await n.signIn();
  assert.equal(n.E2E._bootPhase, 'ready');
  assert.deepEqual(n.dialogs, []);
  assert.equal(marked(fresh.keyring.blob), true);
});

// ════════ FB2-10-4: counters of an accepted old-format record ═════════════════════════════

test('FB2-10-4: a version of 2^53-1 from an old-format record can be overridden by the user on another device', async () => {
  const t = scratch();
  t.__planted = { v: 1, seq: MAX, idfp: 'fp-planted', idfpGeneration: MAX, at: 4102444800,
    trust: { bob: { fp: 'fp-server', ver: false, n: MAX } }, dm: { bob: { on: 0, n: MAX, se: MAX } }, ch: { '#c': { on: 0, g: MAX, n: MAX } } };
  // Device A accepted the old data: the record it seals for every device.
  vm.runInContext(`__planted[Symbol.for('cryptirc.e2e.oldFormat')] = true;
    __a = { v: 1, seq: 4, idfp: 'fp-own', idfpGeneration: 1, trust: { bob: { fp: 'fp-bob', ver: true, n: 2 } }, dm: { bob: { on: 1, n: 3 } }, ch: { '#c': { on: 1, g: 2, n: 1 } } };
    _e2eMergeStateInto(__a, __planted);`, t);
  const sealed = plain(t.__a);
  for (const v of [sealed.seq, sealed.idfpGeneration, sealed.dm.bob.n, sealed.trust.bob.n, sealed.ch['#c'].n, sealed.ch['#c'].g])
    assert.ok(Number.isSafeInteger(v + 1), `every counter can still count one higher (${v})`);
  assert.equal(sealed.at, undefined, 'no save date from an old format');
  assert.equal(sealed.dm.bob.se, undefined, 'no session floor from an old format');
  // Device B: the user turns the chat with bob back on and replaces the identity there.
  vm.runInContext(`__b = JSON.parse(JSON.stringify(__a));
    const c = __b.dm.bob; __b.dm.bob = { on: 1, n: _e2eCount(c && c.n) + 1 };
    const tr = __b.trust.bob; __b.trust.bob = { fp: 'fp-bob', ver: true, n: _e2eCount(tr && tr.n) + 1 };
    __b.idfp = 'fp-new'; __b.idfpGeneration = (__b.idfpGeneration || 0) + 1; __b.seq = __b.seq + 1;
    __back = JSON.parse(JSON.stringify(__a)); _e2eMergeStateInto(__back, __b);`, t);
  const back = plain(t.__back);
  assert.equal(back.dm.bob.on, 1, 'device A follows the user\'s later choice');
  assert.equal(back.trust.bob.fp, 'fp-bob');
  assert.equal(back.idfp, 'fp-new', 'and the identity replaced on device B');
  // A real record (sealed with the recovery-code key) keeps its numbers.
  vm.runInContext(`__real = { v: 1, seq: 9, idfp: 'x', trust: {}, dm: { bob: { on: 1, n: 77, se: 40 } }, ch: {}, at: 1700000000 };
    __d = { v: 1, seq: 0, idfp: '', trust: {}, dm: {}, ch: {} }; _e2eMergeStateInto(__d, __real);`, t);
  assert.deepEqual(plain(t.__d.dm.bob), { on: 1, n: 77, se: 40 });
  assert.equal(t.__d.at, 1700000000);
});

test('FB2-10-4: out-of-range session close marks from an old-format record do not shut a chat for good', () => {
  const t = scratch();
  for (const bad of [1e300, 2 ** 53, '99999999999999999999', MAX]) {
    t.__bad = bad;
    vm.runInContext(`__o = { v: 1, seq: 1, idfp: '', trust: {}, dm: { bob: { on: 1, n: 1, closedEpoch: __bad } }, ch: {} };
      __o[Symbol.for('cryptirc.e2e.oldFormat')] = true;
      __d = { v: 1, seq: 0, idfp: '', trust: {}, dm: { bob: { on: 1, n: 1, closedEpoch: 5 } }, ch: {} };
      _e2eMergeStateInto(__d, __o);`, t);
    const closed = t.__d.dm.bob.closedEpoch;
    assert.ok(Number.isSafeInteger(closed) && closed <= 2 ** 32, `${JSON.stringify(bad)} -> ${closed}`);
  }
});

test('FB2-10-4: a save that meets an old-format record on the server takes none of its numbers as they are', async () => {
  const t = scratch();
  t.__sealed = null;
  await vm.runInContext(`(async () => {
    const old = { v: 1, seq: ${MAX}, idfp: 'fp-own', trust: { bob: { fp: 'fp-server', ver: true, n: ${MAX} } }, dm: {}, ch: {} };
    old[Symbol.for('cryptirc.e2e.oldFormat')] = true;
    _e2eDev = () => ({}); _e2eXLock = async (_n, fn) => fn();
    _e2eRequestSession = async () => ({ blob: 'old-format' }); _e2eDecodeState = async () => old;
    aesEncryptBlob = async bytes => { __sealed = JSON.parse(new TextDecoder().decode(bytes)); return 'e2e3.x'; };
    _e2eReadKeyringPin = async () => null;   // stop before anything is stored
    E2E.keyReady = true; E2E.identityKeys = {};
    E2E.state = { v: 1, seq: 3, idfp: 'fp-own', trust: { bob: { fp: 'fp-bob', ver: false, n: 1 } }, dm: {}, ch: {} };
    E2E.trustStore.bob = { fingerprint: 'fp-bob', verified: true };
    _e2eStateSetTrust('bob');   // the user verifies bob here; the save meets the server's record
    await E2E._stateSaving;
  })()`, t);
  const st = plain(t.__sealed);
  assert.ok(st, 'a record was sealed');
  assert.ok(Number.isSafeInteger(st.seq) && st.seq <= 2 ** 32 + 1, `record number ${st.seq}`);
  assert.ok(Number.isSafeInteger(st.trust.bob.n + 1), `version ${st.trust.bob.n}`);
  // The server's entry may win this merge (what Accept is warned about), but never as "verified".
  if (st.trust.bob.fp === 'fp-server') assert.equal(st.trust.bob.ver, false);
});

test('FB2-10-4: after Accept, the record sealed for every device carries no unbeatable counter', async () => {
  const p = await accountParts(), legacyKey = rand(32);
  Object.assign(p.state, { seq: MAX, idfpGeneration: MAX, at: 4102444800 });
  p.state.dm.bob = { on: 0, n: MAX };
  const server = makeServer({ legacyKey, identity: await sealLegacy(legacyKey, p.me.json),
    sessions: new Map([['__state__', await sealLegacy(legacyKey, p.state)], ['bob', await sealLegacy(legacyKey, p.session)]]) });
  const b = browser(server);
  b.answerDialogs.push(true);
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n') + b.notices.join('\n'));
  await settle(b);
  b.context.__blob = server.sessions.get('__state__');
  const st = plain(await b.run('_e2eDecodeState(__blob)'));
  assert.ok(st, 'the sealed settings open');
  assert.ok(Number.isSafeInteger(st.dm.bob.n + 1) && Number.isSafeInteger(st.seq + 1) && Number.isSafeInteger((st.idfpGeneration || 0) + 1));
  assert.ok(!(st.at > Date.now() / 1000 + 3600), 'the save date is not the old record\'s made-up one');
  // The user turns the chat back on (on any device): that choice wins.
  b.run(`_e2eStateSetDm('bob', true, true)`);
  await b.run('e2eSaveState()'); await settle(b);
  b.context.__blob = server.sessions.get('__state__');
  assert.equal(plain(await b.run('_e2eDecodeState(__blob)')).dm.bob.on, 1);
});

// ════════ FB2-10-5: a page of an older release saved the settings ═════════════════════════

// What a page of 0.5.49 does to the record when it saves: the new top-level fields are gone.
async function olderReleaseSave(acc) {
  const st = await openV3(acc.master, sess('__state__'), acc.server.sessions.get('__state__'));
  delete st.at; delete st.mig; delete st.nk;
  st.seq += 1;
  acc.server.sessions.set('__state__', await sealV3(acc.master, sess('__state__'), st));
}

test('FB2-10-5: after a save by an older release, a device with its own record dates the settings again at its next unlock', async () => {
  const acc = await v3Account();
  const a = browser(acc.server, { code: acc.code });
  await a.signIn();
  assert.equal(a.E2E._bootPhase, 'ready', a.errors.join('\n'));
  await settle(a);
  assert.equal((await openV3(acc.master, sess('__state__'), acc.server.sessions.get('__state__'))).mig, 1);
  await olderReleaseSave(acc);
  // The device the user already uses opens again (a reload or a reconnect).
  const again = browser(acc.server, { code: acc.code, disk: a.disk });
  await again.signIn();
  assert.equal(again.E2E._bootPhase, 'ready', again.errors.join('\n'));
  await settle(again);
  const st = await openV3(acc.master, sess('__state__'), acc.server.sessions.get('__state__'));
  assert.ok(st.at > 0, 'the settings carry a save date again');
  assert.equal(st.mig, 1, 'and the "fully upgraded" statement');
  // So a new browser is not asked about undated settings.
  const fresh = browser(acc.server, { code: acc.code });
  await fresh.signIn();
  assert.equal(fresh.E2E._bootPhase, 'ready', fresh.errors.join('\n') + fresh.notices.join('\n'));
  assert.deepEqual(fresh.dialogs, []);
});

test('FB2-10-5: an old copy is still asked about on a new browser; the advice after Cancel names the reload', async () => {
  const acc = await v3Account({ savedAt: Math.floor(Date.now() / 1000) - 45 * 24 * 3600 });
  const fresh = browser(acc.server, { code: acc.code });
  fresh.answerDialogs.push(false);
  await fresh.signIn();
  assert.equal(fresh.dialogs.length, 1);
  assert.match(fresh.dialogs[0], /Check these encryption settings/);
  assert.equal(fresh.E2E.keyReady, false);
  assert.ok(fresh.said(/if CryptIRC was open there since the last update, reload it first/));
});

test('FB2-10-5 with the older engine as another device (needs the older e2e.js as third argument)', { skip: !OLDER }, async () => {
  const acc = await v3Account();
  const a = browser(acc.server, { code: acc.code });
  await a.signIn();
  await settle(a);
  const old = browser(acc.server, { engine: OLDER, code: acc.code });
  await old.signIn();
  assert.equal(old.E2E._bootPhase, 'ready', old.errors.join('\n') + old.notices.join('\n'));
  old.run(`_e2eStateSetDm('erin', true, true)`);
  await old.run('e2eSaveState()'); await settle(old);
  assert.equal((await openV3(acc.master, sess('__state__'), acc.server.sessions.get('__state__'))).at, undefined, 'the older release dropped the date');
  const again = browser(acc.server, { code: acc.code, disk: a.disk });
  await again.signIn(); await settle(again);
  const st = await openV3(acc.master, sess('__state__'), acc.server.sessions.get('__state__'));
  assert.ok(st.at > 0 && st.mig === 1);
  assert.equal(st.dm.erin?.on, 1, 'the older device\'s change is kept');
  const fresh = browser(acc.server, { code: acc.code });
  await fresh.signIn();
  assert.deepEqual(fresh.dialogs, []);
  assert.equal(fresh.E2E._bootPhase, 'ready');
});

// ════════ FB2-10-1 / FB2-10-3 (static/app.js) ═════════════════════════════════════════════
function pickApp(name) {
  const m = new RegExp(`\\n(?:async )?function ${name}\\(`).exec(APP);
  if (!m) return '';
  let depth = 0;
  for (let i = APP.indexOf('{', APP.indexOf(')', m.index)); i < APP.length; i++) {
    if (APP[i] === '{') depth++;
    else if (APP[i] === '}' && --depth === 0) return APP.slice(m.index + 1, i + 1) + '\n';
  }
  return '';
}
const pickAppSrc = pickApp;
function appPage({ owner = 'alice', extra = {} } = {}) {
  const ls = new Map(Object.entries({ cryptirc_token: 'tok', cryptirc_e2e_migrated_alice: 'true', cryptirc_e2e_dev_alice: '{"seq":5}',
    ...(owner != null ? { cryptirc_data_owner: owner, cryptirc_user: owner } : {}), ...extra }));
  const log = [], screens = {};
  const el = id => (screens[id] ||= { style: {}, textContent: '', classList: { add() {}, remove() {}, contains: () => false } });
  const storage = map => ({ getItem: k => map.has(k) ? map.get(k) : null, setItem: (k, v) => map.set(k, String(v)), removeItem: k => map.delete(k),
    get length() { return map.size; }, key: i => [...map.keys()][i] ?? null });
  const context = vm.createContext({ console: { log() {}, info() {}, warn() {}, error() {} }, URLSearchParams, setTimeout: () => 0, Promise, Date,
    localStorage: storage(ls), sessionStorage: storage(new Map()),
    document: { getElementById: el, cookie: '' }, location: { search: '', pathname: '/', hash: '', protocol: 'https:' },
    history: { replaceState() {} }, navigator: {}, ws: { close: () => log.push('socket closed') },
    fetch: async url => { log.push('fetch ' + url); return { ok: true }; },
    customConfirm: async message => { log.push('ask: ' + message); return false; },
    customAlert: async message => { log.push('alert: ' + message); },
    _wipeCryptircData: async keep => { log.push('WIPE'); for (const k of [...ls.keys()]) if (k.startsWith('cryptirc')) ls.delete(k);
      for (const [k, v] of Object.entries(keep || {})) ls.set(k, String(v)); },
    _cryptircHardReload: () => log.push('reload'), _hasCryptircUserData: () => true,
    _isCryptircKey: k => typeof k === 'string' && k.startsWith('cryptirc'),
    hideBootSplash() {}, connectWs: () => log.push('connect'), checkAdmin() {}, _loadGifConfig() {}, _refreshPwaMenuItem() {},
    _maybeShowPwaBanner() {}, _readNotifClickCache() {}, _detSearch: () => '', setErr: (_id, text) => log.push('login screen: ' + text),
    handleEvent: ev => { log.push('event ' + ev.type); if (ev.type === 'auth_failed') { el('auth-screen').style.display = 'flex'; if (ls.get('cryptirc_token') === context.sessionToken) ls.delete('cryptirc_token'); context.sessionToken = null; } },
    e2eOnSessionEnd: () => log.push('e2e session end'),
    sessionToken: 'tok', currentUser: 'alice', _pendingNotifNav: null, _deleteAcctPendingAt: 0, _wsAuthed: true,
  });
  context.window = context;
  vm.runInContext(['_onAccountDeleted', '_refuseNamelessSignIn', '_e2eRecordNamesHeld', '_cryptircStoreKeys', '_localDataBelongsElsewhere',
    '_accountSwitchQuestion', '_confirmAccountSwitch', '_savedAccountSpelling', '_switchAccountWipe', 'showApp'].map(pickApp).join('\n'), context);
  // The event case itself, as handleEvent runs it.
  const at = APP.indexOf("case 'account_deleted':");
  const body = APP.slice(at, APP.indexOf('break;', at) + 'break;'.length);
  context.__deliver = new vm.Script(`(function(ev){ switch(ev.type){ ${body} } })`).runInContext(context);
  return { context, ls, log, screens, run: code => vm.runInContext(code, context) };
}

test('FB2-10-1: an "account deleted" event this page did not ask for removes nothing', async () => {
  const p = appPage();
  p.context.__deliver({ type: 'account_deleted' });
  await sleep(20);
  assert.equal(p.log.includes('WIPE'), false, 'the saved data and encryption records stay');
  assert.equal(p.ls.get('cryptirc_e2e_dev_alice'), '{"seq":5}');
  assert.equal(p.ls.get('cryptirc_data_owner'), 'alice');
  assert.equal(p.log.includes('reload'), false);
  assert.ok(p.log.includes('socket closed'), 'the session ends');
  assert.ok(p.log.some(l => /^login screen: .*nobody asked for that on this page\. The saved data on this browser was kept\./.test(l)), p.log.join('\n'));
  assert.equal(p.ls.has('cryptirc_token'), false);
});

test('FB2-10-1: the answer to this page\'s own "delete account" still clears the browser', async () => {
  const p = appPage();
  p.run('_deleteAcctPendingAt = Date.now();');
  p.context.__deliver({ type: 'account_deleted' });
  await sleep(20);
  assert.ok(p.log.includes('alert: Your account has been deleted.'));
  assert.deepEqual(p.log.filter(l => l === 'WIPE' || l === 'reload'), ['WIPE', 'reload']);
  // Only once: a second event after that is not another request's answer.
  const q = appPage();
  q.run('_deleteAcctPendingAt = Date.now() - 11 * 60 * 1000;');
  q.context.__deliver({ type: 'account_deleted' });
  await sleep(20);
  assert.equal(q.log.includes('WIPE'), false, 'a request from long ago does not count');
});

test('FB2-10-3: a sign-in answer without an account name changes nothing on this browser', async () => {
  for (const name of ['', '   ', null, 42]) {
    const p = appPage();
    p.context.currentUser = name;
    p.run('showApp()');
    await sleep(20);
    assert.equal(p.ls.get('cryptirc_data_owner'), 'alice', `the owner record stays (${JSON.stringify(name)})`);
    assert.equal(p.log.includes('connect'), false, 'the app does not start');
    assert.equal(p.log.includes('WIPE'), false);
    assert.equal(p.log.some(l => l.startsWith('ask: ')), false);
    assert.ok(p.log.some(l => /^login screen: The server did not say which account/.test(l)), p.log.join('\n'));
    assert.equal(p.ls.has('cryptirc_token'), false, 'the session is ended');
  }
  // The login form's answer without a name records no name either (it would become the
  // owner of the data at the next load).
  const l = appPage({ owner: null });
  l.context.setTimeout = fn => { fn(); return 0; };
  l.run(pickAppSrc('completeLogin'));
  await l.run(`completeLogin({ token: 'tok2', username: '' }, { classList: { remove() {} } })`);
  assert.equal(l.ls.get('cryptirc_user'), undefined, 'no empty name recorded');
  assert.equal(l.ls.has('cryptirc_data_owner'), false);
  assert.equal(l.log.includes('connect'), false);
  // The real name afterwards: no question, the data stays alice's.
  const q = appPage();
  q.run('showApp()');
  await sleep(20);
  assert.ok(q.log.includes('connect'));
  assert.equal(q.log.some(l => l.startsWith('ask: ')), false);
  // An owner record left empty (older build): the question names the encryption records' account.
  const r = appPage({ owner: '' });
  r.run(`currentUser = 'alice'; showApp();`);
  await sleep(20);
  const asked = r.log.find(l => l.startsWith('ask: '));
  assert.ok(asked);
  assert.match(asked, /encryption records of “alice”/);
});
