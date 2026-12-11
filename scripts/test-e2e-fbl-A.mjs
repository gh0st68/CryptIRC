// FBL group A: "a browser with no saved state trusts the server".
//   FBL-3-1 / 4-1 / 10-1 / 10-3  server says "not upgraded" and hands over its own legacy key:
//                                 server-made sessions, channel keys and settings are loaded
//                                 and re-sealed under the real key
//   FBL-10-2  server-made identity in the legacy format        FBL-10-6  legacy prekey blobs
//   FBL-10-4  replayed mid-upgrade keyring re-opens "e2e2."    FBL-3-3   forged old keyring
//   FBL-3-2 / 4-2  empty or missing settings, hidden channel   FBL-10-7  no advice to rotate
//   FBL-11-3  session floor only on the device                 FBL-3-6   counters read with |0
//   FBL-10-5  a server answer naming another account wipes this browser
// plus: every storage format that exists today still upgrades with an honest server.
//
// Offline: the shipped static/e2e.js runs whole in a node vm against an in-memory stand-in
// for the server (it answers the E2E storage requests; a test can make it lie), with
// disposable WebCrypto keys. No server, browser, network or user data.
// Usage: node scripts/test-e2e-fbl-A.mjs [path/to/e2e.js] [path/to/app.js] [path/to/older/e2e.js]
// (the first two paths let the same checks run against the tree before the fix to show what
// they catch; with a third path, the last test runs that older engine, e.g. the one of
// 0.5.49, and the current one as two devices of one account).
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

// ════════ Nothing that works today breaks: every stored format, honest server ═══════════

test('honest server: a new account sets up, and its keyring and settings say "fully upgraded"', async () => {
  const server = makeServer({});
  const b = browser(server);
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n'));
  assert.equal(b.E2E.identityReady, true);
  assert.deepEqual(b.dialogs, [], 'a first setup asks nothing beyond the recovery code');
  assert.ok(b.prompts.some(p => /Copy this E2E recovery code/.test(p)));
  assert.ok(server.keyring.blob.startsWith('e2k3.') && server.keyring.migrated);
  assert.equal(JSON.parse(atob(server.keyring.blob.slice(5))).s.startsWith('CIRCupgraded'), true, 'the new keyring carries the mark');
  await settle(b);
  const state = plain(await b.run(`_e2eDecodeState(${JSON.stringify(server.sessions.get('__state__'))})`));
  assert.equal(state.mig, 1, 'the sealed settings say so too');
  assert.ok(Number.isSafeInteger(state.at) && state.at > 0);
  // The same account on a second, new browser: recovery code only.
  const second = browser(server, { code: b.shownCode });
  await second.signIn();
  assert.equal(second.E2E._bootPhase, 'ready', second.errors.join('\n'));
  assert.deepEqual(second.dialogs, []);
  assert.deepEqual(await identityOf(second), await identityOf(b));
  assert.ok(second.said(/New browser: your encryption settings came from the server/), 'and it says what it loaded');
});

test('honest server: an upgraded account opens on a new browser with its pins, session and channel key', async () => {
  const a = await v3Account();
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n'));
  assert.deepEqual(b.dialogs, [], 'no question for an upgraded account');
  assert.deepEqual(await identityOf(b), a.me.pub);
  assert.deepEqual(plain(b.E2E.trustStore.bob), { fingerprint: a.bob.fp, verified: true, keyChanged: false, pendingFingerprint: null });
  assert.equal(b.E2E.dmSessions.bob?.RK, a.session.RK);
  await sleep(30);
  assert.ok(b.E2E.channelKeys['#secret'], 'the shared key loaded');
  assert.equal(b.disk.ls.get('cryptirc_e2e_migrated_' + USER), 'true');
  // An account from before this release gets the "fully upgraded" statement written once.
  const state = await openV3(a.master, sess('__state__'), a.server.sessions.get('__state__'));
  assert.equal(state.mig, 1);
  assert.equal(state.trust.bob.ver, true);
});

test('honest server: the oldest format upgrades (one question), keeps identity, session and channel key, and advises new identity keys', async () => {
  const a = await legacyAccount();
  const b = browser(a.server);
  b.answerDialogs.push(true);
  await b.signIn();
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n') + b.notices.join('\n'));
  assert.equal(b.dialogs.length, 1, 'the upgrade is asked for once');
  assert.match(b.dialogs[0], /Encryption upgrade required/);
  assert.match(b.dialogs[0], /Only continue if this account has never had a recovery code/);
  assert.match(b.dialogs[0], /reset-identity/);
  assert.deepEqual(await identityOf(b), a.me.pub, 'same identity keys');
  await sleep(30);
  assert.ok(a.server.keyring.blob.startsWith('e2k3.') && a.server.keyring.migrated, 'marked upgraded on the server');
  assert.ok(allSealedV3(a.server), 'every blob is sealed with the recovery-code key');
  assert.ok(a.server.sessions.has('__legacy__bob'), 'the old ratchet is kept for a contact who continues it');
  assert.ok(b.E2E.channelKeys['#secret']);
  assert.deepEqual(new Uint8Array(await subtle.exportKey('raw', b.E2E.channelKeys['#secret'])), a.chanKey);
  // FBL-10-7
  assert.ok(b.said(/stored in an old format that the server could read\. Create new identity keys now with \/encrypt reset-identity/),
    'the advice to replace the identity keys is shown for the oldest format too');
  // The same browser after a reload, and a new browser, open with the code and no question.
  for (const disk of [b.disk, undefined]) {
    const again = browser(a.server, { code: b.shownCode, ...(disk ? { disk } : {}) });
    await again.signIn();
    assert.equal(again.E2E._bootPhase, 'ready', again.errors.join('\n'));
    assert.deepEqual(again.dialogs, []);
    assert.deepEqual(await identityOf(again), a.me.pub);
  }
});

test('honest server: an old keyring upgrades to a final, marked keyring; a browser with no copy of its own takes no "verified" from the old record', async () => {
  const a = await v2Account();
  const b = browser(a.server);
  b.answerDialogs.push(true);
  await b.signIn(VAULT);
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n') + b.notices.join('\n'));
  assert.equal(b.dialogs.length, 1);
  assert.match(b.dialogs[0], /Encryption upgrade required\.\n\nThis account still uses an old encryption keyring/);
  const kr = JSON.parse(atob(a.server.keyring.blob.slice(5)));
  assert.ok(a.server.keyring.blob.startsWith('e2k3.') && Buffer.from(kr.w, 'base64').length === 60 && a.server.keyring.migrated, 'final keyring');
  assert.equal(kr.s.startsWith('CIRCupgraded'), true, 'and it carries the mark');
  assert.ok(allSealedV3(a.server));
  assert.deepEqual(await identityOf(b), a.me.pub);
  assert.equal(b.E2E.dmSessions.bob?.RK, a.session.RK);
  assert.equal(b.E2E.trustStore.bob.fingerprint, a.bob.fp, 'the pin is kept');
  assert.equal(b.E2E.trustStore.bob.verified, false, 'but "verified" is not taken from a record the server could write');
  // A new browser afterwards: recovery code only.
  const second = browser(a.server, { code: b.shownCode });
  await second.signIn();
  assert.equal(second.E2E._bootPhase, 'ready', second.errors.join('\n'));
  assert.deepEqual(second.dialogs, []);
  assert.equal(second.E2E.trustStore.bob.verified, false);
  // The browser the account was used on before (its own copy of the settings and the old
  // key are still there) keeps what it had verified.
  const o = await v2Account();
  const used = browser(o.server);
  used.disk.ls.set('cryptirc_e2e_dev_' + USER, JSON.stringify({ seq: 7, ep: {}, gen: {}, st: await sealV2(o.oldMaster, sess('__state__'), o.state) }));
  used.disk.idb.set('m:' + USER, { v: 1, k: await subtle.importKey('raw', o.oldMaster, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']) });
  used.answerDialogs.push(true);
  await used.signIn(VAULT);
  assert.equal(used.E2E._bootPhase, 'ready', used.errors.join('\n') + used.notices.join('\n'));
  assert.equal(used.E2E.trustStore.bob.verified, true, 'its own record vouches for "verified"');
  assert.doesNotMatch(used.dialogs[0], /not marked as verified/);
});

// An upgrade that stopped half way: the keyring is stored, old-format blobs are still there.
async function interruptedLegacyUpgrade() {
  const a = await legacyAccount(), master = rand(32), code = newCode();
  a.server.keyring = { blob: await tools._e2eWrapKeyring(master.slice(), null, code, USER), migrated: false };
  return { ...a, master, code };
}
async function interruptedV2Upgrade() {
  const a = await v2Account(), master = rand(32), code = newCode();
  // The mid-upgrade keyring holds the new and the old master key under the recovery code.
  a.server.keyring = { blob: await tools._e2eWrapKeyring(master.slice(), a.oldMaster.slice(), code, USER), migrated: true };
  return { ...a, master, code };
}

test('honest server: an upgrade that stopped half way finishes on the browser that started it without a new question, and on a new browser after one', async () => {
  for (const make of [interruptedLegacyUpgrade, interruptedV2Upgrade]) {
    // The browser that made the keyring: it pinned it and (since this release) noted the unfinished upgrade.
    const a = await make();
    const own = browser(a.server, { code: a.code });
    own.disk.idb.set('pin:' + USER, await tools._e2eKeyringPin(a.server.keyring.blob));
    own.disk.ls.set('cryptirc_e2e_preupgrade_' + USER, JSON.stringify({ d: await sha256hex(a.server.keyring.blob), t: Date.now() - 3600 * 1000 }));
    await own.signIn();
    assert.equal(own.E2E._bootPhase, 'ready', make.name + '\n' + own.errors.join('\n') + own.notices.join('\n'));
    assert.deepEqual(own.dialogs, [], 'its own record of the unfinished upgrade is enough');
    assert.deepEqual(await identityOf(own), a.me.pub);
    await sleep(30);
    assert.ok(allSealedV3(a.server) && a.server.keyring.migrated, 'finished');
    assert.equal(own.disk.ls.has('cryptirc_e2e_preupgrade_' + USER), false, 'the note ends with the upgrade');

    // A browser with no record of the account: asked once, in plain words; Accept finishes it.
    const c = await make();
    const fresh = browser(c.server, { code: c.code });
    fresh.answerDialogs.push(true);
    await fresh.signIn();
    assert.equal(fresh.dialogs.length, 1, make.name);
    assert.match(fresh.dialogs[0], make === interruptedLegacyUpgrade ? /Load old encryption data from the server\?/ : /Continue an unfinished encryption upgrade\?/);
    assert.match(fresh.dialogs[0], /press Cancel/);
    assert.equal(fresh.E2E._bootPhase, 'ready', fresh.errors.join('\n') + fresh.notices.join('\n'));
    assert.deepEqual(await identityOf(fresh), c.me.pub);
    await sleep(30);
    assert.ok(allSealedV3(c.server) && c.server.keyring.migrated);
    if (make === interruptedV2Upgrade) assert.equal(fresh.E2E.trustStore.bob.verified, false, 'no "verified" from the old record');
  }
});

// ════════ The attacks: a server that only lies in its answers ═══════════════════════════
// The account is fully upgraded. The browser has no saved state (new browser, private window,
// cleared site data, after sign-out). The user signs in, unlocks the vault and enters the
// recovery code: what every new browser needs. Unless a test says otherwise the user
// answers every question with Cancel. The server serves the real keyring, says "not
// upgraded", hands out its own key as the legacy key and puts blobs it made with that key
// where the real ones were. Each test first checks that the server-made data is NOT in use
// and NOT re-sealed under the real key (that is what fails before the fix), then what the
// user was shown.
const resealed = server => server.writes.filter(m => ['e2e_store_identity', 'e2e_store_channel_key', 'e2e_commit_session', 'e2e_rewrap_blob'].includes(m.type) ||
  (m.type === 'e2e_store_session' && m.partner !== '__state__')).map(m => m.type + ' ' + (m.partner || m.channel || m.slot || ''));
const lieNotUpgraded = (a, attackerKey) => { a.server.liar = { key: attackerKey }; };

test('FBL-3-1 / FBL-10-1: "not upgraded" plus the server\'s own legacy key does not install a server-made session', async () => {
  const a = await v3Account(), attackerKey = rand(32), forged = makeSession(50);
  lieNotUpgraded(a, attackerKey);
  a.server.sessions.set('bob', await sealLegacy(attackerKey, forged));
  a.server.answers.sessionList = () => [];      // nothing to "migrate": the blob is served when the chat is restored
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.notEqual(b.E2E.dmSessions.bob?.RK, forged.RK, 'the server-made ratchet is not the live session with bob');
  assert.deepEqual(resealed(a.server), [], 'and nothing of it is re-sealed under the real key for other devices');
  assert.equal(b.dialogs.length, 1, 'the browser asked first');
  assert.match(b.dialogs[0], /Load old encryption data from the server\?/);
  assert.match(b.dialogs[0], /If encrypted chats already work with your recovery code on another device, press Cancel/);
  assert.ok(b.said(/old-format data was not loaded/));
  // The rest of the account still works on this browser with the real data.
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n'));
  assert.deepEqual(await identityOf(b), a.me.pub);
  assert.equal(b.E2E.trustStore.bob.fingerprint, a.bob.fp);
});

test('FBL-3-1: a keyring that carries the mark, or settings that say "upgraded", refuse the old data without any question', async () => {
  // (a) an account made by this release: the keyring answers for itself.
  // (b) an older account whose sealed settings carry the statement (any updated device writes it).
  for (const how of ['keyring mark', 'settings statement']) {
    const a = await v3Account({ marked: how === 'keyring mark' }), attackerKey = rand(32), forged = makeSession(50);
    if (how === 'settings statement') a.server.sessions.set('__state__', await sealV3(a.master, sess('__state__'), { ...a.state, mig: 1 }));
    lieNotUpgraded(a, attackerKey);
    a.server.sessions.set('bob', await sealLegacy(attackerKey, forged));
    a.server.answers.sessionList = () => [];
    const b = browser(a.server, { code: a.code });
    await b.signIn();
    assert.notEqual(b.E2E.dmSessions.bob?.RK, forged.RK, how);
    assert.deepEqual(resealed(a.server), [], how);
    assert.deepEqual(b.dialogs, [], how + ': no question to be talked into');
    assert.ok(b.said(/The server offered encryption data in an old format .* It was not used/), how);
    assert.equal(b.disk.ls.get('cryptirc_e2e_migrated_' + USER), 'true', 'the browser now knows the account as upgraded by itself');
    assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n'));
  }
});

test('FBL-4-1: a server-made channel key in the legacy format is not installed (settings withheld or forged)', async () => {
  for (const settings of ['withheld', 'forged']) {
    const a = await v3Account(), attackerKey = rand(32), serverChanKey = rand(32);
    lieNotUpgraded(a, attackerKey);
    a.server.channels.set('#secret', await sealLegacy(attackerKey, serverChanKey));
    if (settings === 'forged') a.server.sessions.set('__state__', await sealLegacy(attackerKey, { v: 1, seq: 1, idfp: a.me.idfp, trust: {}, dm: {}, ch: {} }));
    else a.server.sessions.delete('__state__');
    a.server.sessions.delete('bob');
    const b = browser(a.server, { code: a.code });
    await b.signIn();
    await sleep(40);
    assert.equal(b.E2E.channelKeys['#secret'], undefined, settings + ': the server\'s key is not the key of #secret');
    assert.deepEqual(resealed(a.server), [], 'and is not re-sealed');
    assert.match(b.dialogs[0], /Load old encryption data from the server\?/);
  }
});

test('FBL-10-3: a legacy-format settings record made by the server sets no pins, no "verified", no "not encrypted" marks', async () => {
  const a = await v3Account(), attackerKey = rand(32), serverMade = await makeIdentity();
  lieNotUpgraded(a, attackerKey);
  const forgedState = await sealLegacy(attackerKey, { v: 1, seq: 9, idfp: a.me.idfp,
    trust: { bob: { fp: serverMade.fp, ver: true, t: 1, n: 5 } }, dm: { bob: { on: 0, n: 5, plainFingerprint: serverMade.fp } }, ch: {} });
  a.server.sessions.set('__state__', forgedState);
  a.server.sessions.delete('bob');
  a.server.answers.sessionList = () => [];
  // Cancel: nothing of it is used; the browser stays locked rather than run on the server's settings.
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.notEqual(b.E2E.trustStore.bob?.fingerprint, serverMade.fp, 'the server-chosen pin is not bob\'s pin');
  assert.notEqual(b.E2E.state?.dm?.bob?.on, 0, 'the chat is not marked "not encrypted"');
  assert.deepEqual(resealed(a.server), []);
  assert.equal(a.server.writes.some(m => m.partner === '__state__'), false, 'no settings written');
  assert.equal(b.E2E.keyReady, false);
  assert.match(b.dialogs[0], /Load old encryption data from the server\?/);
  // Accept (the user's own, warned choice): even then "verified" does not come from the server,
  // and what this browser seals for the other devices does not say "verified" either.
  a.server.sessions.set('__state__', forgedState);
  a.server.answers.sessionList = () => ['__state__'];      // offered for "migration", to have it re-sealed
  const c = browser(a.server, { code: a.code });
  c.answerDialogs.push(true);
  await c.signIn();
  assert.equal(c.dialogs.length, 1);
  assert.equal(c.E2E.trustStore.bob?.verified, false, 'not marked verified by the server\'s data alone');
  const sealed = await openV3(a.master, sess('__state__'), a.server.sessions.get('__state__'));
  assert.equal(sealed.trust.bob.ver, false, 'nor in the record this browser seals for the other devices');
  assert.notEqual(sealed.mig, 1, 'and that record does not claim a finished upgrade');
});

test('FBL-10-2: a legacy-format identity made by the server is not adopted', async () => {
  const a = await v3Account(), attackerKey = rand(32), serverMade = await makeIdentity();
  lieNotUpgraded(a, attackerKey);
  a.server.identity = await sealLegacy(attackerKey, serverMade.json);
  a.server.sessions.clear();                    // settings withheld: nothing to compare with
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.notDeepEqual(b.E2E.identityKeys && await identityOf(b), serverMade.pub, 'the server-made identity is not this browser\'s identity');
  assert.deepEqual(a.server.writes.filter(m => m.type === 'e2e_store_identity' || m.type === 'e2e_publish_bundle').map(m => m.type), [],
    'nothing stored or published under a server-made identity');
  assert.equal(b.E2E.identityReady, false);
  assert.equal(b.dialogs.length, 2, 'asked about the old data, then about the missing settings');
  assert.match(b.dialogs[1], /No encryption settings found/);
});

test('FBL-10-2: "no keyring yet" plus a legacy key is asked about too, also when the server does not say "old data"', async () => {
  // No keyring is returned, the identity blob is server-made in the legacy format, and the
  // keyring answer does not mention old data; only the unlock answer carries the server's key.
  const attackerKey = rand(32), serverMade = await makeIdentity();
  const server = makeServer({ identity: await sealLegacy(attackerKey, serverMade.json) });
  lieNotUpgraded({ server }, attackerKey);
  server.answers.keyring = () => ({ blob: server.keyring.blob, migrated: false, has_identity: true, needs_legacy: false, peers: [], channels: [] });
  const b = browser(server);
  await b.signIn();                              // Cancel
  assert.notDeepEqual(b.E2E.identityKeys && await identityOf(b), serverMade.pub, 'the server-made identity is not in use');
  assert.deepEqual(server.writes.map(m => m.type), [], 'nothing stored: no keyring, no identity');
  assert.equal(b.dialogs.length, 1, 'the question about old-format data comes before any new recovery code');
  assert.match(b.dialogs[0], /old format that the server could read/);
  assert.equal(b.prompts.some(p => /Copy this E2E recovery code/.test(p)), false);
  // A keyring made on this page without that question does not vouch for old-format data
  // (the server's key can arrive after the check): the gate asks.
  const c = browser(makeServer({}));
  c.context.__key = await subtle.importKey('raw', attackerKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  c.run(`E2E._vaultUp = true; E2E._legacyKey = __key; E2E._migrated = false;`);
  c.context.__opened = { created: true, askedOld: false, keys: { k: null, previous: null }, next: { digest: 'd'.repeat(64), previous: false } };
  c.context.__kr = { blob: 'x', migrated: false, needs_legacy: false };
  assert.equal(await c.run(`_e2ePreUpgradeGate(__kr, __opened, ${JSON.stringify(USER)}, E2E._lockGen, true)`), 'ok');
  assert.equal(c.dialogs.length, 1);
  assert.match(c.dialogs[0], /Load old encryption data from the server\?/);
  assert.notEqual(c.E2E._preUpgradeOk, true, 'Cancel: old formats stay closed');
  assert.equal(c.E2E._legacyKey, null);
});

test('FBL-10-6 (and the gate itself): legacy-format blobs, prekeys included, open only after the browser\'s own decision', async () => {
  const b = browser(makeServer({}));
  const attackerKey = rand(32);
  b.context.__key = await subtle.importKey('raw', attackerKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  b.context.__blob = await sealLegacy(attackerKey, { opk_priv: { kty: 'EC' }, key_id: 5 });
  // What a server's "not upgraded" answer plus its key leaves in memory:
  b.run(`E2E._legacyKey = __key; E2E._migrated = false; E2E.keyReady = true;`);
  await assert.rejects(b.run(`aesDecryptBlob(__blob, _e2eCtxSession('__otpk__5'))`), /not confirmed on this browser/);
  b.run(`E2E._preUpgradeOk = true;`);   // the unfinished upgrade this browser knows of, or the user's Accept
  assert.equal(plain(JSON.parse(td.decode(await b.run(`aesDecryptBlob(__blob, _e2eCtxSession('__otpk__5'))`)))).key_id, 5);
  b.run(`_e2eNoteMigrated();`);
  await assert.rejects(b.run(`aesDecryptBlob(__blob, _e2eCtxSession('__otpk__5'))`), /already upgraded/);
});

test('FBL-10-4: a replayed mid-upgrade keyring does not re-open the old format', async () => {
  // The account finished its upgrade long ago; the server kept the mid-upgrade keyring (it
  // opens with the same recovery code) and knows the old master key.
  const a = await v3Account(), serverMade = await makeIdentity(), serverPin = await makeIdentity();
  const oldMaster = rand(32);
  const replayed = await tools._e2eWrapKeyring(a.master.slice(), oldMaster.slice(), a.code, USER);
  const realState = await sealV3(a.master, sess('__state__'), { ...a.state, mig: 1 });
  const attack = async stateBlob => {
    a.server.keyring = { blob: replayed, migrated: true };
    a.server.identity = await sealV2(oldMaster, 'identity', serverMade.json);
    a.server.sessions = new Map([['__state__', stateBlob]]);
    a.server.channels = new Map();
    a.server.writes.length = 0;
  };
  await attack(await sealV2(oldMaster, sess('__state__'), { v: 1, seq: 9, idfp: serverMade.idfp,
    trust: { bob: { fp: serverPin.fp, ver: true, t: 1, n: 9 } }, dm: {}, ch: {} }));
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.deepEqual(resealed(a.server), [], 'no server-made blob is re-sealed under the real key');
  assert.notDeepEqual(b.E2E.identityKeys && await identityOf(b), serverMade.pub, 'the server-made identity is not adopted');
  assert.notEqual(b.E2E.trustStore.bob?.fingerprint, serverPin.fp);
  assert.equal(b.dialogs.length, 1);
  assert.match(b.dialogs[0], /Continue an unfinished encryption upgrade\?/);
  // With the real sealed settings (they say "upgraded"), the old keyring is refused outright.
  await attack(realState);
  const c = browser(a.server, { code: a.code });
  await c.signIn();
  assert.deepEqual(resealed(a.server), []);
  assert.deepEqual(c.dialogs, []);
  assert.ok(c.said(/keyring from before this account finished its upgrade/));
  assert.equal(c.E2E.keyReady, false);
});

test('FBL-3-3: the old-keyring upgrade says that an upgraded account must not accept it, and takes no "verified" from the server', async () => {
  // The server builds an old keyring from the vault passphrase it is sent and a master key of its own.
  const real = await v3Account(), serverMade = await makeIdentity(), serverPin = await makeIdentity();
  const forgedMaster = rand(32), pepper = b64(rand(32));
  const server = makeServer({ pepper, keyring: { blob: await v2Keyring(forgedMaster, pepper), migrated: true },
    identity: await sealV2(forgedMaster, 'identity', serverMade.json),
    sessions: new Map([['__state__', await sealV2(forgedMaster, sess('__state__'), { v: 1, seq: 3, idfp: serverMade.idfp,
      trust: { bob: { fp: serverPin.fp, ver: true, t: 1, n: 3 } }, dm: {}, ch: {} })]]) });
  const b = browser(server, { code: real.code });
  await b.signIn(VAULT);                       // Cancel
  assert.equal(b.dialogs.length, 1);
  assert.match(b.dialogs[0], /Only continue if this account has never had a recovery code\. If you already saved one for this account \(on any device\), press Cancel/);
  assert.equal(b.E2E.keyReady, false);
  assert.deepEqual(server.writes, [], 'Cancel changes nothing');
  assert.equal(b.prompts.some(p => /Copy this E2E recovery code/.test(p)), false);
  // A user who accepts anyway is told again where the new code is shown, and gets no "verified" contacts.
  const c = browser(server, { code: real.code });
  c.answerDialogs.push(true);
  await c.signIn(VAULT);
  assert.ok(c.prompts.some(p => /This is a NEW code\. If this account already has a recovery code, do not continue/.test(p)));
  assert.equal(c.E2E.trustStore.bob?.verified, false);
});

test('FBL-3-2: "this account has no settings" from the server is not taken silently', async () => {
  const a = await v3Account();
  a.server.answers.keyring = () => ({ blob: a.keyring, migrated: true, has_identity: false, needs_legacy: false, peers: [], channels: [] });
  a.server.answers.identity = () => '';
  a.server.answers.session = () => '';
  a.server.answers.sessionList = () => [];
  a.server.answers.channelList = () => [];
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.deepEqual(a.server.writes.map(m => m.type), [], 'no new identity, no settings, nothing published');
  assert.equal(b.E2E.identityKeys, null);
  assert.equal(b.E2E.keyReady, false, 'Cancel: encrypted chats stay locked');
  assert.equal(b.dialogs.length, 1);
  assert.match(b.dialogs[0], /No encryption settings found/);
  assert.match(b.dialogs[0], /If you have used encrypted chats with this account, press Cancel/);
  assert.equal(b.disk.idb.has('pin:' + USER), false, 'and the browser keeps no record of this attempt');
  // The browser that just set the account up is not asked (nothing is saved yet at that point).
  const first = browser(makeServer({}));
  await first.signIn();
  assert.deepEqual(first.dialogs, []);
});

test('FBL-3-2 / FBL-4-2 (what is left): a new browser says what it loaded and when it was saved', async () => {
  const a = await v3Account();
  a.server.sessions.set('__state__', await sealV3(a.master, sess('__state__'), { ...a.state, mig: 1 }));
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.deepEqual(b.dialogs, [], 'settings saved an hour ago: no question');
  const line = b.notices.find(n => /New browser: your encryption settings came from the server/.test(n));
  assert.ok(line, 'shown once after the first unlock on a new browser');
  assert.match(line, /1 contact, 1 encrypted chat, 1 encrypted channel, last saved /);
  assert.match(line, /do not write anything private/);
  // The same browser again: it has its own copy now, no line.
  const again = browser(a.server, { code: a.code, disk: b.disk });
  await again.signIn();
  assert.equal(again.said(/New browser:/), false);
});

test('FBL-4-2: shared-key lines in a channel this browser has no key for hold sending there', async () => {
  const a = await v3Account();
  // The server leaves #hidden out of every list; other members' encrypted lines still arrive.
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  const state = () => plain(b.run(`e2eTargetState('#hidden', { conn_id: ${JSON.stringify(NET)} })`));
  assert.equal(state().mode, 'none', 'an ordinary channel is not held');
  const wire = 'sd8~' + btoa(JSON.stringify({ v: 2, n: b64(rand(12)), c: b64(rand(40)), t: Math.floor(Date.now() / 1000) }));
  b.context.__wire = wire;
  const shown = await b.run(`e2eDecryptIncoming('erin', '#hidden', __wire, { conn_id: ${JSON.stringify(NET)}, live: true })`);
  assert.match(shown.plaintext, /could not be opened/);
  const held = state();
  assert.equal(held.mode, 'blocked', 'typed text no longer goes out in clear');
  assert.match(held.reason, /shared key that this browser does not have/);
  assert.match(held.reason, /\/encrypt off/);
  assert.equal(plain(b.run(`e2eTargetState('#other', { conn_id: ${JSON.stringify(NET)} })`)).mode, 'none');
  // The user's own "not encrypted for me" ends it (remembered on this browser).
  b.run(`_e2eAllowChanPlain('#hidden', ${JSON.stringify(NET)})`);
  assert.equal(state().mode, 'none');
  await b.run(`e2eDecryptIncoming('erin', '#hidden', __wire, { conn_id: ${JSON.stringify(NET)}, live: true })`);
  assert.equal(state().mode, 'none', 'and it stays ended');
  // A locked page holds too.
  const locked = browser(a.server, { code: a.code });
  await locked.vaultUnlock();
  locked.context.__wire = wire;
  await locked.run(`e2eDecryptIncoming('erin', '#hidden', __wire, { conn_id: ${JSON.stringify(NET)}, live: true })`);
  assert.equal(plain(locked.run(`e2eTargetState('#hidden', { conn_id: ${JSON.stringify(NET)} })`)).mode, 'blocked');
});

test('a browser that opens without the user (a remembered key) goes on without the old data and asks at /encrypt unlock; an old note of an unfinished upgrade expires', async () => {
  // The remembered key opens the keyring with no prompt; the server claims "not upgraded".
  const a = await v3Account(), attackerKey = rand(32), forged = makeSession(50);
  lieNotUpgraded(a, attackerKey);
  a.server.sessions.set('bob', await sealLegacy(attackerKey, forged));
  a.server.answers.sessionList = () => [];
  const b = browser(a.server, { code: a.code });
  b.context.__mk = await subtle.importKey('raw', a.master, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  b.context.__pin = await tools._e2eKeyringPin(a.keyring);
  b.disk.idb.set('pin:' + USER, { ...b.context.__pin });
  b.run(`_e2eOpenKeys = async () => ({ keys: { k: __mk }, pin: { ...__pin }, next: { ...__pin } });`);
  await b.vaultUnlock();
  await settle(b);
  assert.notEqual(b.E2E.dmSessions.bob?.RK, forged.RK, 'the server-made session is not installed');
  assert.deepEqual(resealed(a.server), []);
  assert.deepEqual(b.dialogs, [], 'nobody is there to be asked');
  assert.equal(b.E2E._bootPhase, 'ready', 'the page works with the data protected by the recovery code');
  assert.deepEqual(await identityOf(b), a.me.pub);
  assert.ok(b.said(/The server offers encryption data in an old format for this account\. It was not used: this browser has to ask you first/));
  // /encrypt unlock shows the question. Cancel changes nothing; Accept is this browser's own
  // record from the next unlock on (nothing is read on this page).
  await b.run('e2ePromptDeviceUnlock()');
  assert.equal(b.dialogs.length, 1);
  assert.match(b.dialogs[0], /Load old encryption data from the server\?/);
  assert.equal(b.disk.ls.has('cryptirc_e2e_preupgrade_' + USER), false);
  b.answerDialogs.push(true);
  await b.run('e2ePromptDeviceUnlock()');
  assert.equal(JSON.parse(b.disk.ls.get('cryptirc_e2e_preupgrade_' + USER)).d, b.context.__pin.digest);
  assert.ok(b.said(/Reload this page: the old data is loaded at the next unlock/));
  assert.notEqual(b.E2E.dmSessions.bob?.RK, forged.RK);
  assert.notEqual(b.E2E._preUpgradeOk, true);
  assert.equal(b.E2E._preUpgradeSeen, null);
  // A note of an unfinished upgrade that is older than a week no longer speaks for the account.
  const c = await interruptedLegacyUpgrade();
  const late = browser(c.server, { code: c.code });
  late.disk.idb.set('pin:' + USER, await tools._e2eKeyringPin(c.server.keyring.blob));
  late.disk.ls.set('cryptirc_e2e_preupgrade_' + USER, JSON.stringify({ d: await sha256hex(c.server.keyring.blob), t: Date.now() - 8 * 24 * 3600 * 1000 }));
  await late.signIn();
  assert.equal(late.dialogs.length, 1, 'asked again');
  assert.match(late.dialogs[0], /Load old encryption data from the server\?/);
  assert.match(late.dialogs[0], /cannot tell by itself whether the upgrade was finished on another device/, 'worded for a browser that has a record');
  assert.doesNotMatch(late.dialogs[0], /no earlier record/);
});

test('a browser that already knows the account as upgraded is not asked anything and takes nothing (as before)', async () => {
  const a = await v3Account();
  const first = browser(a.server, { code: a.code });
  await first.signIn();
  const attackerKey = rand(32), forged = makeSession(90);
  lieNotUpgraded(a, attackerKey);
  a.server.sessions.set('bob', await sealLegacy(attackerKey, forged));
  a.server.answers.sessionList = () => [];
  a.server.writes.length = 0;
  const again = browser(a.server, { code: a.code, disk: first.disk });
  await again.signIn();
  assert.notEqual(again.E2E.dmSessions.bob?.RK, forged.RK);
  assert.deepEqual(resealed(a.server), []);
  assert.deepEqual(again.dialogs, []);
  assert.equal(again.prompts.some(p => /pre-upgrade E2E data/.test(p)), false, 'no vault passphrase prompt for "pre-upgrade data" either');
});

test('FBL-3-2: settings that are old or carry no date are asked about on a new browser; a browser with its own record dates them', async () => {
  const DAY = 24 * 3600;
  for (const [what, savedAt, wording] of [['no date', null, /carry no save date/], ['45 days old', Math.floor(Date.now() / 1000) - 45 * DAY, /\(45 days ago\)/]]) {
    const a = await v3Account({ savedAt });
    const b = browser(a.server, { code: a.code });
    await b.signIn();                                    // Cancel
    assert.equal(b.E2E.trustStore.bob, undefined, what + ': nothing of the old copy is in use');
    assert.equal(b.E2E.keyReady, false, 'Cancel leaves encrypted chats locked');
    assert.deepEqual(a.server.writes.map(m => m.type), []);
    assert.equal(b.disk.idb.has('pin:' + USER), false, 'and the browser keeps no record of the copy');
    assert.equal(b.disk.ls.has('cryptirc_e2e_dev_' + USER), false);
    assert.equal(b.dialogs.length, 1, what);
    assert.match(b.dialogs[0], /Check these encryption settings/);
    assert.match(b.dialogs[0], wording);
    assert.match(b.dialogs[0], /1 contact, 1 encrypted chat, 1 encrypted channel/);
    assert.match(b.dialogs[0], /If you used encrypted chats with this account on another device after that, press Cancel/);
    // A browser that has its own record of the account is not asked, and dates the settings.
    const own = browser(a.server, { code: a.code });
    own.disk.idb.set('pin:' + USER, await tools._e2eKeyringPin(a.keyring));
    await own.signIn();
    assert.deepEqual(own.dialogs, [], what);
    assert.equal(own.E2E._bootPhase, 'ready', own.errors.join('\n'));
    await settle(own);
    const dated = await openV3(a.master, sess('__state__'), a.server.sessions.get('__state__'));
    assert.ok(Date.now() / 1000 - dated.at < 60, 'saved again with today\'s date');
    // Now the new browser opens without a question.
    const fresh = browser(a.server, { code: a.code });
    await fresh.signIn();
    assert.deepEqual(fresh.dialogs, [], what);
    assert.equal(fresh.E2E._bootPhase, 'ready', fresh.errors.join('\n'));
  }
  // A new browser that took recent settings as they came does not put a newer date on them
  // (an old copy must not come out of it looking fresh); one whose user confirmed them does.
  const a = await v3Account({ savedAt: Math.floor(Date.now() / 1000) - 20 * DAY });
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.deepEqual(b.dialogs, []);
  b.run(`E2E.trustStore.erin = { fingerprint: 'fp-erin', verified: false }; _e2eStateSetTrust('erin');`);
  await b.run('e2eSaveState()'); await settle(b);
  const kept = await openV3(a.master, sess('__state__'), a.server.sessions.get('__state__'));
  assert.equal(kept.trust.erin.fp, 'fp-erin');
  assert.equal(kept.at, a.state.at, 'the date is not moved');
  const c = await v3Account({ savedAt: Math.floor(Date.now() / 1000) - 45 * DAY });
  const d = browser(c.server, { code: c.code });
  d.answerDialogs.push(true);
  await d.signIn();
  assert.equal(d.E2E._bootPhase, 'ready', d.errors.join('\n'));
  await settle(d);
  assert.ok(Date.now() / 1000 - (await openV3(c.master, sess('__state__'), c.server.sessions.get('__state__'))).at < 60);
});

test('a question the app closes is not an answer; a page that went on without old data survives its next boot step', async () => {
  // The view changed under the dialog (it resolves with null): nothing is recorded, the next unlock asks again.
  const a = await v3Account(), attackerKey = rand(32);
  lieNotUpgraded(a, attackerKey);
  const b = browser(a.server, { code: a.code });
  b.answerDialogs.push(null);
  await b.signIn();
  assert.equal(b.E2E.keyReady, false);
  assert.equal(b.E2E._preUpgradeSeen ?? null, null, 'no decision was recorded');
  assert.equal(b.said(/old-format data was not loaded/), false);
  await b.unlock();                                       // asked again; Cancel this time
  assert.equal(b.dialogs.length, 2);
  assert.equal(b.E2E._bootPhase, 'ready', b.errors.join('\n'));
  // An account whose identity really is still in the oldest format, and the user pressed Cancel:
  // the page holds the key but no identity. A later boot step (reconnect, identity question)
  // must not send it back to the vault prompt and lock every send.
  const c = await interruptedLegacyUpgrade();
  const d = browser(c.server, { code: c.code });
  d.answerDialogs.push(false, true);                      // old data: Cancel; then "no settings": Accept
  await d.signIn();
  assert.equal(d.E2E.keyReady, true);
  assert.equal(d.E2E.identityReady, false);
  const prompts = d.prompts.length;
  await d.run('_e2eBoot(null, true)'); await settle(d);
  assert.equal(d.E2E.keyReady, true, 'still unlocked');
  assert.equal(d.E2E._bootPhase, 'ready');
  assert.equal(d.prompts.slice(prompts).some(p => /pre-upgrade E2E data/.test(p)), false, 'no vault prompt for the data the user declined');
  assert.equal(d.dialogs.length, 2, 'and no repeated question on the same page');
});

// ── FBL-11-3 ──────────────────────────────────────────────────────────────────────────
test('FBL-11-3: the sealed settings carry a session floor; a new browser refuses an older copy of the session', async () => {
  const a = await v3Account();
  // An updated device saved the settings while its session with bob was at revision 40.
  a.server.sessions.set('__state__', await sealV3(a.master, sess('__state__'), { ...a.state, mig: 1, dm: { bob: { on: 1, n: 1, se: 40 } } }));
  // The server returns an older revision of that session (12) to a browser with no saved state.
  const b = browser(a.server, { code: a.code });
  await b.signIn();
  assert.notEqual(b.E2E.dmSessions.bob?.RK, a.session.RK, 'the older copy is not installed');
  assert.ok(b.E2E.dmSessions.bob?._unusable, 'sending to bob waits for a new session');
  assert.ok(b.said(/the server returned an OLD copy of your session with bob/));
  // The current revision is installed as before, and the next settings save carries its number.
  const c = await v3Account();
  c.server.sessions.set('__state__', await sealV3(c.master, sess('__state__'), { ...c.state, mig: 1, dm: { bob: { on: 1, n: 1, se: 12 } } }));
  const d = browser(c.server, { code: c.code });
  await d.signIn();
  assert.equal(d.E2E.dmSessions.bob?.RK, c.session.RK);
  d.run(`E2E.dmSessions.bob.epoch = 80;`);          // 68 messages later
  assert.equal(d.run('_e2eSessionFloorsBehind()'), true);
  await d.run('e2eSaveState()');
  assert.equal((await openV3(c.master, sess('__state__'), c.server.sessions.get('__state__'))).dm.bob.se, 72, 'a few revisions behind on purpose');
  // Another device of the account that is behind still takes the newer copy (as before).
  const e = await v3Account();
  e.server.sessions.set('__state__', await sealV3(e.master, sess('__state__'), { ...e.state, mig: 1, dm: { bob: { on: 1, n: 1, se: 12 } } }));
  const behind = browser(e.server, { code: e.code });
  await behind.signIn();
  const newer = { ...e.session, CKs: b64(rand(32)), Ns: 9, epoch: 13 };
  behind.context.__newer = await sealV3(e.master, sess('bob'), newer);
  behind.run(`E2E.state.dm.bob.se = 13;`);                    // the other device's settings save arrived first
  assert.equal(await behind.run(`_withRatchetLock('bob', () => _e2eInstallStoredInner('bob', __newer, null, { hint: true }))`), true);
  assert.equal(behind.E2E.dmSessions.bob.epoch, 13);
  // The floor never goes down in a merge (a device that knows less cannot lower it).
  d.context.__dst = { v: 1, seq: 1, idfp: 'x', trust: {}, dm: { bob: { on: 1, n: 3, se: 80 } }, ch: {} };
  d.context.__src = { v: 1, seq: 2, idfp: 'x', trust: {}, dm: { bob: { on: 1, n: 9 } }, ch: {} };
  d.run('_e2eMergeStateInto(__dst, __src)');
  assert.equal(d.context.__dst.dm.bob.se, 80);
});

test('FBL-11-3: the offer that set up a session is spent at once; after a lock it cannot set the session up again', async () => {
  const b = browser(makeServer({}));
  const nk = `@${NET}:bob`;
  b.run(`E2E.keyReady = true; E2E.identityReady = true;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, dm: { ${JSON.stringify(nk)}: { on: 1, n: 1 } }, ch: {} };
    E2E.trustStore[${JSON.stringify(nk)}] = { fingerprint: 'fp-bob' };
    _e2eVerifyOffer = async () => true; _e2eOfferTimeCheck = async () => '';   // (dated key exchange: FBL-1-2)
    computeIdentityFingerprint = async () => 'fp-bob';
    e2eCheckTrust = async () => ({ status: 'ok', pin: 'fp-bob' });
    globalThis.__responded = 0;
    x3dhRespond = async () => { __responded++; return { sharedSecret: new Uint8Array(64), identityAD: new Uint8Array(64), consumedOtpkId: null, selectedSpk: { pub: 'SPK', priv: {} } }; };
    _ratchetDecryptInner = async (k, _env, o) => { if (o?.candidate) E2E.dmSessions[k] = o.candidate; return 'first message'; };`);
  b.context.__offer = { sender_ik: 'IK', sender_sign_ik: 'SIK', ephemeral_pub: b64(rand(65)), spk_id: 1, used_otpk_id: null, sender_sign_sig: 'sig' };
  const establish = () => b.run(`_e2eEstablishInner('bob', __offer, { connId: ${JSON.stringify(NET)}, peerKey: ${JSON.stringify(nk)}, envelope: { h: {}, c: '' } })`);
  const first = await establish();
  assert.equal(first.ok, true);
  assert.equal(first.pt, 'first message');
  // A vault lock removes every copy of the session on this browser; the server then withholds
  // the stored one and plays the contact's old first message again.
  b.run(`delete E2E.dmSessions[${JSON.stringify(nk)}];`);
  const again = await establish();
  assert.equal(again.ok, false, 'the recording does not build a session again');
  assert.equal(again.why, 'replayed');
  assert.equal(b.run('__responded'), 1, 'refused before any key agreement');
  assert.ok(JSON.parse(b.disk.ls.get('cryptirc_e2e_spent_' + USER))[nk], 'the record is on this browser, where the server cannot remove it');
});

// ── FBL-3-6 ───────────────────────────────────────────────────────────────────────────
test('FBL-3-6: stored counters of 2^31 and above keep working as floors and versions', async () => {
  const b = browser(makeServer({}));
  const big = 2 ** 31 + 5;
  b.disk.ls.set('cryptirc_e2e_dev_' + USER, JSON.stringify({ seq: big + 2, ep: { bob: big }, gen: { '#secret': 2 ** 32 + 1 }, st: '' }));
  const dev = plain(b.run('_e2eDev()'));
  assert.equal(dev.ep.bob, big, 'the session floor survives a reload');
  assert.equal(dev.gen['#secret'], 2 ** 32 + 1);
  assert.equal(dev.seq, big + 2);
  // Entry versions: a correction made after a forged entry with a huge version still wins.
  b.context.__dst = { v: 1, seq: 1, idfp: 'x', trust: { bob: { fp: 'real', ver: true, n: 2 ** 31 } }, dm: {}, ch: {} };
  b.context.__src = { v: 1, seq: 1, idfp: 'x', trust: { bob: { fp: 'forged', ver: true, n: 2 ** 31 - 1 } }, dm: {}, ch: {} };
  b.run('_e2eMergeStateInto(__dst, __src)');
  assert.equal(b.context.__dst.trust.bob.fp, 'real');
  b.run(`E2E.keyReady = true; E2E.state = { v: 1, seq: 1, idfp: 'x', trust: { bob: { fp: 'real', ver: false, n: ${2 ** 31} } }, dm: { bob: { on: 0, n: ${2 ** 31} } }, ch: {} };
    E2E.trustStore.bob = { fingerprint: 'real', verified: true }; _e2eStateSetTrust('bob'); _e2eStateSetDm('bob', true, true);`);
  assert.equal(b.E2E.state.trust.bob.n, 2 ** 31 + 1, 'the next version is one more, not a negative number');
  assert.equal(b.E2E.state.dm.bob.n, 2 ** 31 + 1);
  // A channel generation above 2^31 in the pinned checkpoint is still a floor.
  assert.equal(b.run(`_e2eStateFollows({ idfp: 'x', generation: 0, seq: 1, ch: { '#secret': ${2 ** 31 + 9} } }, { idfp: 'x', generation: 0, seq: 2, ch: { '#secret': 3 } })`), false);
});

// ── FBL-10-5 (static/app.js) ──────────────────────────────────────────────────────────
// The account functions of app.js, with the page around them stubbed.
function appPage({ owner, hasData = true, confirmAnswer = false }) {
  const pick = name => {
    const m = new RegExp(`\\n(?:async )?function ${name}\\(`).exec(APP);
    if (!m) return '';
    let depth = 0;
    for (let i = APP.indexOf('{', APP.indexOf(')', m.index)); i < APP.length; i++) {
      if (APP[i] === '{') depth++;
      else if (APP[i] === '}' && --depth === 0) return APP.slice(m.index + 1, i + 1) + '\n';
    }
    return '';
  };
  const ls = new Map(Object.entries({ cryptirc_token: 'tok', ...(owner ? { cryptirc_data_owner: owner, cryptirc_user: owner } : {}),
    ...(hasData ? { ['cryptirc_e2e_migrated_' + (owner || 'x')]: 'true', ['cryptirc_e2e_dev_' + (owner || 'x')]: '{"seq":5}' } : {}) }));
  const log = [];
  const element = { style: {}, textContent: '', classList: { add() {}, remove() {}, contains: () => false } };
  const storage = map => ({ getItem: k => map.has(k) ? map.get(k) : null, setItem: (k, v) => map.set(k, String(v)), removeItem: k => map.delete(k),
    get length() { return map.size; }, key: i => [...map.keys()][i] ?? null });
  const context = vm.createContext({ console, URLSearchParams, setTimeout: () => 0, Promise,
    localStorage: storage(ls), sessionStorage: storage(new Map()),
    document: { getElementById: () => element, cookie: '' }, location: { search: '', pathname: '/', hash: '', protocol: 'https:' },
    history: { replaceState() {} }, navigator: {}, ws: null,
    fetch: async url => { log.push('fetch ' + url); return { ok: true }; },
    customConfirm: async message => { log.push('ask: ' + message); return confirmAnswer; },
    customAlert: async message => { log.push('alert: ' + message); },
    _wipeCryptircData: async keep => { log.push('WIPE'); for (const k of [...ls.keys()]) if (k.startsWith('cryptirc')) ls.delete(k);
      for (const [k, v] of Object.entries(keep || {})) ls.set(k, String(v)); },
    _cryptircHardReload: () => log.push('reload'), _hasCryptircUserData: () => hasData,
    hideBootSplash() {}, connectWs: () => log.push('connect'), checkAdmin() {}, _loadGifConfig() {}, _refreshPwaMenuItem() {},
    _maybeShowPwaBanner() {}, _readNotifClickCache() {}, _detSearch: () => '', setErr: (_id, text) => log.push('login screen: ' + text),
    sessionToken: null, currentUser: null, _pendingNotifNav: null,
  });
  context.window = context;
  vm.runInContext(['_localDataBelongsElsewhere', '_accountSwitchQuestion', '_confirmAccountSwitch', '_savedAccountSpelling', '_switchAccountWipe', 'showApp']
    .map(pick).join('\n'), context);
  return { context, ls, log, run: code => vm.runInContext(code, context) };
}

test('FBL-10-5: a server answer naming another account wipes nothing without the user\'s choice', async () => {
  // A saved session; /auth/me (or the login answer) names "bob" although this browser belongs to alice.
  const p = appPage({ owner: 'alice' });
  p.run(`sessionToken = 'tok'; currentUser = 'bob'; showApp();`);
  await sleep(20);
  assert.equal(p.log.includes('WIPE'), false, 'alice\'s saved data and encryption records are still there');
  assert.equal(p.ls.get('cryptirc_e2e_migrated_alice'), 'true');
  assert.equal(p.ls.get('cryptirc_data_owner'), 'alice');
  const asked = p.log.find(l => l.startsWith('ask: '));
  assert.ok(asked, 'the user is asked');
  assert.match(asked, /holds saved CryptIRC data of the account “alice”/);
  assert.match(asked, /signed in as “bob”/);
  assert.match(asked, /If you did not just sign in as “bob” yourself, press Cancel: nothing is removed and you are signed out/);
  assert.equal(p.ls.has('cryptirc_token'), false, 'Cancel ends the session that was opened');
  assert.equal(p.log.includes('connect'), false, 'and the app does not start as the other account');
  // A real change of account: the user confirms, then the old account's data is removed as before.
  const q = appPage({ owner: 'alice', confirmAnswer: true });
  q.run(`sessionToken = 'tok2'; currentUser = 'erin'; showApp();`);
  await sleep(20);
  assert.deepEqual(q.log.filter(l => l === 'WIPE' || l === 'reload'), ['WIPE', 'reload']);
  assert.equal(q.ls.get('cryptirc_data_owner'), 'erin');
  assert.equal(q.ls.has('cryptirc_e2e_migrated_alice'), false);
  // The same account under another spelling hides no record: the saved spelling stays in use.
  const r = appPage({ owner: 'alice' });
  r.run(`sessionToken = 'tok'; currentUser = 'Alice'; showApp();`);
  await sleep(20);
  assert.equal(r.run('currentUser'), 'alice');
  assert.equal(r.log.includes('WIPE'), false);
  assert.ok(r.log.includes('connect'));
  assert.equal(r.ls.get('cryptirc_data_owner'), 'alice');
});

test('FBL-10-5: the socket\'s auth answer cannot move the page to another account', () => {
  const at = APP.indexOf("case 'auth_ok':");
  const handler = APP.slice(at, APP.indexOf('refreshTweetCapabilities();', at) + 'refreshTweetCapabilities();'.length);
  const run = (tabUser, username) => {
    const log = [];
    const context = vm.createContext({ window: { _tabUser: tabUser }, currentUser: tabUser, ws: { close: () => log.push('closed') },
      console: { error() {} }, customAlert: text => log.push(text), avatarForgetAll() {}, ensureTweetAccount() {}, refreshTweetCapabilities() {},
      localStorage: { getItem: k => k === 'cryptirc_data_owner' ? tabUser : null }, _savedAccountSpelling: u => u });
    vm.runInContext(`switch ('auth_ok') { ${handler} }`, Object.assign(context, { ev: { type: 'auth_ok', username } }));
    return { user: context.currentUser, log };
  };
  const other = run('alice', 'bob');
  assert.equal(other.user, 'alice', 'the page keeps the account it signed in as');
  assert.ok(other.log.includes('closed') && other.log.some(l => /answered for another account/.test(l)), 'and says so');
  assert.equal(run('alice', 'Alice').user, 'alice', 'another spelling does not rename the records either');
  assert.equal(run('alice', 'alice').user, 'alice');
});

// ── Other devices of the account that still run an older release ─────────────────────────
test('an older release and this one work as two devices of one account (needs the older e2e.js as third argument)', { skip: !OLDER }, async () => {
  // An account made by this release (marked keyring, settings with the new fields) ...
  const server = makeServer({});
  const a = browser(server);
  await a.signIn();
  assert.equal(a.E2E._bootPhase, 'ready', a.errors.join('\n'));
  const code = a.shownCode;
  // ... opens on the older release with the recovery code, which changes a setting and saves.
  const old = browser(server, { engine: OLDER, code });
  await old.signIn();
  assert.equal(old.E2E._bootPhase, 'ready', old.errors.join('\n') + old.notices.join('\n'));
  assert.deepEqual(await identityOf(old), await identityOf(a));
  old.run(`E2E.trustStore.bob = { fingerprint: 'fp-bob', verified: true }; _e2eStateSetTrust('bob'); _e2eStateSetDm('bob', true, true);`);
  await old.run('e2eSaveState()'); await settle(old);
  // This release reads that record (the new fields were dropped) and adds them again.
  const again = browser(server, { code, disk: a.disk });
  await again.signIn();
  assert.equal(again.E2E._bootPhase, 'ready', again.errors.join('\n') + again.notices.join('\n'));
  assert.deepEqual(again.dialogs, []);
  assert.equal(again.E2E.trustStore.bob?.fingerprint, 'fp-bob');
  assert.equal(again.E2E.trustStore.bob?.verified, true);
  await again.run('e2eSaveState()'); await settle(again);
  again.context.__blob = server.sessions.get('__state__');
  const st = plain(await again.run('_e2eDecodeState(__blob)'));
  assert.equal(st.mig, 1);
  // The older release reloads: its pinned keyring still matches, the record still opens.
  const oldAgain = browser(server, { engine: OLDER, code, disk: old.disk });
  await oldAgain.signIn();
  assert.equal(oldAgain.E2E._bootPhase, 'ready', oldAgain.errors.join('\n') + oldAgain.notices.join('\n'));
  assert.equal(oldAgain.E2E.trustStore.bob?.fingerprint, 'fp-bob');
  // An account from before this release: this release first, then the older one, then a new browser.
  const acc = await v3Account();
  const u = browser(acc.server, { code: acc.code });
  await u.signIn();
  assert.equal(u.E2E._bootPhase, 'ready');
  const o2 = browser(acc.server, { engine: OLDER, code: acc.code });
  await o2.signIn();
  assert.equal(o2.E2E._bootPhase, 'ready', o2.errors.join('\n') + o2.notices.join('\n'));
  assert.equal(o2.E2E.dmSessions.bob?.RK, acc.session.RK);
  const fresh = browser(acc.server, { code: acc.code });
  await fresh.signIn();
  assert.equal(fresh.E2E._bootPhase, 'ready');
  assert.deepEqual(fresh.dialogs, []);
  assert.equal(fresh.E2E.trustStore.bob.verified, true);
});
