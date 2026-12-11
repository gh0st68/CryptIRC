// FB2 group K (second audit, area 3: several devices and keys at rest).
//   FB2-3-1  the "sibling floor" read a session revision with `| 0` (lost above 2^31)
//   FB2-3-2  a vault passphrase change keeps the vault key: say so
//   FB2-3-3  the server released a remembered browser's secret while that browser was locked
//   FB2-3-4  a key held without the code opened a keyring whose salt and wrapped key the
//            server chose (the check value is not bound to them) on a browser without a pin
//   FB2-3-6  a settings read that got no answer (or a copy this browser could not store)
//            ended in "could not be authenticated": encrypted chats locked, the remembered
//            key unused for the rest of the page
// (FB2-3-5 is a server rule: src/e2e_devices.rs, fb2_3_5_*.)
//
// Offline: the shipped static/e2e.js runs whole in a node vm against an in-memory stand-in
// for the server (it answers the E2E storage requests and the remembered-browser list the
// way src/e2e.rs, src/e2e_devices.rs and src/main.rs do; a test can make it lie or lose a
// connection), with disposable WebCrypto keys. No server, browser, network or user data.
// Usage: node scripts/test-e2e-fb2-K.mjs [path/to/e2e.js] [path/to/app.js]
// (the paths let the same checks run against the tree before the fix to show what they catch).
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const USER = 'alice';
const te = new TextEncoder();
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const sha256hex = s => createHash('sha256').update(s).digest('hex');
const plain = v => JSON.parse(JSON.stringify(v));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (fn, ms = 6000) => { for (let i = 0; i < ms / 10 && !fn(); i++) await sleep(10); return !!fn(); };
const DEV_KEY = 'cryptirc_e2e_dev_' + USER;

// ── Sealed records, made the way the browser makes them ──────────────────────────────────
const blobAad = ctx => te.encode(`CryptIRC-E2E-BLOB-v3\n${ctx}`);
async function gcm(raw, pt, aad) {
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = rand(12);
  return Buffer.concat([iv, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, pt))]);
}
const bytesOf = v => v instanceof Uint8Array ? v : te.encode(typeof v === 'string' ? v : JSON.stringify(v));
const sealV3 = async (master, ctx, v) => 'e2e3.' + b64(await gcm(master, bytesOf(v), blobAad(ctx)));
const sess = name => 'session\n' + name, chan = name => 'chan\n' + name;
const newCode = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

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
const makeSession = epoch => ({ RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 3, Nr: 0, PN: 0,
  DHs: { pub: b64(rand(65)), priv: {} }, DHr: b64(rand(65)), isInitiator: true, epoch });

// ── The account as the server stores it (src/e2e.rs, src/e2e_devices.rs, src/main.rs) ────
function makeServer(store) {
  const s = { keyring: { blob: '', migrated: false }, identity: '', sessions: new Map(), channels: new Map(),
    devices: new Map(), revoked: new Set(), locked: new Set(), frames: [], clients: new Set(), lie: null, ...store };
  s.handle = async (m, reply) => {
    s.frames.push(m);
    const lie = s.lie?.(m);
    if (lie) return reply(lie);
    switch (m.type) {
      case 'e2e_load_keyring': return reply({ type: 'e2e_keyring', blob: s.keyring.blob, migrated: s.keyring.migrated, has_identity: !!s.identity,
        needs_legacy: false, peers: [...s.sessions.keys()].filter(p => !p.startsWith('__')), channels: [...s.channels.keys()] });
      case 'e2e_store_keyring': {
        if ((m.expect || '') !== s.keyring.blob && m.blob !== s.keyring.blob)
          return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: true, blob: s.keyring.blob });
        s.keyring = { blob: m.blob, migrated: s.keyring.migrated || !!m.migrated };
        return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: false });
      }
      case 'e2e_load_identity': return reply({ type: 'e2e_identity_blob', blob: s.identity });
      case 'e2e_store_identity': if (m.expect === undefined || m.expect === s.identity) s.identity = m.blob; return;
      case 'e2e_list_sessions': return reply({ type: 'e2e_session_list', partners: [...s.sessions.keys()] });
      case 'e2e_load_session': return reply({ type: 'e2e_session', partner: m.partner, req: m.req, blob: s.sessions.get(m.partner) || '',
        ...(m.with_floor ? { floor_blob: '' } : {}) });
      case 'e2e_store_session': case 'e2e_commit_session': {
        const cur = s.sessions.get(m.partner) || '';
        if (m.expect !== undefined && m.expect !== (cur ? sha256hex(cur) : ''))
          return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, conflict: cur });
        s.sessions.set(m.partner, m.blob);
        return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, ok: true });
      }
      case 'e2e_delete_session': s.sessions.delete(m.partner); return;
      case 'e2e_list_channel_keys': return reply({ type: 'e2e_channel_list', channels: [...s.channels.keys()], req: m.req });
      case 'e2e_load_channel_key': return reply({ type: 'e2e_channel_key', channel: m.channel, blob: s.channels.get(m.channel) || '', req: m.req });
      case 'e2e_store_channel_key': s.channels.set(m.channel, m.blob); return;
      case 'e2e_publish_bundle': s.bundle = m.bundle; return;
      // ── remembered browsers, with the device lock (FB2-3-3; src/e2e_devices.rs) ──
      case 'e2e_device_register': {
        if (s.revoked.has(m.id)) return reply({ type: 'e2e_device_status', id: m.id, ok: false });
        if (s.locked.has(m.id)) return reply({ type: 'e2e_device_status', id: m.id, ok: false, error: true });
        if (!s.devices.has(m.id)) s.devices.set(m.id, b64(rand(32)));
        return reply({ type: 'e2e_device_status', id: m.id, ok: true, secret: s.devices.get(m.id) });
      }
      case 'e2e_device_secret':
        if (s.locked.has(m.id)) return reply({ type: 'e2e_device_secret', id: m.id, ok: false, error: true });
        return reply(s.devices.has(m.id) ? { type: 'e2e_device_secret', id: m.id, ok: true, secret: s.devices.get(m.id) }
          : { type: 'e2e_device_secret', id: m.id, ok: false });
      case 'e2e_device_revoke': {
        const gone = [...s.devices.keys()].filter(id => m.id ? id === m.id : id !== m.keep);
        for (const id of gone) { s.devices.delete(id); s.revoked.add(id); s.locked.delete(id); }
        return;
      }
      case 'e2e_device_lock': if (s.devices.has(m.id)) s.locked.add(m.id); return;
      // The passphrase is taken as proven here (the server checks it: src/main.rs UnlockVault).
      case 'unlock_vault': if (typeof m.device === 'string') s.locked.delete(m.device); return;
      default: return;
    }
  };
  return s;
}

// One browser: the whole engine with its own localStorage / IndexedDB stand-ins (pass the
// same `disk` again for "the same browser after a reload"). `b.drop(frame)`: the connection
// is gone for that frame (wsend says so). `b.refuse(key)`: localStorage does not take it.
// `b.devLocked`: this browser's own lock (app.js encryptionDeviceLocked).
function browser(server, { user = USER, disk = { ls: new Map(), idb: new Map() }, code = null } = {}) {
  const notices = [], prompts = [], frames = [], errors = [];
  const b = { server, disk, notices, prompts, frames, errors, code, answerDialogs: [], shownCode: null, closed: false,
    drop: null, refuse: null, devLocked: false };
  const localStorage = { getItem: k => disk.ls.has(k) ? disk.ls.get(k) : null,
    setItem: (k, v) => { if (!b.refuse?.(k)) disk.ls.set(k, String(v)); },
    removeItem: k => disk.ls.delete(k), key: i => [...disk.ls.keys()][i] ?? null, get length() { return disk.ls.size; } };
  const deliver = ev => { if (b.closed) return; if (ev.type === 'error') { context.e2eOnServerError(ev.message); return; }
    context.e2eHandleEvent(ev).catch(e => errors.push('event: ' + (e?.stack || e))); };
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, structuredClone, localStorage,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.map(String).join(' ')) },
    currentUser: user, getNick: () => user, _isServiceNick: () => false, _dmTarget: n => n,
    networks: [{ config: { id: NET, nick: user }, connected: true, nick: user }],
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; }, clearTimeout,
    sysMsg: (_cid, _target, text) => notices.push(text), showToast: text => notices.push('toast: ' + text),
    encryptionDeviceLocked: () => b.devLocked,
    wsend: frame => { if (b.closed || b.drop?.(frame)) return false; frames.push(frame); Promise.resolve().then(() => server.handle(frame, deliver)); return true; },
  });
  context.window = context;
  context.__idb = disk.idb; context.__b = b;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [], id = key => JSON.stringify(key);
    const store = {
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(id(key)); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(id(key), value)); },
      delete(key) { queue.push(() => __idb.delete(id(key))); },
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
  _e2eWs = async (msg, stillPending) => (stillPending && !stillPending()) ? false : wsend(typeof _e2eNamed === 'function' ? _e2eNamed(msg) : msg) !== false;
  _e2eIdentityDialog = async msg => { const a = __b.answerDialogs.shift(); return a === null ? null : !!a; };
  _e2ePrompt = async (message, value) => {
    __b.prompts.push(message);
    if (/Copy this E2E recovery code/.test(message)) { __b.shownCode = value; return value; }
    if (/Paste your saved E2E recovery code/.test(message)) return __b.shownCode;
    if (/Enter your (E2E )?recovery code/.test(message)) return __b.code;
    return null;
  };`);
  server.clients.add(deliver);
  Object.assign(b, { context, run, E2E: context.E2E });
  b.vaultUnlock = async () => { context.__ev = { vault_verified: true, e2e_migrated: server.keyring.migrated };
    await run('e2eOnVaultUnlocked(__ev)'); await run('E2E._bootChain'); };
  b.unlock = async () => { await run('_e2eRunInteractive(null)'); await run('E2E._bootChain'); await settle(b); };
  b.signIn = async () => { await b.vaultUnlock(); if (!b.E2E.keyReady) await b.unlock(); else await settle(b); return b; };
  b.reconnect = async () => { await run('e2eOnSocketAuthed()'); await b.vaultUnlock(); await settle(b); };
  b.close = () => { b.closed = true; server.clients.delete(deliver); };
  b.said = re => notices.some(n => re.test(n));
  b.ready = () => b.E2E._bootPhase === 'ready' && b.E2E.keyReady && b.E2E.identityReady;
  b.pin = () => disk.idb.get(JSON.stringify('pin:' + USER));
  b.saved = () => disk.idb.get(JSON.stringify('m:' + USER));
  return b;
}
async function settle(b) {
  for (let i = 0; i < 60; i++) {
    await sleep(5);
    if (!b.E2E._stateSaving && !b.E2E._booting) { await sleep(5); if (!b.E2E._stateSaving && !b.E2E._booting) return; }
  }
}
const settingsRead = m => m.type === 'e2e_load_session' && m.partner === '__state__';
const lockedForGood = b => b.E2E._lockReason === 'continuity';

// A fully upgraded account (marked keyring, settings with `mig` and a date), contact bob.
async function account() {
  const me = await makeIdentity(), bob = await makeIdentity(), master = rand(32), code = newCode();
  const state = { v: 1, seq: 7, idfp: me.idfp, mig: 1, at: Math.floor(Date.now() / 1000) - 3600,
    trust: { bob: { fp: bob.fp, ver: true, t: 1, n: 2 } }, dm: { bob: { on: 1, n: 1 } }, ch: {} };
  const keyring = await tools._e2eWrapKeyring(master.slice(), null, code, USER, true);
  const server = makeServer({ keyring: { blob: keyring, migrated: true }, identity: await sealV3(master, 'identity', me.json),
    sessions: new Map([['__state__', await sealV3(master, sess('__state__'), state)], ['bob', await sealV3(master, sess('bob'), makeSession(12))]]) });
  return { me, bob, master, code, keyring, state, server };
}
// A browser of the account that remembers encryption (signed in once with the code).
async function rememberingBrowser(a) {
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  assert.equal(await b.run('e2eSetRememberDevice(true)'), true, b.notices.slice(-3).join(' | '));
  assert.equal(b.saved()?.v, 4);
  return b;
}
// The same browser after a reload, opening by itself (no code: nobody types one).
async function reload(b, opts = {}) {
  b.close();
  const again = browser(b.server, { disk: b.disk, ...opts });
  return again;
}

// ═══ FB2-3-1 ═════════════════════════════════════════════════════════════════════════════
test('FB2-3-1: the sibling floor keeps a recorded session revision of 2^31 and above', async () => {
  const b = browser(makeServer({}));
  b.disk.ls.set(DEV_KEY, JSON.stringify({ seq: 0, ep: { bob: 2 ** 31 + 5, carol: 2 ** 32 + 7, dave: 9 }, gen: {}, st: '' }));
  assert.equal(b.run(`_e2eSiblingFloor('bob')`), 2 ** 31 + 5, 'a revision above 2^31 stays the floor (`| 0` made it negative)');
  assert.equal(b.run(`_e2eSiblingFloor('carol')`), 2 ** 32 + 7, 'and one above 2^32 (`| 0` wrapped it to 7)');
  assert.equal(b.run(`_e2eSiblingFloor('dave')`), 9);
  // So an older revision handed back as a sibling's "pre-receive" copy is below the floor.
  assert.ok(5 < b.run(`_e2eSiblingFloor('carol')`) && 2 ** 31 < b.run(`_e2eSiblingFloor('bob')`));
  // Anything that is not a safe whole number reads as 0, as every other counter (_e2eCount).
  b.disk.ls.set(DEV_KEY, JSON.stringify({ seq: 0, ep: { bob: -4, carol: 'x', dave: 2.5 }, gen: {}, st: '' }));
  b.run('E2E._devCache = null');
  for (const nk of ['bob', 'carol', 'dave', 'erin']) assert.equal(b.run(`_e2eSiblingFloor(${JSON.stringify(nk)})`), 0, nk);
});

// ═══ FB2-3-6 ═════════════════════════════════════════════════════════════════════════════
test('FB2-3-6: a re-sync whose settings read gets no answer stays blocked and is tried again; it does not lock', async () => {
  const a = await account();
  const b = await rememberingBrowser(a);
  b.drop = settingsRead;                         // the connection is gone when the settings are read
  await b.reconnect();
  assert.ok(!lockedForGood(b), 'no continuity lock for a read that got no answer: ' + b.notices.slice(-2).join(' | '));
  assert.ok(!b.said(/could not be authenticated/));
  assert.equal(b.E2E.keyReady, true, 'the key stays in memory');
  assert.equal(b.E2E._resyncPending, true, 'still re-checking');
  const st = plain(b.run(`e2eTargetState('bob', { conn_id: ${JSON.stringify(NET)} })`));
  assert.equal(st.mode, 'blocked', 'nothing goes out meanwhile, in clear or otherwise');
  // The connection is back: the re-sync finishes by itself.
  b.drop = null;
  assert.ok(await until(() => b.E2E._resyncPending === false), 'the re-sync was tried again and finished');
  assert.ok(b.ready() && !lockedForGood(b), b.notices.slice(-3).join(' | '));
  // The remembered key still opens this browser after a reload.
  const again = await reload(b);
  await again.vaultUnlock(); await settle(again);
  assert.ok(again.ready() && again.E2E._openedFromRemembered, again.notices.join(' | '));
  assert.deepEqual(again.prompts, []);
});

test('FB2-3-6: a page load whose settings read gets no answer opens by itself once the connection is back', async () => {
  const a = await account();
  const b = await reload(await rememberingBrowser(a));
  b.drop = settingsRead;
  await b.vaultUnlock(); await settle(b);
  assert.ok(!lockedForGood(b), 'not locked for good: ' + b.notices.join(' | '));
  assert.equal(b.E2E.keyReady, false);
  assert.equal(b.E2E.e2eEncKey, null, 'no key stays in memory from the step that got no answer');
  // Base: the continuity lock also stops the remembered key: the next automatic boot (the
  // connection is back) leaves the page locked until the recovery code or a reload.
  b.drop = null;
  await b.vaultUnlock(); await settle(b);
  assert.ok(b.ready(), 'the remembered key opens it, with no code: ' + b.notices.join(' | '));
  assert.deepEqual(b.prompts, []);
  // And without any event: the step is tried again by itself.
  const c = await reload(b);
  c.drop = settingsRead;
  await c.vaultUnlock(); await settle(c);
  assert.equal(c.E2E._bootPhase, 'failed');
  c.drop = null;
  assert.ok(await until(() => c.ready()), 'tried again by itself: ' + c.notices.join(' | '));
  assert.ok(!c.said(/could not be authenticated/));
});

test('FB2-3-6: a browser whose storage does not take its copy of the settings says so and tries again; it does not lock', async () => {
  const a = await account();
  const b = await reload(await rememberingBrowser(a));
  b.refuse = k => k === DEV_KEY;                 // storage full or blocked for this record
  await b.vaultUnlock(); await settle(b);
  assert.ok(!lockedForGood(b), b.notices.join(' | '));
  assert.ok(!b.said(/could not be authenticated/));
  assert.ok(b.said(/could not save its copy of your encryption settings/), 'the user is told what is wrong');
  b.refuse = null;
  assert.ok(await until(() => b.ready()), 'opens once storage works: ' + b.notices.join(' | '));
  // A ready page whose storage stops taking the copy during a re-sync waits too.
  b.refuse = k => k === DEV_KEY;
  b.disk.ls.delete(DEV_KEY);                     // (so the copy really has to be written again)
  b.run('E2E._devCache = null');
  await b.reconnect();
  assert.ok(!lockedForGood(b) && b.E2E.keyReady && b.E2E._resyncPending, b.notices.slice(-2).join(' | '));
  b.refuse = null;
  assert.ok(await until(() => b.E2E._resyncPending === false && b.ready()));
});

test('FB2-3-6: settings that do not authenticate, or an older copy, still lock (re-sync and page load)', async () => {
  for (const lie of ['forged', 'older']) {
    const a = await account();
    const b = await rememberingBrowser(a);
    // A save moved the pinned checkpoint past the copy the server will hand back.
    const older = a.server.sessions.get('__state__');
    b.run(`E2E.state.dm.carol = { on: 1, n: 1 }`);
    await b.run('e2eSaveState()'); await settle(b);
    assert.ok(b.pin().checkpoint.seq > a.state.seq);
    // (Without this browser's own copy, which would otherwise cover the older one.)
    if (lie === 'older') { b.disk.ls.delete(DEV_KEY); b.run('E2E._devCache = null'); }
    a.server.lie = m => settingsRead(m) && { type: 'e2e_session', partner: m.partner, req: m.req,
      blob: lie === 'older' ? older : 'e2e3.' + b64(rand(80)) };
    await b.reconnect();
    assert.ok(lockedForGood(b), `${lie}: a wrong answer is refused (re-sync)`);
    assert.ok(b.said(/could not be authenticated/));
    const again = await reload(b);
    await again.vaultUnlock(); await settle(again);
    assert.ok(lockedForGood(again) && !again.E2E.keyReady, `${lie}: and refused at a page load`);
  }
});

// ═══ FB2-3-4 ═════════════════════════════════════════════════════════════════════════════
// The genuine check value, put into a keyring whose salt (with the "fully upgraded" mark and
// a change count) and wrapped key the server chose.
function forgedKeyring(genuine, gen = 5) {
  const o = JSON.parse(atob(genuine.slice(5)));
  const salt = new Uint8Array(16);
  salt.set(unb64('CIRCupgraded')); salt.set([0x6b, 0x67, 0x65, 0x6e], 9); salt.set([0, 0, gen], 13);
  return 'e2k3.' + btoa(JSON.stringify({ v: 3, s: b64(salt), w: b64(rand(60)), c: o.c }));
}
test('FB2-3-4: a browser without a pinned keyring does not take a keyring the server built around the genuine check value', async () => {
  const a = await account();
  const b = await rememberingBrowser(a);
  const genuine = a.server.keyring.blob;
  // The pin is gone (storage edited or partly lost); the remembered key is still there.
  b.disk.idb.delete(JSON.stringify('pin:' + USER));
  a.server.keyring.blob = forgedKeyring(genuine);
  const c = await reload(b);
  await c.vaultUnlock(); await settle(c);
  assert.equal(c.E2E.keyReady, false, 'the remembered key alone does not open a keyring it cannot authenticate');
  assert.equal(c.pin(), undefined, 'and the server\'s keyring is not pinned');
  // With the recovery code: that keyring does not open (its wrapped key is not the account's).
  c.code = a.code;
  await c.unlock();
  assert.equal(c.E2E.keyReady, false);
  assert.ok(c.said(/That recovery code did not unlock/), c.notices.join(' | '));
  assert.equal(c.pin(), undefined);
  // The genuine keyring: without a pin it needs the code once; then the pin is back and the
  // remembered key opens the browser again by itself.
  a.server.keyring.blob = genuine;
  const d = await reload(c);
  await d.vaultUnlock(); await settle(d);
  assert.equal(d.E2E.keyReady, false, 'no pin: the code decides');
  d.code = a.code;
  await d.unlock();
  assert.ok(d.ready(), d.notices.join(' | '));
  assert.equal(d.pin()?.digest, sha256hex(genuine));
  const e = await reload(d);
  await e.vaultUnlock(); await settle(e);
  assert.ok(e.ready() && e.E2E._openedFromRemembered, e.notices.join(' | '));
  assert.deepEqual(e.prompts, []);
});

// ═══ FB2-3-3 ═════════════════════════════════════════════════════════════════════════════
// app.js doUnlock, run inside the browser's page with stand-ins for the unlock screen.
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
function withDoUnlock(b) {
  b.run(`var __field = { value: '', textContent: '', classList: { contains: () => false } };
    var document = { getElementById: () => __field }, location = { host: 'chat.example.org' };
    var _httpAcked = () => true, insecureTransport = () => false, _vaultUnlockForEncryption = false;
    var _deviceLocked = false, _devLockFlag = () => __b.devLocked, _devUnlockPending = 0, _vaultWeakTyped = '', _httpUnlockWarned = false;
    var e2eOnVaultError = () => {};`);
  b.run(appFn('doUnlock'));
  return async pass => { b.run(`__field.value = ${JSON.stringify(pass)}`); await b.run('doUnlock()'); };
}
test('FB2-3-3: while this browser\'s own lock is on, the server gives its secret to nobody until the passphrase is entered here', async () => {
  const a = await account();
  const b = await rememberingBrowser(a);
  const dev = b.saved().dev;
  assert.ok(a.server.devices.has(dev));
  // The auto-lock fires (app.js _deviceLockNow → e2eOnVaultLocked({ deviceOnly: true })).
  b.devLocked = true;
  await b.run('e2eOnVaultLocked({ deviceOnly: true })'); await settle(b);
  await until(() => a.server.locked.has(dev), 500);
  assert.deepEqual(plain(b.frames.filter(f => f.type === 'e2e_device_lock')), [{ type: 'e2e_device_lock', id: dev }],
    'the server is told that this browser is locked');
  assert.equal(b.saved()?.dev, dev, 'the remembered key is kept (DSE-3-4)');
  // Someone at the locked browser with developer tools: the saved record and the session in
  // storage, asking for the secret themselves.
  const rec = b.saved();
  const got = plain(await b.run(`_e2eOpenRemembered(${JSON.stringify(USER)}, __idb.get(JSON.stringify('m:${USER}')))`));
  assert.equal(got.status, 'unavailable', 'no secret while the browser is locked');
  const reg = await b.run(`_e2eReq({ type: 'e2e_device_register', id: ${JSON.stringify(rec.dev)}, label: 'x' }, 'e2e_device_status', 6000, ev => ev.id === ${JSON.stringify(rec.dev)}, 0)`);
  assert.ok(reg && reg.ok !== true && !reg.secret, 'a re-registration of the id hands nothing out either');
  // A reload while locked, or a new socket, tells the server again (a frame lost before).
  a.server.locked.clear();
  await b.run('e2eOnSocketAuthed()');
  assert.ok(await until(() => a.server.locked.has(dev), 1000), 'told again on the new socket');
  // The owner unlocks with the vault passphrase: the unlock names this browser's key, the
  // server lifts the lock, and the remembered key opens the page as before (no code).
  const doUnlock = withDoUnlock(b);
  const asked = b.prompts.length;
  await doUnlock('vault passphrase for alice');
  const sent = plain(b.frames.filter(f => f.type === 'unlock_vault'));
  assert.deepEqual(sent, [{ type: 'unlock_vault', passphrase: 'vault passphrase for alice', device: dev }]);
  assert.ok(!a.server.locked.has(dev));
  b.devLocked = false;
  await b.vaultUnlock(); await settle(b);
  assert.ok(b.ready() && b.E2E._openedFromRemembered, b.notices.join(' | '));
  assert.deepEqual(b.prompts.slice(asked), [], 'no recovery code after the device unlock');
  // A browser that remembers nothing sends no id.
  const plainBrowser = browser(a.server, { code: a.code });
  const unlockPlain = withDoUnlock(plainBrowser);
  await unlockPlain('vault passphrase for alice');
  assert.deepEqual(plain(plainBrowser.frames.filter(f => f.type === 'unlock_vault')), [{ type: 'unlock_vault', passphrase: 'vault passphrase for alice' }]);
});

test('FB2-3-3: a tab still on its lock screen after another tab of the browser was unlocked does not lock the browser again', async () => {
  const a = await account();
  const b = await rememberingBrowser(a);
  const dev = b.saved().dev;
  b.devLocked = true;                            // this tab's own lock screen (app.js _deviceLocked)
  b.run('var __flag = true; var _devLockFlag = () => __flag;');   // the browser-wide flag (localStorage)
  await b.run('e2eOnVaultLocked({ deviceOnly: true })');
  assert.ok(await until(() => a.server.locked.has(dev), 1000));
  // Another tab of this browser is unlocked with the passphrase: the server lifts the lock and
  // the shared flag goes. This tab still shows its own lock screen and reconnects.
  a.server.locked.delete(dev); b.run('__flag = false');
  const before = b.frames.length;
  await b.run('e2eOnSocketAuthed()'); await sleep(50);
  assert.deepEqual(b.frames.slice(before).filter(f => f.type === 'e2e_device_lock'), []);
  assert.ok(!a.server.locked.has(dev), 'the unlocked browser keeps opening from its remembered key');
});

test('FB2-3-3: a device lock is not sent when nothing is remembered, nor by a vault lock', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  b.devLocked = true;
  await b.run('e2eOnVaultLocked({ deviceOnly: true })'); await settle(b);
  assert.deepEqual(b.frames.filter(f => f.type === 'e2e_device_lock'), []);
  const r = await rememberingBrowser(a);
  await r.run('e2eOnVaultLocked()'); await settle(r);   // a vault lock: the key is removed and revoked instead
  assert.deepEqual(r.frames.filter(f => f.type === 'e2e_device_lock'), []);
  assert.equal(r.saved(), undefined);
});

// ═══ FB2-3-2 ═════════════════════════════════════════════════════════════════════════════
test('FB2-3-2: a vault passphrase change says what it does not do', async () => {
  const alerts = [], toasts = [], listeners = {};
  const ctx = vm.createContext({ console, Promise, setTimeout: () => 0, clearTimeout() {},
    confirmInsecureTransport: async () => true, customPrompt: async () => answers.shift(), vaultPassphraseProblem: () => '',
    customAlert: text => { alerts.push(text); }, showToast: text => toasts.push(text), wsend: () => true,
    document: { getElementById: () => ({ textContent: '', classList: { contains: () => true } }) }, window: {} });
  const answers = ['old vault passphrase', 'a much better passphrase', 'a much better passphrase'];
  vm.runInContext('var _chpassPending = false, currentUser = "alice";', ctx);
  ctx.ws = { readyState: 1, addEventListener: (t, f) => { listeners[t] = f; }, removeEventListener() {} };
  vm.runInContext(appFn('showChangePass'), ctx);
  await ctx.showChangePass();
  listeners.message({ data: JSON.stringify({ type: 'vault_unlocked' }) });   // the server's answer
  const said = [...alerts, ...toasts].join('\n');
  assert.match(said, /passphrase changed/i);
  assert.match(said, /copy of the server.s files made before this change still opens with the old passphrase/,
    'says that the vault key stays the same: ' + said);
  // On an account whose encryption is fully upgraded: chats do not depend on this passphrase.
  alerts.length = 0; answers.push('old vault passphrase', 'a much better passphrase', 'a much better passphrase');
  ctx.window.E2E = { _fullyUpgraded: true }; ctx.E2E = ctx.window.E2E;
  await ctx.showChangePass();
  listeners.message({ data: JSON.stringify({ type: 'vault_unlocked' }) });
  assert.match(alerts.join('\n'), /recovery code protects them/);
  // The advice for a weak passphrase says it as well.
  assert.match(appFn('_adviseWeakVaultPassphrase'), /made before still opens with the old passphrase/);
});
